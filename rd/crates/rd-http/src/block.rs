//! Block detection (docs/rust-gpui/12-networking-http.md §9).

use std::fmt;

use url::Url;

use crate::profile::BrowserProfile;
use crate::request::RequestSpec;

/// Legacy `BlockLevelType` parity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlockLevel {
    Ip,
    Geo,
    Dns,
    Site,
    Down,
}

impl fmt::Display for BlockLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ip => "ip",
            Self::Geo => "geo",
            Self::Dns => "dns",
            Self::Site => "site",
            Self::Down => "down",
        })
    }
}

/// Response metadata available to block detectors before the body is released.
#[derive(Debug, Clone)]
pub struct ResponseMeta {
    pub status: u16,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body_snippet: Option<Vec<u8>>,
}

impl ResponseMeta {
    /// First header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_text(&self) -> String {
        self.body_snippet
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase())
            .unwrap_or_default()
    }
}

/// Detects blocked/anti-bot pages before bodies are streamed to callers.
pub trait BlockDetector: Send + Sync {
    /// Stable detector name reported in `HttpError::Blocked`.
    fn name(&self) -> &str;

    /// Pre-connect hook; returns true when detection should stay armed for this request.
    fn prepare(&self, _profile: &BrowserProfile, _req: &RequestSpec) -> bool {
        false
    }

    /// True when the detector needs the leading body bytes for this response.
    fn wants_body(&self, _meta: &ResponseMeta) -> bool {
        false
    }

    /// Classify the response as blocked, if it matches.
    fn detect(
        &self,
        profile: &BrowserProfile,
        req: &RequestSpec,
        meta: &ResponseMeta,
    ) -> Option<BlockLevel>;
}

const CLOUDFLARE_MARKERS: &[&str] = &[
    "just a moment...",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "challenge-platform",
    "cf_chl_opt",
];

/// Basic Cloudflare challenge detector.
#[derive(Debug, Clone, Copy, Default)]
pub struct CloudflareDetector;

impl CloudflareDetector {
    pub fn new() -> Self {
        Self
    }
}

impl BlockDetector for CloudflareDetector {
    fn name(&self) -> &str {
        "cloudflare"
    }

    fn wants_body(&self, meta: &ResponseMeta) -> bool {
        matches!(meta.status, 403 | 429 | 503)
    }

    fn detect(
        &self,
        _profile: &BrowserProfile,
        _req: &RequestSpec,
        meta: &ResponseMeta,
    ) -> Option<BlockLevel> {
        if !matches!(meta.status, 403 | 429 | 503) {
            return None;
        }
        let header_strong = meta
            .header("cf-mitigated")
            .is_some_and(|v| v.to_ascii_lowercase().contains("challenge"));
        let header_signal = meta.header("cf-ray").is_some()
            || meta
                .header("server")
                .is_some_and(|v| v.to_ascii_lowercase().contains("cloudflare"))
            || meta.header("cf-mitigated").is_some();
        let body_text = meta.body_text();
        let body_marker = CLOUDFLARE_MARKERS.iter().any(|m| body_text.contains(m));
        if header_strong || (header_signal && body_marker) {
            Some(BlockLevel::Ip)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::StaticProxySelector;
    use std::sync::Arc;

    fn meta(status: u16, headers: &[(&str, &str)], body: &str) -> ResponseMeta {
        ResponseMeta {
            status,
            url: Url::parse("https://example.com/").unwrap(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body_snippet: Some(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn cloudflare_challenge_is_blocked_but_benign_403_is_not() {
        let profile = BrowserProfile {
            proxy_selector: Arc::new(StaticProxySelector::direct()),
            ..BrowserProfile::new()
        };
        let req = RequestSpec::get(Url::parse("https://example.com/").unwrap());
        let det = CloudflareDetector::new();
        let challenge = meta(
            403,
            &[
                ("server", "cloudflare"),
                ("cf-ray", "abc"),
                ("cf-mitigated", "challenge"),
            ],
            "<title>Just a moment...</title>",
        );
        assert_eq!(det.detect(&profile, &req, &challenge), Some(BlockLevel::Ip));

        let header_only = meta(
            429,
            &[("server", "cloudflare"), ("cf-ray", "abc")],
            "<html>slow down</html>",
        );
        assert_eq!(det.detect(&profile, &req, &header_only), None);

        let body_only = meta(
            503,
            &[("server", "cloudflare")],
            "<script>window._cf_chl_opt={}</script>",
        );
        assert_eq!(det.detect(&profile, &req, &body_only), Some(BlockLevel::Ip));

        let benign = meta(403, &[("content-type", "text/html")], "<h1>Forbidden</h1>");
        assert_eq!(det.detect(&profile, &req, &benign), None);
        let ok_page = meta(200, &[("server", "cloudflare")], "Just a moment...");
        assert_eq!(det.detect(&profile, &req, &ok_page), None);
    }
}
