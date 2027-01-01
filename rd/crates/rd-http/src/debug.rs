//! Redacted debug captures for request/response logging (docs/rust-gpui/12-networking-http.md §3).

use std::fmt;

use url::Url;

use crate::request::Method;
use crate::request::RequestSpec;

/// Replacement text for sensitive values.
pub const REDACTED: &str = "[redacted]";

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "auth",
    "password",
    "pass",
    "pwd",
    "secret",
    "key",
    "api_key",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "hash",
];

/// True when a header name must be redacted before logging.
pub fn is_sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|s| name.eq_ignore_ascii_case(s))
}

/// Copy headers with sensitive values replaced.
pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive_header(k) {
                (k.clone(), REDACTED.to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|s| lower == *s || lower.ends_with(&format!("_{s}")))
}

/// Render a URL for logs: user-info removed, sensitive query values redacted.
pub fn redact_url(url: &Url) -> String {
    let mut clean = url.clone();
    if !clean.username().is_empty() || clean.password().is_some() {
        let _ = clean.set_username("");
        let _ = clean.set_password(None);
    }
    let pairs: Vec<(String, String)> = clean
        .query_pairs()
        .map(|(k, v)| {
            if is_sensitive_query_key(&k) {
                (k.into_owned(), REDACTED.to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    if !pairs.is_empty() {
        let mut serializer = clean.query_pairs_mut();
        serializer.clear();
        for (k, v) in &pairs {
            serializer.append_pair(k, v);
        }
        drop(serializer);
    }
    clean.to_string()
}

/// Single redacted request/response capture suitable for debug logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugCapture {
    pub method: Method,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
}

impl DebugCapture {
    /// Capture a request with redaction applied.
    pub fn request(req: &RequestSpec) -> Self {
        Self {
            method: req.method.clone(),
            url: redact_url(&req.url),
            request_headers: redact_headers(&req.headers),
            status: None,
            response_headers: Vec::new(),
        }
    }

    /// Capture a full request/response exchange with redaction applied.
    pub fn exchange(req: &RequestSpec, status: u16, response_headers: &[(String, String)]) -> Self {
        let mut capture = Self::request(req);
        capture.status = Some(status);
        capture.response_headers = redact_headers(response_headers);
        capture
    }
}

impl fmt::Display for DebugCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.url)?;
        if let Some(status) = self.status {
            write!(f, " -> {status}")?;
        }
        for (k, v) in &self.request_headers {
            write!(f, " | req {k}: {v}")?;
        }
        for (k, v) in &self.response_headers {
            write!(f, " | resp {k}: {v}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_strips_userinfo_and_token_params() {
        let u = Url::parse("https://alice:hunter2@example.com/file?token=sekret&x=1&api_key=abc")
            .unwrap();
        let out = redact_url(&u);
        assert!(!out.contains("alice"));
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("sekret"));
        assert!(!out.contains("abc"));
        assert!(out.contains("x=1"));
        assert!(out.contains("token="));
        assert!(out.contains("redacted"));
        let plain = Url::parse("https://example.com/p?a=1").unwrap();
        assert_eq!(redact_url(&plain), "https://example.com/p?a=1");
    }

    #[test]
    fn capture_redacts_headers_in_both_directions() {
        let req = RequestSpec::get(Url::parse("https://example.com/?token=topsecret").unwrap())
            .header("Authorization", "Bearer topsecret")
            .header("Cookie", "sid=topsecret")
            .header("X-Trace", "ok");
        let resp_headers = vec![
            ("Set-Cookie".to_string(), "sid=topsecret".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ];
        let capture = DebugCapture::exchange(&req, 200, &resp_headers);
        let rendered = capture.to_string();
        assert!(
            !rendered.contains("topsecret"),
            "capture leaked: {rendered}"
        );
        assert!(rendered.contains("X-Trace: ok"));
        assert!(rendered.contains("Content-Type: text/plain"));
        assert!(rendered.contains("Authorization: [redacted]"));
        assert!(rendered.contains("Set-Cookie: [redacted]"));
        assert!(is_sensitive_header("Proxy-Authorization"));
        assert!(!is_sensitive_header("X-Trace"));
    }
}
