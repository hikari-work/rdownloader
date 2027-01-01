//! Proxy model and selectors (docs/rust-gpui/12-networking-http.md §5).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::HttpError;

/// Proxy connection type (legacy `HTTPProxy.TYPE` parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    #[default]
    Direct,
    None,
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Auto,
}

impl std::fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct => "direct",
            Self::None => "none",
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
            Self::Socks5 => "socks5",
            Self::Auto => "auto",
        })
    }
}

impl ProxyKind {
    /// True when the kind routes through a proxy endpoint.
    pub fn is_proxy(self) -> bool {
        !matches!(self, Self::Direct | Self::None | Self::Auto)
    }
}

/// One proxy endpoint plus per-connection options.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub local_bind: Option<IpAddr>,
    pub remote_dns: bool,
    pub prefer_connect: bool,
}

impl std::fmt::Debug for ProxySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySpec")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.user.is_some())
            .field("local_bind", &self.local_bind)
            .field("remote_dns", &self.remote_dns)
            .field("prefer_connect", &self.prefer_connect)
            .finish()
    }
}

impl Default for ProxySpec {
    fn default() -> Self {
        Self::direct()
    }
}

impl ProxySpec {
    /// Direct connection, no proxy.
    pub fn direct() -> Self {
        Self {
            kind: ProxyKind::Direct,
            host: String::new(),
            port: 0,
            user: None,
            pass: None,
            local_bind: None,
            remote_dns: false,
            prefer_connect: false,
        }
    }

    /// Build a proxy spec for `kind` at `host:port`.
    pub fn new(kind: ProxyKind, host: impl Into<String>, port: u16) -> Self {
        Self {
            kind,
            host: host.into(),
            port,
            ..Self::direct()
        }
    }

    /// Attach username/password credentials.
    pub fn with_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self.pass = Some(pass.into());
        self
    }

    /// Parse forms like `http://host:1080` or `socks5://user:pass@host:1080`.
    pub fn parse(spec: &str) -> Option<Self> {
        let raw = spec.trim();
        if raw.is_empty() {
            return None;
        }
        let with_scheme = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("http://{raw}")
        };
        let url = Url::parse(&with_scheme).ok()?;
        let kind = match url.scheme().to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "https" => ProxyKind::Https,
            "socks4" => ProxyKind::Socks4,
            "socks4a" => ProxyKind::Socks4a,
            "socks5" | "socks5h" => ProxyKind::Socks5,
            _ => return None,
        };
        let host = url.host_str()?.to_string();
        let port = url.port().unwrap_or(match kind {
            ProxyKind::Http | ProxyKind::Https => 8080,
            _ => 1080,
        });
        let user = if url.username().is_empty() {
            None
        } else {
            Some(url.username().to_string())
        };
        Some(Self {
            kind,
            host,
            port,
            user,
            pass: url.password().map(str::to_string),
            local_bind: None,
            remote_dns: url.scheme().eq_ignore_ascii_case("socks5h"),
            prefer_connect: false,
        })
    }
}

/// Minimal request context handed to selectors on connect failures.
#[derive(Debug, Clone)]
pub struct RequestInfo<'a> {
    pub url: &'a Url,
    pub host: &'a str,
}

/// Chooses proxy candidates for a URL.
pub trait ProxySelector: Send + Sync {
    /// Ordered proxy candidates for `url`; empty means direct.
    fn get_proxies_by_url(&self, url: &Url) -> Vec<ProxySpec>;

    /// Rotation hook after a connect failure; returns true to retry with next candidate.
    fn update_proxy(&self, _req: &RequestInfo<'_>, _retry: u32) -> bool {
        false
    }

    /// Report a connect exception; returns true when the selector wants a retry.
    fn report_connect_exception(
        &self,
        _req: &RequestInfo<'_>,
        _retry: u32,
        _err: &HttpError,
    ) -> bool {
        false
    }
}

/// Selector that always returns one static proxy (or direct when none configured).
#[derive(Debug, Clone, Default)]
pub struct StaticProxySelector {
    proxy: Option<ProxySpec>,
}

impl StaticProxySelector {
    pub fn new(proxy: ProxySpec) -> Self {
        Self { proxy: Some(proxy) }
    }

    /// Selector with no proxy: returns a single direct candidate.
    pub fn direct() -> Self {
        Self { proxy: None }
    }

    pub fn proxy(&self) -> Option<&ProxySpec> {
        self.proxy.as_ref()
    }
}

impl From<ProxySpec> for StaticProxySelector {
    fn from(proxy: ProxySpec) -> Self {
        Self::new(proxy)
    }
}

impl ProxySelector for StaticProxySelector {
    fn get_proxies_by_url(&self, _url: &Url) -> Vec<ProxySpec> {
        match &self.proxy {
            Some(spec) => vec![spec.clone()],
            None => vec![ProxySpec::direct()],
        }
    }
}

/// Selector that yields no candidates, forcing direct connections.
#[derive(Debug, Clone, Copy, Default)]
pub struct DirectProxySelector;

impl ProxySelector for DirectProxySelector {
    fn get_proxies_by_url(&self, _url: &Url) -> Vec<ProxySpec> {
        Vec::new()
    }
}

/// Compatibility alias used by callers that need a boxed selector.
pub type SharedProxySelector = std::sync::Arc<dyn ProxySelector>;

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<StaticProxySelector>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants_and_auth() {
        let p = ProxySpec::parse("socks5://user:secret@127.0.0.1:1080").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.user.as_deref(), Some("user"));
        assert_eq!(p.pass.as_deref(), Some("secret"));
        let p2 = ProxySpec::parse("10.0.0.1:3128").unwrap();
        assert_eq!(p2.kind, ProxyKind::Http);
        assert_eq!(p2.port, 3128);
        assert!(ProxySpec::parse("").is_none());
        assert!(ProxySpec::parse("ftp://x:1").is_none());
        // Debug never exposes the password.
        let rendered = format!("{p:?}");
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn static_selector_returns_configured_or_direct() {
        let url = Url::parse("https://example.com").unwrap();
        let direct = StaticProxySelector::direct().get_proxies_by_url(&url);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].kind, ProxyKind::Direct);
        let spec = ProxySpec::new(ProxyKind::Http, "proxy.local", 8080);
        let sel = StaticProxySelector::new(spec.clone());
        assert_eq!(sel.get_proxies_by_url(&url), vec![spec]);
        assert!(DirectProxySelector.get_proxies_by_url(&url).is_empty());
    }
}
