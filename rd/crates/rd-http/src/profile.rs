//! Browser profile: the isolation unit for cookies, auths, headers and timeouts
//! (docs/rust-gpui/12-networking-http.md §3).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use rd_core::{Clock, SharedClock, SystemClock};

use crate::auth::Auth;
use crate::block::BlockDetector;
use crate::cookie::CookieJar;
use crate::debug::redact_headers;
use crate::proxy::{ProxySelector, ProxySpec, StaticProxySelector};

/// Default connect timeout (legacy `Browser.TIMEOUT_CONNECT`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default read timeout (legacy `Browser.TIMEOUT_READ`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Default redirect hop cap (legacy constant).
pub const DEFAULT_REDIRECT_LIMIT: usize = 20;
/// Accept-Encoding value advertised when decompression is enabled.
pub const DEFAULT_ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Default user agent when no fixed UA is configured.
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const RANDOM_USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
];

/// User-Agent selection mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAgentMode {
    Fixed(String),
    Random,
}

impl Default for UserAgentMode {
    fn default() -> Self {
        Self::Fixed(DEFAULT_USER_AGENT.to_string())
    }
}

impl UserAgentMode {
    /// Resolve the UA string for a request.
    pub fn resolve(&self) -> String {
        match self {
            Self::Fixed(ua) => ua.clone(),
            Self::Random => {
                let idx = rand::rng().random_range(0..RANDOM_USER_AGENTS.len());
                RANDOM_USER_AGENTS[idx].to_string()
            }
        }
    }
}

/// Per-plugin/per-account browser state. Cloning isolates cookies, auths and headers.
#[derive(Clone)]
pub struct BrowserProfile {
    pub headers: Vec<(String, String)>,
    pub cookies: CookieJar,
    pub auths: Vec<Auth>,
    pub user_agent: UserAgentMode,
    pub allowed_response_codes: Vec<u16>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub request_timeout: Option<Duration>,
    pub redirect_limit: usize,
    pub proxy_selector: Arc<dyn ProxySelector>,
    pub proxy: Option<ProxySpec>,
    pub decompress: bool,
    pub debug: bool,
    pub verbose: bool,
    pub block_detectors: Vec<Arc<dyn BlockDetector>>,
    pub clock: SharedClock,
}

impl fmt::Debug for BrowserProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserProfile")
            .field("headers", &redact_headers(&self.headers))
            .field("cookies", &self.cookies.len())
            .field("auths", &self.auths)
            .field("user_agent", &self.user_agent)
            .field("allowed_response_codes", &self.allowed_response_codes)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("redirect_limit", &self.redirect_limit)
            .field("proxy", &self.proxy)
            .field("decompress", &self.decompress)
            .field("debug", &self.debug)
            .field("verbose", &self.verbose)
            .finish()
    }
}

impl Default for BrowserProfile {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserProfile {
    /// Fresh profile with documented defaults.
    pub fn new() -> Self {
        Self {
            headers: Vec::new(),
            cookies: CookieJar::new(),
            auths: Vec::new(),
            user_agent: UserAgentMode::default(),
            allowed_response_codes: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            request_timeout: None,
            redirect_limit: DEFAULT_REDIRECT_LIMIT,
            proxy_selector: Arc::new(StaticProxySelector::direct()),
            proxy: None,
            decompress: true,
            debug: false,
            verbose: false,
            block_detectors: Vec::new(),
            clock: Arc::new(SystemClock),
        }
    }

    /// Copy a profile for an isolated call; mutations never leak back to the template.
    pub fn isolated(&self) -> Self {
        self.clone()
    }

    /// Build a profile from a template (clone; owned state).
    pub fn from_template(template: &BrowserProfile) -> Self {
        template.clone()
    }

    /// Set or replace a profile header (case-insensitive name match).
    pub fn set_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        if let Some(existing) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&name))
        {
            existing.1 = value;
        } else {
            self.headers.push((name, value));
        }
    }

    /// First profile header value matching `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Remove profile headers by name (case-insensitive).
    pub fn remove_header(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    /// Add a credential entry.
    pub fn add_auth(&mut self, auth: Auth) {
        self.auths.push(auth);
    }

    /// Register a block detector.
    pub fn add_block_detector(&mut self, detector: Arc<dyn BlockDetector>) {
        self.block_detectors.push(detector);
    }

    /// Allow a non-standard status code to pass through as a normal response.
    pub fn allow_status(&mut self, status: u16) {
        if !self.allowed_response_codes.contains(&status) {
            self.allowed_response_codes.push(status);
        }
    }

    /// True when `status` was explicitly allowed.
    pub fn is_status_allowed(&self, status: u16) -> bool {
        self.allowed_response_codes.contains(&status)
    }

    /// Current time from the injected clock.
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_documented_values() {
        let p = BrowserProfile::new();
        assert_eq!(p.connect_timeout, Duration::from_secs(30));
        assert_eq!(p.read_timeout, Duration::from_secs(30));
        assert_eq!(p.redirect_limit, 20);
        assert!(p.allowed_response_codes.is_empty());
        assert!(p.cookies.is_empty());
        assert!(p.auths.is_empty());
        assert!(p.headers.is_empty());
        assert!(p.request_timeout.is_none());
        assert!(p.decompress);
        assert!(matches!(p.user_agent, UserAgentMode::Fixed(_)));
        assert!(!UserAgentMode::Random.resolve().is_empty());
    }

    #[test]
    fn cloned_profiles_do_not_share_cookies_headers_or_auths() {
        let template = BrowserProfile::new();
        let mut a = template.isolated();
        let b = template.clone();
        a.set_header("X-A", "1");
        a.cookies.apply_set_cookie(
            "sid=1",
            &url::Url::parse("https://example.com/").unwrap(),
            10,
        );
        a.add_auth(Auth::bearer("tok"));
        assert!(b.headers.is_empty());
        assert!(b.cookies.is_empty());
        assert!(b.auths.is_empty());
        assert!(template.headers.is_empty());
        assert!(template.cookies.is_empty());
        assert!(template.auths.is_empty());
    }

    #[test]
    fn allowed_statuses_and_header_helpers() {
        let mut p = BrowserProfile::new();
        p.allow_status(403);
        p.allow_status(403);
        assert_eq!(p.allowed_response_codes, vec![403]);
        assert!(p.is_status_allowed(403));
        assert!(!p.is_status_allowed(404));
        p.set_header("X-Test", "a");
        p.set_header("x-test", "b");
        assert_eq!(p.header("X-TEST"), Some("b"));
        p.remove_header("X-Test");
        assert!(p.header("X-Test").is_none());
        let rendered = format!("{p:?}");
        assert!(!rendered.is_empty());
    }
}
