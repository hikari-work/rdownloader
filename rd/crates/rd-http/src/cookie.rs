//! Cookie model and per-profile jar (docs/rust-gpui/12-networking-http.md §7).

use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SameSite {
    #[default]
    Unset,
    None,
    Lax,
    Strict,
}

/// Where a cookie originated (legacy `Cookie.SOURCE` parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CookieSource {
    Server,
    Import,
    Manual,
    Legacy,
}

/// A single cookie with legacy-compatible matching fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub key: String,
    pub value: String,
    /// Origin host (lowercase); informational for imported cookies.
    pub host: String,
    /// Cookie domain, lowercase, no leading dot.
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub host_only: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub source: CookieSource,
    pub created_ms: i64,
    /// Absolute expiry in epoch ms; `None` means session cookie.
    pub expires_ms: Option<i64>,
    pub persistent: bool,
}

impl Cookie {
    /// Build a host-only session cookie for `host` at `/`.
    pub fn new(key: impl Into<String>, value: impl Into<String>, host: impl Into<String>) -> Self {
        let host = host.into().to_ascii_lowercase();
        Self {
            key: key.into(),
            value: value.into(),
            domain: host.clone(),
            host,
            path: "/".to_string(),
            secure: false,
            host_only: true,
            http_only: false,
            same_site: SameSite::Unset,
            source: CookieSource::Manual,
            created_ms: 0,
            expires_ms: None,
            persistent: false,
        }
    }

    /// True when the cookie has a concrete expiry at or before `now_ms`.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        self.expires_ms.is_some_and(|e| e <= now_ms)
    }

    /// Host-only vs domain match.
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        if self.host_only {
            host == self.domain
        } else {
            domain_matches(&host, &self.domain)
        }
    }

    /// RFC 6265 path prefix match.
    pub fn path_match(&self, request_path: &str) -> bool {
        let request_path = if request_path.is_empty() {
            "/"
        } else {
            request_path
        };
        let cookie_path = if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        };
        if request_path == cookie_path {
            return true;
        }
        if let Some(rest) = request_path.strip_prefix(cookie_path) {
            cookie_path.ends_with('/') || rest.starts_with('/')
        } else {
            false
        }
    }

    /// Full URL match: expiry, scheme, host and path.
    pub fn matches_url(&self, url: &Url, now_ms: i64) -> bool {
        if self.is_expired(now_ms) {
            return false;
        }
        if self.key.is_empty() || self.key == "deleted" || self.value == "deleted" {
            return false;
        }
        if self.secure && url.scheme() != "https" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        if !self.matches_host(host) {
            return false;
        }
        self.path_match(url.path())
    }
}

/// Host matches domain exactly or as a subdomain suffix.
pub fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain.as_str())
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok() || (host.starts_with('[') && host.ends_with(']'))
}

fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => request_path[..idx].to_string(),
    }
}

/// Parse a `Set-Cookie` header value against the request URL.
/// Returns `None` for malformed headers. Expired cookies are returned with a past `expires_ms`
/// so the jar can delete the stored entry.
pub fn parse_set_cookie(header: &str, url: &Url, now_ms: i64) -> Option<Cookie> {
    let mut parts = header.split(';');
    let first = parts.next()?.trim();
    let (key, value) = first.split_once('=')?;
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let value = value.trim().trim_matches('"').to_string();
    let host = url.host_str()?.to_ascii_lowercase();
    let mut cookie = Cookie {
        key: key.to_string(),
        value,
        host: host.clone(),
        domain: host.clone(),
        path: default_path(url.path()),
        secure: false,
        host_only: true,
        http_only: false,
        same_site: SameSite::Unset,
        source: CookieSource::Server,
        created_ms: now_ms,
        expires_ms: None,
        persistent: false,
    };
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    let mut domain_attr: Option<String> = None;

    for attr in parts {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (name, val) = match attr.split_once('=') {
            Some((n, v)) => (n.trim(), v.trim()),
            None => (attr, ""),
        };
        match name.to_ascii_lowercase().as_str() {
            "domain" => {
                let d = val.trim_start_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    domain_attr = Some(d);
                }
            }
            "path" => {
                if val.starts_with('/') {
                    cookie.path = val.to_string();
                }
            }
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" => {
                cookie.same_site = match val.to_ascii_lowercase().as_str() {
                    "none" => SameSite::None,
                    "lax" => SameSite::Lax,
                    "strict" => SameSite::Strict,
                    _ => SameSite::Unset,
                };
            }
            "max-age" => {
                if let Ok(secs) = val.parse::<i64>() {
                    max_age = Some(secs);
                }
            }
            "expires" => {
                if let Ok(t) = httpdate::parse_http_date(val) {
                    if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
                        expires = Some(d.as_millis() as i64);
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(d) = domain_attr {
        // A domain attribute must domain-match the request host and cannot target IP literals.
        if !is_ip_literal(&host) && domain_matches(&host, &d) {
            cookie.domain = d;
            cookie.host_only = false;
        }
    }
    if let Some(secs) = max_age {
        cookie.expires_ms = Some(now_ms.saturating_add(secs.saturating_mul(1000)));
        cookie.persistent = true;
    } else if let Some(exp) = expires {
        cookie.expires_ms = Some(exp);
        cookie.persistent = true;
    }
    Some(cookie)
}

impl From<&Cookie> for rd_core::CaptchaCookie {
    fn from(cookie: &Cookie) -> Self {
        Self {
            key: cookie.key.clone(),
            value: cookie.value.clone(),
            host: cookie.host.clone(),
            domain: cookie.domain.clone(),
            path: cookie.path.clone(),
            secure: cookie.secure,
            host_only: cookie.host_only,
            http_only: cookie.http_only,
            expires_ms: cookie.expires_ms,
        }
    }
}

impl From<&rd_core::CaptchaCookie> for Cookie {
    fn from(cookie: &rd_core::CaptchaCookie) -> Self {
        Self {
            key: cookie.key.clone(),
            value: cookie.value.clone(),
            host: cookie.host.clone(),
            domain: cookie.domain.clone(),
            path: cookie.path.clone(),
            secure: cookie.secure,
            host_only: cookie.host_only,
            http_only: cookie.http_only,
            same_site: SameSite::Unset,
            source: CookieSource::Server,
            created_ms: 0,
            expires_ms: cookie.expires_ms,
            persistent: cookie.expires_ms.is_some(),
        }
    }
}

/// Per-profile cookie store. Cloning copies the jar; profiles never share mutations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Drop expired cookies using `now_ms`.
    pub fn remove_expired(&mut self, now_ms: i64) {
        self.cookies.retain(|c| !c.is_expired(now_ms));
    }

    /// Insert or replace a cookie by `(key, domain, path)`. A `key=deleted` or `value=deleted`
    /// entry removes matching cookies instead of being stored.
    pub fn store(&mut self, cookie: Cookie) {
        if cookie.key == "deleted" {
            self.cookies
                .retain(|c| !(c.domain == cookie.domain && c.path == cookie.path));
            return;
        }
        self.cookies.retain(|c| {
            !(c.key == cookie.key && c.domain == cookie.domain && c.path == cookie.path)
        });
        if cookie.value == "deleted" {
            return;
        }
        self.cookies.push(cookie);
    }

    /// Parse and apply one `Set-Cookie` header for `url`.
    pub fn apply_set_cookie(&mut self, header: &str, url: &Url, now_ms: i64) {
        let Some(cookie) = parse_set_cookie(header, url, now_ms) else {
            return;
        };
        let expired = cookie.is_expired(now_ms);
        self.store(cookie);
        if expired {
            self.remove_expired(now_ms);
        }
    }

    /// Apply every `Set-Cookie` header in a response header list.
    pub fn set_from_headers(&mut self, headers: &[(String, String)], url: &Url, now_ms: i64) {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                self.apply_set_cookie(value, url, now_ms);
            }
        }
    }

    /// Build the `Cookie` header for `url`: longest path first, then creation time.
    pub fn header_for(&self, url: &Url, now_ms: i64) -> Option<String> {
        let mut matching: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| c.matches_url(url, now_ms))
            .collect();
        if matching.is_empty() {
            return None;
        }
        matching.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.created_ms.cmp(&b.created_ms))
                .then_with(|| a.key.cmp(&b.key))
        });
        let capacity = matching
            .iter()
            .map(|c| c.key.len() + c.value.len() + 2)
            .sum();
        let mut out = String::with_capacity(capacity);
        for (i, c) in matching.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            out.push_str(&c.key);
            out.push('=');
            out.push_str(&c.value);
        }
        Some(out)
    }

    /// Last-writer-wins merge by `(key, domain, path)`.
    pub fn merge_from(&mut self, other: &CookieJar) {
        for cookie in &other.cookies {
            self.store(cookie.clone());
        }
    }

    /// Serialize to JSON array form.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.cookies).expect("cookie jar serialization is infallible")
    }

    /// Parse from JSON array form.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let cookies: Vec<Cookie> = serde_json::from_str(json)?;
        Ok(Self { cookies })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn set_cookie_defaults_to_host_only_and_path_prefix() {
        let u = url("https://www.example.com/dir/page.html");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("sid=abc; Path=/; HttpOnly", &u, 1_000);
        let c = &jar.cookies()[0];
        assert!(c.host_only);
        assert_eq!(c.domain, "www.example.com");
        assert_eq!(c.path, "/");
        assert!(c.http_only);
        assert!(!c.persistent);
        assert!(!c.matches_host("example.com"));
        assert!(c.matches_host("www.example.com"));
        assert_eq!(jar.header_for(&u, 1_000).as_deref(), Some("sid=abc"));
        assert_eq!(
            jar.header_for(&url("https://www.example.com/"), 1_000)
                .as_deref(),
            Some("sid=abc")
        );
        assert!(jar
            .header_for(&url("https://example.com/"), 1_000)
            .is_none());
    }

    #[test]
    fn leading_dot_domain_cookie_matches_subdomains() {
        let u = url("https://www.example.com/a/b");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("pref=1; Domain=.Example.COM; Path=/", &u, 10);
        let c = &jar.cookies()[0];
        assert!(!c.host_only);
        assert_eq!(c.domain, "example.com");
        assert!(c.matches_url(&url("http://example.com/x"), 10));
        assert!(c.matches_url(&url("https://api.example.com/x"), 10));
        assert!(!c.matches_url(&url("https://badexample.com/x"), 10));
        // Domain attribute that does not match the host is rejected.
        let mut jar2 = CookieJar::new();
        jar2.apply_set_cookie("x=1; Domain=other.com", &u, 10);
        assert_eq!(jar2.cookies()[0].domain, "www.example.com");
        assert!(jar2.cookies()[0].host_only);
    }

    #[test]
    fn path_matching_requires_segment_boundary() {
        let u = url("https://example.com/app");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("a=1; Path=/app", &u, 10);
        let c = &jar.cookies()[0];
        assert!(c.path_match("/app"));
        assert!(c.path_match("/app/"));
        assert!(c.path_match("/app/x"));
        assert!(!c.path_match("/application"));
        let mut jar2 = CookieJar::new();
        jar2.apply_set_cookie("b=2; Path=/app/", &u, 10);
        assert!(jar2.cookies()[0].path_match("/app/x"));
        assert!(!jar2.cookies()[0].path_match("/app"));
    }

    #[test]
    fn secure_cookie_only_sent_over_https() {
        let u = url("https://example.com/");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("tok=1; Secure; Path=/", &u, 10);
        assert!(jar.header_for(&u, 10).is_some());
        assert!(jar.header_for(&url("http://example.com/"), 10).is_none());
    }

    #[test]
    fn expiry_removes_cookie_and_deleted_marker_clears() {
        let u = url("https://example.com/");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("sid=abc; Path=/", &u, 1_000);
        jar.apply_set_cookie("tmp=1; Path=/", &u, 1_000);
        assert_eq!(jar.len(), 2);
        // Expires attribute in the past.
        jar.apply_set_cookie(
            "sid=abc; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT",
            &u,
            1_000,
        );
        assert!(jar.cookies().iter().all(|c| c.key != "sid"));
        // Max-Age=0 deletes.
        jar.apply_set_cookie("tmp=1; Path=/; Max-Age=0", &u, 1_000);
        assert!(jar.is_empty());
        // key=deleted clears domain/path.
        jar.apply_set_cookie("a=1; Path=/", &u, 1_000);
        jar.apply_set_cookie("deleted=1; Path=/", &u, 1_000);
        assert!(jar.is_empty());
        // Pending expiry via clock parameter.
        jar.apply_set_cookie("s=1; Path=/; Max-Age=60", &u, 1_000);
        assert!(jar.header_for(&u, 1_000).is_some());
        assert!(jar.header_for(&u, 61_000).is_none());
        jar.remove_expired(61_000);
        assert!(jar.is_empty());
    }

    #[test]
    fn cookie_header_orders_longest_path_then_creation() {
        let u = url("https://example.com/a/b/c");
        let mut jar = CookieJar::new();
        jar.store(Cookie {
            created_ms: 20,
            ..Cookie::new("first", "1", "example.com")
        });
        jar.store(Cookie {
            path: "/a/b".into(),
            created_ms: 30,
            ..Cookie::new("deep", "2", "example.com")
        });
        jar.store(Cookie {
            path: "/a".into(),
            created_ms: 10,
            ..Cookie::new("mid", "3", "example.com")
        });
        let header = jar.header_for(&u, 100).unwrap();
        assert_eq!(header, "deep=2; mid=3; first=1");
    }

    #[test]
    fn json_round_trip_preserves_cookies() {
        let u = url("https://example.com/");
        let mut jar = CookieJar::new();
        jar.apply_set_cookie("a=1; Path=/; Max-Age=3600; Secure; SameSite=Lax", &u, 5_000);
        jar.apply_set_cookie("b=2; Domain=example.com; Path=/sub", &u, 5_000);
        let json = jar.to_json();
        let back = CookieJar::from_json(&json).unwrap();
        assert_eq!(jar, back);
        let parsed: Vec<Cookie> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].same_site, SameSite::Lax);
        assert_eq!(parsed[0].expires_ms, Some(5_000 + 3_600_000));
    }

    #[test]
    fn profile_jar_clone_is_isolated() {
        let u = url("https://example.com/");
        let mut base = CookieJar::new();
        base.apply_set_cookie("shared=1", &u, 10);
        let mut other = base.clone();
        other.apply_set_cookie("extra=2", &u, 10);
        assert_eq!(base.len(), 1);
        assert_eq!(other.len(), 2);
    }
}
