//! Redirect helpers and cross-origin hygiene (docs/rust-gpui/12-networking-http.md §8).

use std::collections::HashSet;

use url::Url;

use crate::request::Method;

/// True when two URLs share scheme, host and effective port.
pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Resolve a `Location` header against the current URL.
pub fn resolve_location(base: &Url, location: &str) -> Option<Url> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return None;
    }
    let joined = base.join(trimmed).ok()?;
    matches!(joined.scheme(), "http" | "https").then_some(joined)
}

/// Method and body policy for a redirect status.
/// Returns `(method, drop_body)`; 301/302/303 rewrite to GET (HEAD stays HEAD),
/// 307/308 preserve method and body.
pub fn redirect_method(current: &Method, status: u16) -> (Method, bool) {
    match status {
        301..=303 => match current {
            Method::Get | Method::Head => (current.clone(), false),
            _ => (Method::Get, true),
        },
        307..=308 => (current.clone(), false),
        _ => (current.clone(), false),
    }
}

/// Normalized URL key used for redirect loop detection (fragment stripped).
pub fn normalize_visit_key(url: &Url) -> String {
    let mut cloned = url.clone();
    cloned.set_fragment(None);
    cloned.to_string()
}

/// Tracked visited set for manual redirect loops.
#[derive(Debug, Default)]
pub struct RedirectTracker {
    visited: HashSet<String>,
}

impl RedirectTracker {
    pub fn new(initial: &Url) -> Self {
        let mut visited = HashSet::new();
        visited.insert(normalize_visit_key(initial));
        Self { visited }
    }

    /// Record a redirect target; false when it was already visited (loop).
    pub fn visit(&mut self, target: &Url) -> bool {
        self.visited.insert(normalize_visit_key(target))
    }

    pub fn len(&self) -> usize {
        self.visited.len()
    }

    pub fn is_empty(&self) -> bool {
        self.visited.is_empty()
    }
}

/// Remove credentials and cookies from headers before a cross-origin hop.
pub fn strip_cross_origin_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        !(name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("cookie")
            || name.eq_ignore_ascii_case("proxy-authorization"))
    });
}

/// Remove request headers tied to a dropped body.
pub fn strip_body_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        !(name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("content-encoding"))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn origin_compares_scheme_host_and_port() {
        assert!(same_origin(
            &url("https://example.com/a"),
            &url("https://example.com:443/b")
        ));
        assert!(!same_origin(
            &url("https://example.com/"),
            &url("http://example.com/")
        ));
        assert!(!same_origin(
            &url("https://example.com/"),
            &url("https://sub.example.com/")
        ));
        assert!(!same_origin(
            &url("https://example.com/"),
            &url("https://example.com:8443/")
        ));
    }

    #[test]
    fn location_resolution_handles_relative_and_rejects_non_http() {
        let base = url("https://example.com/a/b/page");
        assert_eq!(
            resolve_location(&base, "next").unwrap().as_str(),
            "https://example.com/a/b/next"
        );
        assert_eq!(
            resolve_location(&base, "/root").unwrap().as_str(),
            "https://example.com/root"
        );
        assert_eq!(
            resolve_location(&base, "//other.test/x").unwrap().as_str(),
            "https://other.test/x"
        );
        assert!(resolve_location(&base, "ftp://example.com/x").is_none());
        assert!(resolve_location(&base, "   ").is_none());
    }

    #[test]
    fn redirect_method_policies() {
        assert_eq!(redirect_method(&Method::Post, 301).0, Method::Get);
        assert!(redirect_method(&Method::Post, 301).1);
        assert_eq!(redirect_method(&Method::Post, 302), (Method::Get, true));
        assert_eq!(redirect_method(&Method::Put, 303), (Method::Get, true));
        assert_eq!(redirect_method(&Method::Head, 303), (Method::Head, false));
        assert_eq!(redirect_method(&Method::Post, 307), (Method::Post, false));
        assert_eq!(redirect_method(&Method::Post, 308), (Method::Post, false));
        assert_eq!(redirect_method(&Method::Get, 302), (Method::Get, false));
    }

    #[test]
    fn loop_tracker_detects_repeated_url_and_ignores_fragment() {
        let start = url("https://example.com/a");
        let mut tracker = RedirectTracker::new(&start);
        assert!(!tracker.visit(&url("https://example.com/a#frag")));
        assert!(tracker.visit(&url("https://example.com/b")));
        assert!(!tracker.visit(&url("https://example.com/b#other")));
    }

    #[test]
    fn cross_origin_strip_keeps_safe_headers() {
        let mut headers = vec![
            ("Authorization".to_string(), "Bearer x".to_string()),
            ("Cookie".to_string(), "a=1".to_string()),
            ("Proxy-Authorization".to_string(), "Basic y".to_string()),
            ("User-Agent".to_string(), "ua".to_string()),
            ("Referer".to_string(), "https://a/".to_string()),
        ];
        strip_cross_origin_headers(&mut headers);
        assert_eq!(
            headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            vec!["User-Agent", "Referer"]
        );
        let mut body_headers = vec![
            ("Content-Type".to_string(), "x".to_string()),
            ("Content-Length".to_string(), "1".to_string()),
            ("X-Keep".to_string(), "v".to_string()),
        ];
        strip_body_headers(&mut body_headers);
        assert_eq!(body_headers.len(), 1);
        assert_eq!(body_headers[0].0, "X-Keep");
    }
}
