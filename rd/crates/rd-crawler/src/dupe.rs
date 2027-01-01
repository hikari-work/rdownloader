//! URL normalization for dupe detection (docs/rust-gpui/07-linkgrabber-and-crawler.md §9).

use url::Url;

/// Normalize a URL into the cross-list dupe key.
///
/// `http` and `https` are treated as the same link when the host and port match; scheme and
/// host are lowercased while path, query and fragment bytes are preserved.
pub fn normalize_url_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(url) = Url::parse(trimmed) else {
        return trimmed.to_ascii_lowercase();
    };
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = url.path();
    let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
    let fragment = url.fragment().map(|f| format!("#{f}")).unwrap_or_default();
    match scheme.as_str() {
        "http" | "https" => format!("{host}{port}{path}{query}{fragment}"),
        _ => format!("{scheme}://{host}{port}{path}{query}{fragment}"),
    }
}

/// True when `other` is the same normalized link as `raw`.
pub fn is_dupe(raw: &str, other: &str) -> bool {
    normalize_url_key(raw) == normalize_url_key(other)
}
