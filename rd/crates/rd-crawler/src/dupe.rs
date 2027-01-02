//! URL normalization for dupe detection (docs/rust-gpui/07-linkgrabber-and-crawler.md §9).

use std::fmt::Write;

use url::Url;

/// Normalize a URL into the cross-list dupe key.
///
/// `http` and `https` are treated as the same link when the host and port match; scheme and
/// host are lowercased, path percent escapes are decoded for comparison, and query/fragment
/// bytes are preserved.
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
    let mut out = String::with_capacity(trimmed.len());
    if !matches!(scheme.as_str(), "http" | "https") {
        out.push_str(&scheme);
        out.push_str("://");
    }
    out.push_str(&host);
    if let Some(port) = url.port() {
        let _ = write!(out, ":{port}");
    }
    out.push_str(&decode_percent(url.path()));
    if let Some(query) = url.query() {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = url.fragment() {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

fn decode_percent(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|b| hex_value(*b)),
                bytes.get(index + 2).and_then(|b| hex_value(*b)),
            ) {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// True when `other` is the same normalized link as `raw`.
pub fn is_dupe(raw: &str, other: &str) -> bool {
    normalize_url_key(raw) == normalize_url_key(other)
}
