//! URL extraction from pasted text (docs/rust-gpui/07-linkgrabber-and-crawler.md §2).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

const TRAILING_PUNCT: &[char] = &['.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '\'', '"'];

static SHARECODE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\[/?sharecode\]|</?sharecode>").expect("sharecode tag regex is valid")
});

static SHARECODE_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)sharecode:(?://)?((?:https?|ftps?)://|magnet:)")
        .expect("sharecode scheme regex is valid")
});

static EXPLICIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:(?:https?|ftps?)://[^\s<>"']+|magnet:\?[^\s<>"']+|jd://[^\s<>"']+|directhttp://[^\s<>"']+)"#,
    )
    .expect("explicit url regex is valid")
});

static PLAIN_HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:www\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}(?::\d{1,5})?(?:/[^\s<>"']*)?"#,
    )
    .expect("plain host regex is valid")
});

fn strip_sharecode_wrappers(text: &str) -> String {
    let cleaned = SHARECODE_TAG_RE.replace_all(text, " ");
    SHARECODE_SCHEME_RE.replace_all(&cleaned, "$1").into_owned()
}

fn trim_url(raw: &str) -> &str {
    let mut end = raw.len();
    // Never trim balanced closing parentheses inside paths.
    while let Some(ch) = raw[..end].chars().next_back() {
        if !TRAILING_PUNCT.contains(&ch) {
            break;
        }
        if ch == ')' && raw[..end].matches('(').count() > raw[..end].matches(')').count() {
            break;
        }
        if ch == ']' && raw[..end].matches('[').count() > raw[..end].matches(']').count() {
            break;
        }
        end -= ch.len_utf8();
    }
    raw[..end].trim()
}

const KNOWN_TLDS: &[&str] = &[
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "name",
    "pro",
    "io",
    "co",
    "me",
    "tv",
    "cc",
    "de",
    "uk",
    "fr",
    "es",
    "it",
    "nl",
    "be",
    "ch",
    "at",
    "se",
    "no",
    "fi",
    "dk",
    "pl",
    "ru",
    "ua",
    "br",
    "mx",
    "ar",
    "cl",
    "jp",
    "kr",
    "cn",
    "tw",
    "hk",
    "sg",
    "in",
    "au",
    "nz",
    "ca",
    "us",
    "za",
    "tr",
    "ir",
    "to",
    "xyz",
    "site",
    "online",
    "link",
    "click",
    "download",
    "app",
    "dev",
    "cloud",
    "store",
    "shop",
    "live",
    "news",
    "blog",
    "wiki",
    "test",
    "example",
    "invalid",
    "localhost",
];

fn has_known_tld(trimmed: &str) -> bool {
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    let host = host_port.split(':').next().unwrap_or(host_port);
    let Some(dot) = host.rfind('.') else {
        return false;
    };
    let tld = host[dot + 1..].to_ascii_lowercase();
    KNOWN_TLDS.contains(&tld.as_str())
}

fn candidate_url(token: &str, plain: bool) -> Option<String> {
    let trimmed = trim_url(token);
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("magnet:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ftps://")
        || lower.starts_with("jd://")
        || lower.starts_with("directhttp://")
    {
        return Some(trimmed.to_string());
    }
    if !plain {
        return None;
    }
    // Plain host variants require a path, an explicit www prefix, or a known URL TLD
    // (the TLD heuristic keeps ordinary filenames like `movie.mkv` out of results).
    let has_path = trimmed.contains('/');
    let has_www = lower.starts_with("www.");
    if !(has_path || has_www || has_known_tld(trimmed)) {
        return None;
    }
    Some(format!("http://{trimmed}"))
}

/// Extract links from mixed text in discovery order.
///
/// Scans `http(s)://`, `ftp(s)://`, `magnet:`, `jd://`, `directhttp://` and plain host/path
/// variants; sharecode wrapper tags/schemes are stripped first. Empty input yields no links.
pub fn extract_urls(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let cleaned = strip_sharecode_wrappers(text);
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut explicit_spans: Vec<(usize, usize)> = Vec::new();

    for m in EXPLICIT_RE.find_iter(&cleaned) {
        if let Some(url) = candidate_url(m.as_str(), false) {
            found.push((m.start(), url));
        }
        explicit_spans.push((m.start(), m.end()));
    }

    for m in PLAIN_HOST_RE.find_iter(&cleaned) {
        let overlaps = explicit_spans
            .iter()
            .any(|(start, end)| m.start() < *end && m.end() > *start);
        if overlaps {
            continue;
        }
        if let Some(url) = candidate_url(m.as_str(), true) {
            found.push((m.start(), url));
        }
    }

    found.sort_by_key(|(pos, _)| *pos);
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(found.len());
    for (_, url) in found {
        if !seen.contains(&url) {
            seen.insert(url.clone());
            out.push(url);
        }
    }
    out
}

/// Extract `file://` URIs from pasted text in discovery order.
pub fn extract_file_uris(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for token in text.split_whitespace() {
        let trimmed = trim_url(token);
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("file://") && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Normalize a `file://` URI to a local filesystem path.
///
/// Handles `file:///?...`, `file://localhost/...` and percent-encoded paths.
pub fn file_uri_to_path(uri: &str) -> Option<std::path::PathBuf> {
    let original = uri.trim();
    let lower = original.to_ascii_lowercase();
    let rest = lower.strip_prefix("file://")?;
    let original_rest = &original[7..];
    let after_authority = if rest.starts_with('/') {
        // Empty authority: file:///path or file:///? variants.
        original_rest.to_string()
    } else if rest.starts_with("localhost") {
        original_rest["localhost".len()..].to_string()
    } else {
        return None;
    };
    let normalized = format!("file://{after_authority}");
    let url = url::Url::parse(&normalized).ok()?;
    if url.scheme() != "file" {
        return None;
    }
    url.to_file_path().ok()
}
