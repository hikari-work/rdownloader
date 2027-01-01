//! Regex-based HTML helpers: link extraction, media detection and form parsing.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

/// URL class detected from the link path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Plain HTTP(S) or FTP link.
    Generic,
    /// HLS playlist (`.m3u8`).
    M3u8,
    /// MPEG-DASH manifest (`.mpd`).
    Mpd,
}

/// HTML attribute the link was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkAttr {
    /// `href`
    Href,
    /// `src`
    Src,
    /// `action`
    Action,
}

/// One link discovered in HTML, resolved against the page URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    /// Absolute URL.
    pub url: String,
    /// Media class derived from the URL path.
    pub kind: LinkKind,
    /// Attribute the link came from.
    pub attr: LinkAttr,
}

/// Parsed HTML form: action, method and submittable inputs in document order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedForm {
    /// Raw `action` attribute (may be relative or empty).
    pub action: String,
    /// Uppercase HTTP method; defaults to `GET`.
    pub method: String,
    /// `(name, value)` pairs in document order.
    pub inputs: Vec<(String, String)>,
}

/// Detect HLS/DASH media kind from the URL path.
pub fn detect_media_kind(url: &Url) -> LinkKind {
    let path = url.path().to_ascii_lowercase();
    if path.ends_with(".m3u8") {
        LinkKind::M3u8
    } else if path.ends_with(".mpd") {
        LinkKind::Mpd
    } else {
        LinkKind::Generic
    }
}

static ATTR_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))"#)
        .expect("html attribute regex is valid")
});

/// Extract `href`/`src`/`action` links from HTML in document order, resolved against `base`.
///
/// Only `http`, `https`, `ftp` and `magnet` results are kept; duplicates collapse to the first.
pub fn extract_html_links(html: &str, base: &Url) -> Vec<ExtractedLink> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for caps in ATTR_LINK_RE.captures_iter(html) {
        let Some(attr_match) = caps.get(1) else {
            continue;
        };
        let Some(raw_match) = caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4)) else {
            continue;
        };
        let raw = unescape_html(raw_match.as_str()).trim().to_string();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("mailto:")
            || lower.starts_with("data:")
            || lower.starts_with("tel:")
        {
            continue;
        }
        let Ok(resolved) = base.join(&raw) else {
            continue;
        };
        if !matches!(resolved.scheme(), "http" | "https" | "ftp" | "magnet") {
            continue;
        }
        let url = resolved.to_string();
        if !seen.insert(url.clone()) {
            continue;
        }
        let attr = match attr_match.as_str().to_ascii_lowercase().as_str() {
            "src" => LinkAttr::Src,
            "action" => LinkAttr::Action,
            _ => LinkAttr::Href,
        };
        out.push(ExtractedLink {
            url,
            kind: detect_media_kind(&resolved),
            attr,
        });
    }
    out
}

static FORM_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form block regex is valid")
});

static INPUT_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<input\b([^>]*)>").expect("input tag regex is valid"));

static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
        .expect("tag attribute regex is valid")
});

static DISABLED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdisabled\b").expect("disabled attr regex is valid"));

static CHECKED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bchecked\b").expect("checked attr regex is valid"));

/// Parse the first `<form>` in `html`.
pub fn parse_html_form(html: &str) -> Option<ParsedForm> {
    parse_html_form_matching(html, None)
}

/// Parse the first `<form>` whose full markup matches `selector` (or the first form when `None`).
pub fn parse_html_form_matching(html: &str, selector: Option<&Regex>) -> Option<ParsedForm> {
    for caps in FORM_BLOCK_RE.captures_iter(html) {
        let Some(whole) = caps.get(0) else {
            continue;
        };
        if let Some(selector) = selector {
            if !selector.is_match(whole.as_str()) {
                continue;
            }
        }
        let attrs = parse_tag_attrs(caps.get(1).map_or("", |m| m.as_str()));
        let action = attrs.get("action").cloned().unwrap_or_default();
        let method = attrs
            .get("method")
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "GET".to_string());
        let inner = caps.get(2).map_or("", |m| m.as_str());
        let mut inputs = Vec::new();
        for input_caps in INPUT_TAG_RE.captures_iter(inner) {
            let Some(tag) = input_caps.get(1) else {
                continue;
            };
            let tag_str = tag.as_str();
            if DISABLED_RE.is_match(tag_str) {
                continue;
            }
            let attrs = parse_tag_attrs(tag_str);
            let Some(name) = attrs.get("name").filter(|n| !n.is_empty()) else {
                continue;
            };
            let kind = attrs
                .get("type")
                .map(|t| t.to_ascii_lowercase())
                .unwrap_or_else(|| "text".to_string());
            if matches!(
                kind.as_str(),
                "submit" | "reset" | "button" | "image" | "file"
            ) {
                continue;
            }
            if matches!(kind.as_str(), "checkbox" | "radio") && !CHECKED_RE.is_match(tag_str) {
                continue;
            }
            let value = attrs.get("value").cloned().unwrap_or_default();
            inputs.push((name.clone(), value));
        }
        return Some(ParsedForm {
            action,
            method,
            inputs,
        });
    }
    None
}

fn parse_tag_attrs(source: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    for caps in ATTR_RE.captures_iter(source) {
        let Some(name) = caps.get(1) else {
            continue;
        };
        let Some(value) = caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4)) else {
            continue;
        };
        attrs.insert(
            name.as_str().to_ascii_lowercase(),
            unescape_html(value.as_str()),
        );
    }
    attrs
}

fn unescape_html(input: &str) -> String {
    input
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}
