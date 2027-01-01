//! Shared helpers for the Tier 2 media/social decrypter ports.
//!
//! Kept self-contained so the module compiles both when wired into `lib.rs` and when a
//! standalone integration-test harness includes it via `#[path]`.

use std::sync::LazyLock;
use std::time::Duration;

use rd_core::{Availability, CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec, Response};
use rd_plugin_api::{
    CrawlContext, DecrypterRetryReason, EntryKind, ManifestEntry, PluginError, PluginFeatures,
    PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

static HTTP_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:https?://|//)[^\s"'<>\\]+"#).expect("http link regex compiles")
});

/// Suggested browser user agent used by the legacy archive.org plugins.
pub const ARCHIVE_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36";

/// Build a native decrypter manifest for `id` (`decrypter:<Class>`).
pub fn manifest(
    id: &str,
    name: &str,
    url_patterns: Vec<String>,
    features: PluginFeatures,
) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        kind: PluginKind::Decrypter,
        name: name.to_string(),
        display_name: Some(name.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns,
        extensions: Vec::new(),
        features,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Browser profile with error statuses visible; 401/407 stay auth errors.
pub fn plugin_profile() -> BrowserProfile {
    let mut profile = BrowserProfile::new();
    for status in 400..=599u16 {
        if status != 401 && status != 407 {
            profile.allow_status(status);
        }
    }
    profile
}

/// Map transport failures onto the plugin error contract.
pub fn map_http_error(err: HttpError) -> PluginError {
    match err {
        HttpError::Cancelled => PluginError::stopped(),
        other => PluginError::retry(other.to_string(), Duration::from_secs(30)),
    }
}

/// Fail with the stop error when the crawl context was cancelled.
pub fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

/// Send a request through the crawl HTTP client, honoring cancellation.
pub async fn send(cx: &CrawlContext, req: RequestSpec) -> Result<Response, PluginError> {
    check_cancel(cx)?;
    let mut profile = plugin_profile();
    let resp = cx
        .http
        .request(&mut profile, req)
        .await
        .map_err(map_http_error)?;
    check_cancel(cx)?;
    Ok(resp)
}

/// Read a response body as UTF-8 text.
pub async fn response_text(resp: Response) -> Result<String, PluginError> {
    resp.body.text().await.map_err(map_http_error)
}

/// Decrypter error with a retry reason.
pub fn derr(reason: DecrypterRetryReason, message: impl Into<String>) -> PluginError {
    PluginError::decrypter(reason, message)
}

/// Decrypter error for an unparsable input URL.
pub fn invalid_url() -> PluginError {
    derr(DecrypterRetryReason::PluginDefect, "invalid url")
}

/// Parse an input URL or return the decrypter defect error.
pub fn parse_url(raw: &str) -> Result<Url, PluginError> {
    Url::parse(raw.trim()).map_err(|_| invalid_url())
}

/// Host part of a URL, lowercase without trailing dot.
pub fn host_of(url: &Url) -> Option<String> {
    url.host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
}

/// Hoster plugin id derived from a URL host.
pub fn hoster_for_url(raw: &str) -> PluginId {
    let Ok(url) = Url::parse(raw) else {
        return PluginId::hoster("unknown");
    };
    let host = host_of(&url).unwrap_or_else(|| url.scheme().to_string());
    PluginId::hoster(&host)
}

/// Build a crawled link with a deterministic id derived from `index`.
pub fn new_link(index: usize, url: &str, plugin_id: PluginId, cx: &CrawlContext) -> CrawledLink {
    CrawledLink::new(LinkId(index as u64 + 1), url, plugin_id, cx.clock.now_ms())
}

/// Decode common HTML entities.
pub fn html_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let Some(semi) = after.find(';').filter(|&i| i <= 10) else {
            out.push('&');
            rest = &after[1..];
            continue;
        };
        let entity = &after[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some(' '),
            _ => {
                if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a URL segment (`+` stays literal).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(high * 16 + low);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Reduce arbitrary header or page text to a safe single path segment.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        let ch = if ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        {
            '_'
        } else {
            ch
        };
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return "unknownFileName".to_string();
    }
    trimmed.to_string()
}

/// Last non-empty path segment of `raw`, percent-decoded and sanitized.
pub fn filename_from_url_str(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    let segment = url.path_segments()?.rfind(|segment| !segment.is_empty())?;
    let decoded = percent_decode(segment);
    let sanitized = sanitize_filename(&decoded);
    (sanitized != "unknownFileName").then_some(sanitized)
}

/// Percent-encode a component the same way JavaScript `encodeURIComponent` does.
pub fn encode_uri_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Extract HTTP(S) links from text or HTML in discovery order.
pub fn extract_http_links(text: &str, base: Option<&Url>) -> Vec<String> {
    let unescaped = html_unescape(text);
    let mut links = Vec::new();
    for matched in HTTP_LINK_RE.find_iter(&unescaped) {
        let raw = matched
            .as_str()
            .trim_end_matches(['.', ',', ';', ':', ')', ']', '}', '"', '\'']);
        if raw.is_empty() {
            continue;
        }
        let resolved = if raw.starts_with("//") {
            base.and_then(|base| base.join(raw).ok())
                .map(|url| url.to_string())
        } else {
            Url::parse(raw).ok().map(|url| url.to_string())
        };
        if let Some(link) = resolved {
            if link.starts_with("http://") || link.starts_with("https://") {
                links.push(link);
            }
        }
    }
    links
}

/// Walk a JSON value using legacy `walkJson`-like `a/b/0` paths.
pub fn json_walk<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('/') {
        if let Ok(index) = segment.parse::<usize>() {
            current = current.get(index)?;
        } else {
            current = current.get(segment)?;
        }
    }
    Some(current)
}

/// Convert a JSON scalar to its legacy `toString()` form.
pub fn json_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// `walkJson` followed by scalar conversion.
pub fn json_string(value: &Value, path: &str) -> Option<String> {
    json_walk(value, path).and_then(json_scalar)
}

/// `walkJson` followed by integer conversion (string or number).
pub fn json_i64(value: &Value, path: &str) -> Option<i64> {
    match json_walk(value, path)? {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// Parse `value` as a JSON document.
pub fn parse_json_text(text: &str) -> Result<Value, PluginError> {
    serde_json::from_str(text).map_err(|err| dlerr(format!("invalid json: {err}")))
}

fn dlerr(message: String) -> PluginError {
    derr(DecrypterRetryReason::PluginDefect, message)
}

/// Build a `CrawledLink` marked online with an explicit filename and optional size.
pub fn online_link(
    index: usize,
    raw_url: &str,
    name: Option<String>,
    size: Option<i64>,
    cx: &CrawlContext,
) -> CrawledLink {
    let plugin_id = hoster_for_url(raw_url);
    let mut link = new_link(index, raw_url, plugin_id, cx);
    if let Some(name) = name {
        link.name = name;
    }
    link.size = size;
    link.availability = Availability::Online;
    link
}
