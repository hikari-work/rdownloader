//! Generic HTTP directory index crawler: port of
//! `jd/plugins/decrypter/GenericHTTPDirectoryIndexCrawler.java` and
//! `org/jdownloader/plugins/components/abstractGenericHTTPDirectoryIndexCrawler.java`.

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use super::generic_common::{check_cancel, crawled_link};
use crate::html;
use crate::http_util::map_http_error;

/// Stable GenericHTTPDirectoryIndexCrawler plugin id.
pub const DIRECTORY_INDEX_ID: &str = "decrypter:GenericHTTPDirectoryIndexCrawler";

/// Virtual URL prefix produced by the deep inspector and recursive folder links.
pub const DIRECTORY_INDEX_PREFIX: &str = "jd://directoryindex://";

/// Legacy URL pattern from the annotation.
const DIRECTORY_INDEX_PATTERN: &str = r"jd://directoryindex://.+";

// Legacy `SiteTemplate.GenericHTTPDirectoryIndex` behaviors:
// Apache, Lighttpd, Nginx, Caddy listing parsers plus an IIS/simple fallback.
static APACHE_ROW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)<a href="([^"]+)">[^<]*</a>\s*</td><td align="right">\d{4}-\d{2}-\d{2} \d{2}:\d{2}\s*</td><td align="right">[ ]*([0-9\.]*?[BMGKT]?|-)\s*</td>"#,
    )
    .expect("apache directory row regex compiles")
});
static LIGHTTPD_ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<tr(.*?)</tr>").expect("lighttpd row regex compiles"));
static LIGHTTPD_HREF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<a[^>]*href\s*=\s*"(.*?)""#).expect("lighttpd href regex compiles")
});
static LIGHTTPD_SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*"s"[^>]*>\s*([0-9\.KMGTB]*?|-\s*&nbsp;)\s*<"#)
        .expect("lighttpd size regex compiles")
});
static LIGHTTPD_MODIFIED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*"m"[^>]*>\s*([a-zA-Z0-9 :-]+)\s*<"#)
        .expect("lighttpd modified regex compiles")
});
static LIGHTTPD_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*"t"[^>]*>\s*(.*?)\s*<"#).expect("lighttpd type regex compiles")
});
static NGINX_ROW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<a href="([^"]+)">([^>]+)</a>(?:\s*[a-zA-Z0-9 :-]+)\s+(\d+|-)\s*[\r\n]"#)
        .expect("nginx directory row regex compiles")
});
static CADDY_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)>\s*Folder Path\s*</div>\s*<h\d>\s*<a[^>]*href\s*=\s*"([^"]*)"[^>]*>\s*(/[^<]*?)\s*<"#,
    )
    .expect("caddy path regex compiles")
});
static CADDY_ROW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<tr\s*class\s*=\s*"file"[^>]*>\s*(.*?)\s*</tr>"#)
        .expect("caddy row regex compiles")
});
static CADDY_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<span\s*class\s*=\s*"name"[^>]*>\s*(.*?)\s*</span>"#)
        .expect("caddy name regex compiles")
});
static CADDY_SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<td\s*class\s*=\s*"size"[^>]*data-size\s*=\s*"(\d+)""#)
        .expect("caddy size regex compiles")
});
static CADDY_DASH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<td>\s*(&mdash;)\s*</td>"#).expect("caddy dash regex compiles")
});
static CADDY_TIMESTAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<td\s*class\s*=\s*"timestamp[^"]*"[^>]*>\s*<time\s*(.*?)\s*</time>\s*</td"#)
        .expect("caddy timestamp regex compiles")
});
static ANCHOR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").expect("anchor regex compiles"));
static HREF_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
        .expect("href attr regex compiles")
});
static INDEX_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<(?:title|h\d)>\s*Index of\s*(/[^<]*)\s*</(?:title|h\d)>")
        .expect("index title regex compiles")
});
static SIZE_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(\d+(?:[.,]\d+)?)([kmgt]?)(?:i?b)?$").expect("size token regex compiles")
});
static PERCENT_ESCAPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%[0-9A-Fa-f]{2}").expect("percent regex compiles"));

/// Manifest for `GenericHTTPDirectoryIndexCrawler`.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: DIRECTORY_INDEX_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericHTTPDirectoryIndexCrawler".to_string(),
        display_name: Some("GenericHTTPDirectoryIndexCrawler".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![DIRECTORY_INDEX_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectoryEntry {
    url: String,
    name: String,
    is_folder: bool,
    size: Option<i64>,
}

fn parse_size_str(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "-" {
        return None;
    }
    let last = raw.split_whitespace().last().unwrap_or(raw);
    let captures = SIZE_TOKEN_RE.captures(last)?;
    let value: f64 = captures[1].replace(',', ".").parse().ok()?;
    let multiplier = match captures[2].to_ascii_lowercase().as_str() {
        "k" => 1024.0,
        "m" => 1024.0_f64.powi(2),
        "g" => 1024.0_f64.powi(3),
        "t" => 1024.0_f64.powi(4),
        _ => 1.0,
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    Some(bytes.round() as i64)
}

fn decode_directory_path(raw: &str) -> String {
    let decoded = html::html_unescape(raw.trim());
    if PERCENT_ESCAPE_RE.is_match(&decoded) {
        html::percent_decode(&decoded)
    } else {
        decoded
    }
}

fn current_directory_path(html_text: &str) -> Option<String> {
    let captures = INDEX_TITLE_RE.captures(html_text)?;
    Some(decode_directory_path(captures.get(1)?.as_str()))
}

fn path_from_url(url: &Url) -> String {
    html::percent_decode(url.path())
}

fn resolve_entry(
    base: &Url,
    href: &str,
    is_folder: bool,
    size: Option<i64>,
) -> Option<DirectoryEntry> {
    let href = html::html_unescape(href);
    let href = href.trim();
    if href.is_empty() {
        return None;
    }
    let resolved = base.join(href).ok()?;
    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }
    Some(DirectoryEntry {
        url: resolved.to_string(),
        name: href
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(href)
            .to_string(),
        is_folder,
        size,
    })
}

fn is_parent_link(href: &str, text: &str, base: &Url, resolved: &Url) -> bool {
    let href = href.trim();
    if href == ".." || href == "../" || href.starts_with("../") {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("parent directory") || lower.contains("[to parent") {
        return true;
    }
    let base_path = base.path().trim_end_matches('/');
    if base_path.is_empty() {
        return false;
    }
    let Some((parent, _)) = base_path.rsplit_once('/') else {
        return false;
    };
    let parent_path = format!("{parent}/");
    resolved.path() == parent_path || resolved.path() == parent_path.trim_end_matches('/')
}

fn is_sort_link(href: &str) -> bool {
    let href = href.trim();
    if href.starts_with('?') || href.starts_with('&') {
        return true;
    }
    let lower = href.to_ascii_lowercase();
    lower.contains("?c=")
        || lower.contains("&c=")
        || lower.contains("?o=")
        || lower.contains("sort=")
}

fn filter_entry(
    base: &Url,
    href: &str,
    text: &str,
    entry: DirectoryEntry,
) -> Option<DirectoryEntry> {
    if is_sort_link(href) {
        return None;
    }
    let Ok(resolved) = Url::parse(&entry.url) else {
        return None;
    };
    if resolved == *base || is_parent_link(href, text, base, &resolved) {
        return None;
    }
    Some(entry)
}

fn parse_apache(html_text: &str, base: &Url, _path: &str) -> Option<Vec<DirectoryEntry>> {
    let mut matched = false;
    let mut entries = Vec::new();
    for captures in APACHE_ROW_RE.captures_iter(html_text) {
        matched = true;
        let href = captures.get(1).map_or("", |m| m.as_str());
        if href.starts_with("../") {
            continue;
        }
        let size_raw = captures.get(2).map_or("-", |m| m.as_str()).trim();
        let is_folder = size_raw == "-";
        let size = if is_folder {
            None
        } else {
            parse_size_str(size_raw)
        };
        if let Some(entry) = resolve_entry(base, href, is_folder, size) {
            if let Some(entry) = filter_entry(base, href, href, entry) {
                entries.push(entry);
            }
        }
    }
    matched.then_some(entries)
}

fn parse_lighttpd(html_text: &str, base: &Url, _path: &str) -> Option<Vec<DirectoryEntry>> {
    let mut entries = Vec::new();
    for row in LIGHTTPD_ROW_RE.captures_iter(html_text) {
        let row_text = row.get(1).map_or("", |m| m.as_str());
        let Some(mut name) = LIGHTTPD_HREF_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| html::html_unescape(m.as_str()).trim().to_string())
        else {
            continue;
        };
        let size_raw = LIGHTTPD_SIZE_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string());
        let modified = LIGHTTPD_MODIFIED_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string());
        let entry_type = LIGHTTPD_TYPE_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string());
        let (Some(mut size_raw), Some(modified), Some(entry_type)) =
            (size_raw, modified, entry_type)
        else {
            continue;
        };
        if name.is_empty() || size_raw.is_empty() || modified.is_empty() || entry_type.is_empty() {
            continue;
        }
        if name.starts_with("../") {
            continue;
        }
        if size_raw == "- &nbsp;" {
            size_raw = "-".to_string();
        }
        if entry_type.eq_ignore_ascii_case("Directory") {
            size_raw = "-".to_string();
            if name.ends_with('/') {
                name.pop();
            }
        }
        let is_folder = size_raw == "-";
        let size = if is_folder {
            None
        } else {
            parse_size_str(&size_raw)
        };
        if let Some(entry) = resolve_entry(base, &name, is_folder, size) {
            if let Some(entry) = filter_entry(base, &name, &entry_type, entry) {
                entries.push(entry);
            }
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn parse_nginx(html_text: &str, base: &Url, _path: &str) -> Option<Vec<DirectoryEntry>> {
    let mut entries = Vec::new();
    for captures in NGINX_ROW_RE.captures_iter(html_text) {
        let href = captures.get(1).map_or("", |m| m.as_str());
        let size_raw = captures.get(3).map_or("-", |m| m.as_str());
        let is_folder = href.ends_with('/') || size_raw == "-";
        let size = if is_folder {
            None
        } else {
            parse_size_str(size_raw)
        };
        if let Some(entry) = resolve_entry(base, href, is_folder, size) {
            if let Some(entry) = filter_entry(base, href, href, entry) {
                entries.push(entry);
            }
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn parse_caddy(html_text: &str, base: &Url) -> Option<Vec<DirectoryEntry>> {
    let path_captures = CADDY_PATH_RE.captures(html_text)?;
    let _path = decode_directory_path(path_captures.get(2)?.as_str());
    let mut entries = Vec::new();
    for row in CADDY_ROW_RE.captures_iter(html_text) {
        let row_text = row.get(1).map_or("", |m| m.as_str());
        let name = CADDY_NAME_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| html::html_unescape(m.as_str()).trim().to_string());
        let size_data = CADDY_SIZE_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .or_else(|| {
                CADDY_DASH_RE
                    .captures(row_text)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_string())
            });
        let timestamp = CADDY_TIMESTAMP_RE
            .captures(row_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string());
        let (Some(mut name), Some(mut size_raw), Some(timestamp)) = (name, size_data, timestamp)
        else {
            continue;
        };
        if name.is_empty() || size_raw.is_empty() || timestamp.is_empty() {
            continue;
        }
        if size_raw == "&mdash;" {
            size_raw = "-".to_string();
        }
        let mut is_folder = false;
        if name.ends_with('/') {
            is_folder = true;
            size_raw = "-".to_string();
            name.pop();
        }
        if size_raw == "-" {
            is_folder = true;
        }
        let size = if is_folder {
            None
        } else {
            parse_size_str(&size_raw)
        };
        if let Some(entry) = resolve_entry(base, &name, is_folder, size) {
            if let Some(entry) = filter_entry(base, &name, &name, entry) {
                entries.push(entry);
            }
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn is_folder_from_context(href: &str, text: &str, tail: &str) -> bool {
    let lower_tail = tail.to_ascii_lowercase();
    let directory_marker = lower_tail.contains("[dir]");
    let has_dash_token = tail
        .split_whitespace()
        .any(|token| token.trim_matches(['|', ',', ';', '[', ']']) == "-");
    href.trim_end_matches('?').ends_with('/')
        || text.trim().ends_with('/')
        || directory_marker
        || has_dash_token
}

fn parse_size_tokens(tail: &str) -> Option<i64> {
    let mut found = None;
    for token in tail.split_whitespace() {
        let token =
            token.trim_matches(|c: char| matches!(c, '|' | ',' | ';' | '[' | ']' | '(' | ')'));
        if token.is_empty() || token.starts_with('-') && token != "-" || token.contains(':') {
            continue;
        }
        if let Some(size) = parse_size_str(token) {
            found = Some(size);
        }
    }
    found
}

/// IIS and simple listings that expose `<a href>` entries without the recognized
/// Apache/Nginx/Lighttpd/Caddy table layouts.
fn parse_simple(html_text: &str, base: &Url) -> Vec<DirectoryEntry> {
    let anchors: Vec<_> = ANCHOR_RE.captures_iter(html_text).collect();
    let mut entries = Vec::new();
    for (index, captures) in anchors.iter().enumerate() {
        let attrs = captures.get(1).map_or("", |m| m.as_str());
        let inner = captures.get(2).map_or("", |m| m.as_str());
        let Some(href) = HREF_ATTR_RE
            .captures(attrs)
            .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            .map(|m| html::html_unescape(m.as_str()).trim().to_string())
        else {
            continue;
        };
        let lower_href = href.to_ascii_lowercase();
        if href.is_empty()
            || href.starts_with('#')
            || lower_href.starts_with("javascript:")
            || lower_href.starts_with("mailto:")
            || lower_href.starts_with("data:")
            || is_sort_link(&href)
        {
            continue;
        }
        let text = html::strip_tags(inner);
        let Some(match_end) = captures.get(0).map(|m| m.end()) else {
            continue;
        };
        let limit = anchors
            .get(index + 1)
            .and_then(|next| next.get(0))
            .map_or(html_text.len(), |m| m.start())
            .min(match_end.saturating_add(300));
        let tail_raw = &html_text[match_end..limit.min(html_text.len())];
        let tail_cut = tail_raw.split(['\n', '\r']).next().unwrap_or(tail_raw);
        let tail = html::strip_tags(tail_cut);
        let combined = format!("{text} {tail}");
        let is_folder = is_folder_from_context(&href, &text, &tail);
        let size = if is_folder {
            None
        } else {
            parse_size_tokens(&tail)
        };
        if let Some(mut entry) = resolve_entry(base, &href, is_folder, size) {
            if entry.name.is_empty() {
                entry.name = text.trim().to_string();
            }
            if let Some(filtered) = filter_entry(base, &href, &combined, entry) {
                entries.push(filtered);
            }
        }
    }
    entries
}

/// Parse an HTTP directory listing body into entries with resolved URLs.
fn parse_directory_listing(html_text: &str, base: &Url) -> Vec<DirectoryEntry> {
    let path = current_directory_path(html_text).unwrap_or_else(|| path_from_url(base));
    let parsed = parse_apache(html_text, base, &path)
        .or_else(|| parse_lighttpd(html_text, base, &path))
        .or_else(|| parse_nginx(html_text, base, &path))
        .or_else(|| parse_caddy(html_text, base))
        .unwrap_or_default();
    if !parsed.is_empty() {
        return parsed;
    }
    parse_simple(html_text, base)
}

fn looks_direct_download(resp: &rd_http::Response) -> bool {
    if resp.content_disposition_filename().is_some() {
        return true;
    }
    match resp.header("content-type") {
        Some(content_type) => {
            let lower = content_type.to_ascii_lowercase();
            !lower.contains("html") && !lower.contains("xhtml")
        }
        None => false,
    }
}

fn directory_profile() -> rd_http::BrowserProfile {
    let mut profile = rd_http::BrowserProfile::new();
    for status in 400..=599u16 {
        profile.allow_status(status);
    }
    profile
}

fn relative_folder(url: &Url) -> Option<String> {
    let path = html::percent_decode(url.path());
    let index = path.rfind('/')?;
    let folder = &path[..index];
    (!folder.is_empty()).then(|| folder.to_string())
}

/// Decrypter crawling `jd://directoryindex://` virtual links recursively.
pub struct GenericHTTPDirectoryIndexCrawler {
    id: PluginId,
}

impl Default for GenericHTTPDirectoryIndexCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericHTTPDirectoryIndexCrawler {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericHTTPDirectoryIndexCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let raw = input.url.trim();
        let without_prefix = if raw
            .get(..DIRECTORY_INDEX_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(DIRECTORY_INDEX_PREFIX))
        {
            &raw[DIRECTORY_INDEX_PREFIX.len()..]
        } else {
            raw
        };
        let target = Url::parse(without_prefix.trim()).map_err(|_| {
            PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "invalid directory index url",
            )
        })?;
        if !matches!(target.scheme(), "http" | "https") {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "directory index requires an http url",
            ));
        }
        let mut profile = directory_profile();
        let response = cx
            .http
            .request(&mut profile, RequestSpec::get(target))
            .await
            .map_err(map_http_error)?;
        check_cancel(cx)?;
        let status = response.status;
        let www_auth = response.header("www-authenticate").is_some();
        if matches!(status, 401 | 403) && www_auth {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Password,
                "directory index requires authentication",
            ));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                format!("directory index returned status {status}"),
            ));
        }
        let final_url = response.url.clone();
        let content_length = response
            .content_length()
            .and_then(|length| i64::try_from(length).ok());
        let disposition = response.content_disposition_filename();
        let direct = looks_direct_download(&response);
        if direct {
            let host = final_url
                .host_str()
                .map(str::to_string)
                .unwrap_or_else(|| "directhttp".to_string());
            let mut link = crawled_link(0, final_url.as_str(), PluginId::hoster(&host), cx)
                .ok_or_else(|| {
                    PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid direct url")
                })?;
            link.name = disposition
                .map(|name| html::sanitize_filename(&name))
                .or_else(|| rd_core::url_file_name(final_url.as_str()))
                .unwrap_or_else(|| html::UNKNOWN_FILENAME.to_string());
            link.size = content_length;
            link.availability = Availability::Online;
            if let Some(folder) = relative_folder(&final_url) {
                link.properties.insert(
                    "relativeDownloadFolderPath".to_string(),
                    serde_json::Value::String(folder),
                );
            }
            cx.distribute(vec![link]);
            return Ok(());
        }
        let body = response.body.text().await.map_err(map_http_error)?;
        check_cancel(cx)?;
        let path = current_directory_path(&body).unwrap_or_else(|| path_from_url(&final_url));
        let entries = parse_directory_listing(&body, &final_url);
        let mut seen = HashSet::new();
        let mut links = Vec::new();
        for entry in entries {
            if !seen.insert(entry.url.clone()) {
                continue;
            }
            check_cancel(cx)?;
            let (raw_url, plugin_id, name) = if entry.is_folder {
                (
                    format!("{DIRECTORY_INDEX_PREFIX}{}", entry.url),
                    PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"),
                    entry.name.clone(),
                )
            } else {
                let host = Url::parse(&entry.url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_string))
                    .unwrap_or_else(|| "directhttp".to_string());
                let name = rd_core::url_file_name(&entry.url).unwrap_or_else(|| entry.name.clone());
                (entry.url.clone(), PluginId::hoster(&host), name)
            };
            let Some(mut link) = crawled_link(links.len(), &raw_url, plugin_id, cx) else {
                continue;
            };
            if !name.trim().is_empty() {
                link.name = name;
            }
            if !entry.is_folder {
                link.size = entry.size;
                link.availability = Availability::Online;
            }
            link.properties.insert(
                "relativeDownloadFolderPath".to_string(),
                serde_json::Value::String(path.clone()),
            );
            links.push(link);
        }
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse, Method};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    fn directory_url(url: &str) -> String {
        format!("{DIRECTORY_INDEX_PREFIX}{url}")
    }

    #[tokio::test]
    async fn manifest_and_virtual_prefix() {
        let manifest = manifest();
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        manifest.validate().expect("manifest validates");
        assert!(manifest.url_patterns[0].starts_with("jd://directoryindex://"));
    }

    #[tokio::test]
    async fn parses_apache_listing_folders_files_and_filters_parent() {
        let page = r#"<html><head><title>Index of /files/</title></head><body>
<table>
<tr><th><a href="?C=N;O=D">Name</a></th></tr>
<tr><td><a href="../">Parent Directory</a></td><td align="right">-</td><td align="right">-</td></tr>
<tr><td><a href="sub/">sub</a></td><td align="right">2024-01-01 12:00</td><td align="right">-</td></tr>
<tr><td><a href="a.zip">a.zip</a></td><td align="right">2024-01-01 12:00</td><td align="right">1.5K</td></tr>
<tr><td><a href="a.zip">a.zip</a></td><td align="right">2024-01-01 12:00</td><td align="right">1.5K</td></tr>
</table></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/files/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text(page),
        );
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/files/")),
                &mut cx,
            )
            .await
            .expect("apache listing");
        let links = harness.links();
        assert_eq!(links.len(), 2, "duplicate and parent links filtered");
        assert_eq!(
            links[0].url,
            "jd://directoryindex://https://host.test/files/sub/"
        );
        assert_eq!(
            links[0].plugin_id,
            PluginId::decrypter("GenericHTTPDirectoryIndexCrawler")
        );
        assert_eq!(links[1].url, "https://host.test/files/a.zip");
        assert_eq!(links[1].name, "a.zip");
        assert_eq!(links[1].size, Some(1536));
        assert_eq!(links[1].availability, Availability::Online);
        assert_eq!(
            links[1]
                .properties
                .get("relativeDownloadFolderPath")
                .and_then(serde_json::Value::as_str),
            Some("/files/")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn parses_nginx_listing_recursively() {
        let page = r#"<html><head><title>Index of /pub/</title></head><body><pre>
<a href="../">../</a>
<a href="sub/">sub/</a> 2024-01-01 12:00 -
<a href="movie.mkv">movie.mkv</a> 2024-01-01 12:00 2048
</pre></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/pub/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text(page),
        );
        harness.expect(
            Method::Get,
            "https://host.test/pub/sub/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html><head><title>Index of /pub/sub/</title></head></html>"),
        );
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/pub/")),
                &mut cx,
            )
            .await
            .expect("nginx listing");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0].url,
            "jd://directoryindex://https://host.test/pub/sub/"
        );
        assert_eq!(links[1].url, "https://host.test/pub/movie.mkv");
        assert_eq!(links[1].size, Some(2048));

        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/pub/sub/")),
                &mut cx,
            )
            .await
            .expect("recursive crawl");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn parses_lighttpd_and_caddy_listings() {
        let lighttpd = r#"<html><head><title>Index of /l/</title></head><body>
<tr><td class="n"><a href="file.zip">file.zip</a></td><td class="m">2024-01-01 12:00</td><td class="s">2K</td><td class="t">application/zip</td></tr>
<tr><td class="n"><a href="sub/">sub/</a></td><td class="m">2024-01-01 12:00</td><td class="s">- &nbsp;</td><td class="t">Directory</td></tr>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/l/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text(lighttpd),
        );
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/l/")),
                &mut cx,
            )
            .await
            .expect("lighttpd");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://host.test/l/file.zip");
        assert_eq!(links[0].size, Some(2048));
        assert_eq!(
            links[1].url,
            "jd://directoryindex://https://host.test/l/sub"
        );

        let caddy = r#"<html><body><div>Folder Path</div><h1><a href="/c/">/c/</a></h1>
<table>
<tr class="file"><td><span class="name">c.bin</span></td><td class="size" data-size="4096">4K</td><td class="timestamp"><time>2024-01-01</time></td></tr>
</table></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/c/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text(caddy),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/c/")),
                &mut cx,
            )
            .await
            .expect("caddy");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://host.test/c/c.bin");
        assert_eq!(links[0].size, Some(4096));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn parses_iis_and_simple_html_listings() {
        let iis = r#"<html><head><title>Index of /iis/</title></head><body><pre>
<A HREF="/iis/">[To Parent Directory]</A>
<A HREF="/iis/file.iso">file.iso</A> 01-Jan-2024 10:00 123456
<A HREF="/iis/dir/">dir</A> 01-Jan-2024 10:00 [DIR]
</pre></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/iis/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text(iis),
        );
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/iis/")),
                &mut cx,
            )
            .await
            .expect("iis");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://host.test/iis/file.iso");
        assert_eq!(links[0].size, Some(123456));
        assert_eq!(
            links[1].url,
            "jd://directoryindex://https://host.test/iis/dir/"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handles_direct_file_and_error_mappings() {
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/files/direct.bin",
            FixtureResponse::ok()
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", "42"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/files/direct.bin")),
                &mut cx,
            )
            .await
            .expect("direct file");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://host.test/files/direct.bin");
        assert_eq!(links[0].name, "direct.bin");
        assert_eq!(links[0].size, Some(42));
        harness.assert_all_consumed();

        let auth = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        auth.expect(
            Method::Get,
            "https://host.test/private/",
            FixtureResponse::new(401).header("WWW-Authenticate", "Basic realm=\"x\""),
        );
        let mut cx = auth.context();
        let err = plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/private/")),
                &mut cx,
            )
            .await
            .expect_err("password");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        );
        auth.assert_all_consumed();

        let missing = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        missing.expect(
            Method::Get,
            "https://host.test/missing/",
            FixtureResponse::new(404).text("not found"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/missing/")),
                &mut cx,
            )
            .await
            .expect_err("missing");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        missing.assert_all_consumed();
    }

    #[tokio::test]
    async fn non_listing_html_emits_nothing() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericHTTPDirectoryIndexCrawler"));
        harness.expect(
            Method::Get,
            "https://host.test/page/",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html><body><p>plain page</p></body></html>"),
        );
        let plugin = GenericHTTPDirectoryIndexCrawler::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new(directory_url("https://host.test/page/")),
                &mut cx,
            )
            .await
            .expect("plain page");
        assert!(harness.links().is_empty());
        harness.assert_all_consumed();
    }
}
