//! `GenericYetiShareFolder` family engine driven by per-host config
//! (docs/rust-gpui/09-plugin-migration.md tier 0/1).
//!
//! Covers old-style numeric folders, new-style 32-hex folders and `shared/` keys for every legacy
//! `getPluginDomains()` group. Overlays can supply their own [`YetiFolderConfig`].

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::{Availability, Clock, CrawledLink, LinkId, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginErrorKind, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

/// Built-in plugin id name for the legacy YetiShare folder decrypter.
pub const YETI_FOLDER_ID: &str = "GenericYetiShareFolder";

/// Legacy `GenericYetiShareFolder.getPluginDomains()` groups, in legacy order.
pub const YETI_DOMAIN_GROUPS: &[&[&str]] = &[
    &["truefile.cc"],
    &["devdrive.cloud"],
    &["fhscript.com"],
    &["bowfile.com"],
    &["shareplace.org"],
    &["1cloudfile.com"],
    &["cyberfile.me", "cyberfile.su"],
    &["filestank.com"],
    &["wrzucaj.pl"],
    &["rapidshare.io"],
    &["bippupload.com"],
    &["udrop.com"],
    &["iceyfile.net", "iceyfile.com"],
    &["anonzip.com"],
    &["fileknot.io"],
    &["iwara.zip"],
    &["megaup.net"],
    &["sqzfile.com"],
    &["loadedfiles.st", "loadedfiles.org"],
    &["drive.sgpedia.com"],
    &["netnaijafiles.xyz"],
    &["uploadgood.online"],
];

const YETI_PAGE_SIZE: usize = 100;
const MAX_FOLDER_DEPTH: u32 = 8;
const MAX_FOLDER_PAGES: usize = 100;
const MAX_FOLDERS: usize = 200;

/// Per-instance configuration for the generic YetiShare folder crawler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YetiFolderConfig {
    /// Plugin name without the `decrypter:` prefix.
    pub id: String,
    /// Canonical host for this instance.
    pub host: String,
    /// Main site domain; defaults to `host`.
    pub main_host: String,
    /// Hosts accepted for file and nested-folder links.
    pub domains: Vec<String>,
    /// Manifest URL patterns for this instance.
    pub url_patterns: Vec<String>,
}

impl YetiFolderConfig {
    /// Build a config for one plugin id and host with explicit manifest patterns.
    pub fn new(id: impl Into<String>, host: impl Into<String>, url_patterns: Vec<String>) -> Self {
        let host = host.into();
        Self {
            id: id.into(),
            main_host: host.clone(),
            host,
            domains: Vec::new(),
            url_patterns,
        }
    }

    /// Override the primary domain used for same-site filtering.
    #[must_use]
    pub fn with_main_host(mut self, main_host: impl Into<String>) -> Self {
        self.main_host = main_host.into();
        self
    }

    /// Set the full list of hosts accepted for this instance.
    #[must_use]
    pub fn with_domains(mut self, domains: Vec<String>) -> Self {
        self.domains = domains;
        self
    }
}

/// Legacy YetiShare folder URL pattern for `domains`.
#[must_use]
pub fn folder_pattern(domains: &[&str]) -> String {
    if domains.is_empty() {
        return r"\A\z".to_string();
    }
    let hosts = domains
        .iter()
        .map(|domain| regex::escape(domain))
        .collect::<Vec<_>>()
        .join("|");
    format!(
        r#"https?://(?:www\.)?(?:{hosts})/(?:folder/(?:[a-f0-9]{{32}}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#
    )
}

fn push_unique(out: &mut Vec<String>, value: &str) {
    if !out.iter().any(|existing| existing == value) {
        out.push(value.to_string());
    }
}

/// Built-in config covering every legacy YetiShare folder domain group.
#[must_use]
pub fn builtin_config() -> YetiFolderConfig {
    let mut hosts: Vec<&str> = Vec::new();
    for group in YETI_DOMAIN_GROUPS {
        for domain in *group {
            if !hosts.contains(domain) {
                hosts.push(domain);
            }
        }
    }
    let mut domains = Vec::new();
    for host in &hosts {
        push_unique(&mut domains, host);
    }
    YetiFolderConfig {
        id: YETI_FOLDER_ID.to_string(),
        host: "truefile.cc".to_string(),
        main_host: "truefile.cc".to_string(),
        domains,
        url_patterns: vec![folder_pattern(&hosts)],
    }
}

/// Manifest for one YetiShare folder instance.
#[must_use]
pub fn manifest(config: &YetiFolderConfig) -> PluginManifest {
    PluginManifest {
        id: format!("decrypter:{}", config.id),
        kind: PluginKind::Decrypter,
        name: config.id.clone(),
        display_name: Some(config.id.clone()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: config.url_patterns.clone(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: Some(1),
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest for the built-in full-table YetiShare folder plugin.
#[must_use]
pub fn builtin_manifest() -> PluginManifest {
    manifest(&builtin_config())
}

/// Generic YetiShare folder decrypter bound to one config.
pub struct YetiFolderDecrypter {
    id: PluginId,
    config: YetiFolderConfig,
}

impl YetiFolderDecrypter {
    /// Bind the crawler to `config`.
    pub fn new(config: YetiFolderConfig) -> Self {
        let id = PluginId::decrypter(&config.id);
        Self { id, config }
    }

    /// Config used by this plugin.
    pub fn config(&self) -> &YetiFolderConfig {
        &self.config
    }
}

/// Registration hook for the built-in YetiShare folder decrypter.
#[must_use]
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    let config = builtin_config();
    let manifest = manifest(&config);
    vec![(manifest, Arc::new(YetiFolderDecrypter::new(config)))]
}

struct ParsedFile {
    url: String,
    name: Option<String>,
    size: Option<i64>,
    availability: Availability,
    properties: Vec<(String, Value)>,
}

struct ParsedNewPage {
    files: Vec<ParsedFile>,
    folders: Vec<Url>,
    new_items: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FolderKind {
    Old,
    New(String),
    Shared(String),
}

impl FolderKind {
    fn requires_folder_id(&self) -> bool {
        matches!(self, Self::New(_))
    }

    fn content_id(&self) -> Option<&str> {
        match self {
            Self::New(id) | Self::Shared(id) => Some(id),
            Self::Old => None,
        }
    }
}

struct PendingFolder {
    url: Url,
    depth: u32,
    password: Option<String>,
    preloaded: Option<(Url, String)>,
}

struct FolderPage {
    url: Url,
    kind: FolderKind,
    final_url: Url,
    html: String,
    depth: u32,
    password: Option<String>,
}

struct YetiCrawlState {
    next_id: u64,
    files_emitted: usize,
    seen_files: HashSet<String>,
    seen_folders: HashSet<String>,
    folders_visited: usize,
}

impl YetiCrawlState {
    fn new() -> Self {
        Self {
            next_id: 1,
            files_emitted: 0,
            seen_files: HashSet::new(),
            seen_folders: HashSet::new(),
            folders_visited: 0,
        }
    }
}

struct NewCrawl<'a> {
    config: &'a YetiFolderConfig,
    cx: &'a mut CrawlContext,
    state: YetiCrawlState,
    queue: VecDeque<PendingFolder>,
}

fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

fn defect(message: impl Into<String>) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

fn file_not_found(message: impl Into<String>) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, message)
}

fn password_error(message: impl Into<String>) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::Password, message)
}

fn parse_folder_url(raw: &str) -> Result<Url, PluginError> {
    let url = Url::parse(raw.trim()).map_err(|_| defect("invalid url"))?;
    if matches!(url.scheme(), "http" | "https") {
        Ok(url)
    } else {
        Err(defect("unsupported url scheme"))
    }
}

fn map_status(status: u16) -> Result<(), PluginError> {
    match status {
        404 | 410 => Err(file_not_found("folder not found")),
        200..=299 => Ok(()),
        _ => Err(PluginError::decrypter(
            DecrypterRetryReason::Host,
            format!("unexpected status {status}"),
        )),
    }
}

async fn fetch_page(cx: &CrawlContext, url: Url) -> Result<(Url, String), PluginError> {
    let mut profile = plugin_profile();
    let resp = cx
        .http
        .request(&mut profile, RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    map_status(resp.status)?;
    let final_url = resp.url.clone();
    let body = resp.body.text().await.map_err(map_http_error)?;
    Ok((final_url, body))
}

async fn post_form(
    cx: &CrawlContext,
    url: Url,
    body: String,
    accept_json: bool,
) -> Result<(Url, String), PluginError> {
    let mut spec = RequestSpec::post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body);
    if accept_json {
        spec = spec.header("Accept", "application/json");
    }
    let mut profile = plugin_profile();
    let resp = cx
        .http
        .request(&mut profile, spec)
        .await
        .map_err(map_http_error)?;
    map_status(resp.status)?;
    let final_url = resp.url.clone();
    let text = resp.body.text().await.map_err(map_http_error)?;
    Ok((final_url, text))
}

async fn post_json_value(cx: &CrawlContext, url: Url, body: String) -> Result<Value, PluginError> {
    let (_, text) = post_form(cx, url, body, true).await?;
    serde_json::from_str(&text).map_err(|_| defect("invalid folder json response"))
}

fn normalize_host(host: &str) -> String {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_string()
}

fn normalize_url(url: &Url) -> String {
    let mut copy = url.clone();
    copy.set_fragment(None);
    if let Some(host) = copy.host_str() {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let _ = copy.set_host(Some(&host));
    }
    copy.to_string()
}

fn host_allowed(config: &YetiFolderConfig, folder_host: &str, url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = normalize_host(host);
    if host == normalize_host(folder_host) {
        return true;
    }
    if host == normalize_host(&config.host) || host == normalize_host(&config.main_host) {
        return true;
    }
    config
        .domains
        .iter()
        .any(|domain| normalize_host(domain) == host)
}

fn extract_password(input: &CryptedLink) -> Option<String> {
    ["crawlPassword", "password"].into_iter().find_map(|key| {
        input
            .properties
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

fn old_url_regex() -> &'static Regex {
    static OLD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)^https?://[^/]+/folder/(\d+)(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?$"#,
        )
        .expect("old yeti url regex is valid")
    });
    &OLD
}

fn new_url_regex() -> &'static Regex {
    static NEW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^https?://[^/]+/folder/([a-f0-9]{32})$")
            .expect("new yeti url regex is valid")
    });
    &NEW
}

fn shared_url_regex() -> &'static Regex {
    static SHARED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^https?://[^/]+/shared/([a-z0-9\-_]+)$")
            .expect("shared yeti url regex is valid")
    });
    &SHARED
}

fn classify_folder_url(url: &Url) -> Result<FolderKind, PluginError> {
    let raw = url.as_str();
    if old_url_regex().is_match(raw) {
        return Ok(FolderKind::Old);
    }
    if let Some(caps) = new_url_regex().captures(raw) {
        return Ok(FolderKind::New(caps[1].to_string()));
    }
    if let Some(caps) = shared_url_regex().captures(raw) {
        return Ok(FolderKind::Shared(caps[1].to_string()));
    }
    Err(defect("unsupported folder url"))
}

fn looks_like_folder_url(url: &Url) -> bool {
    let raw = url.as_str();
    old_url_regex().is_match(raw)
        || new_url_regex().is_match(raw)
        || shared_url_regex().is_match(raw)
}

fn old_folder_id(url: &Url) -> Option<String> {
    old_url_regex()
        .captures(url.as_str())
        .map(|caps| caps[1].to_string())
}

fn is_old_empty(html: &str) -> bool {
    static EMPTY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<strong>\s*-\s*There are no files within this folder\.\s*</strong>")
            .expect("empty folder regex is valid")
    });
    EMPTY.is_match(html)
}

fn find_password_form(html: &str) -> Option<String> {
    static FORM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<form\b[^>]*>.*?</form>").expect("form block regex is valid")
    });
    FORM.find_iter(html)
        .map(|matched| matched.as_str())
        .find(|block| block.to_ascii_lowercase().contains("folderpassword"))
        .map(str::to_string)
}

fn encode_form(inputs: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in inputs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

fn prepare_password_form(
    form_block: &str,
    base: &Url,
    password: &str,
) -> Result<(Url, String), PluginError> {
    let form =
        html::extract_form(form_block).ok_or_else(|| defect("invalid folder password form"))?;
    let action = html::resolve_url(base, &form.action).unwrap_or_else(|| base.to_string());
    let action_url = Url::parse(&action).map_err(|_| defect("invalid folder password action"))?;
    let mut inputs = form.inputs;
    if let Some(entry) = inputs.iter_mut().find(|(name, _)| name == "folderPassword") {
        entry.1 = password.to_string();
    } else {
        inputs.push(("folderPassword".to_string(), password.to_string()));
    }
    Ok((action_url, encode_form(&inputs)))
}

fn parse_size_token(text: &str) -> Option<i64> {
    static SIZE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(\d+(?:[.,]\d+)?)\s*(bytes?|[kmgt]i?b)\b").expect("size regex is valid")
    });
    let caps = SIZE.captures(text)?;
    let number: f64 = caps[1].replace(',', ".").parse().ok()?;
    let multiplier = match caps[2].to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0_f64.powi(4),
        _ => return None,
    };
    let bytes = number * multiplier;
    if !bytes.is_finite() || bytes < 0.0 || bytes > i64::MAX as f64 {
        return None;
    }
    Some(bytes.round() as i64)
}

fn parse_paren_size(text: &str) -> Option<i64> {
    static PAREN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)\(\s*\d+(?:[.,]\d+)?\s*(?:bytes?|[kmgt]i?b)\s*\)")
            .expect("parenthesized size regex is valid")
    });
    PAREN
        .find(text)
        .and_then(|matched| parse_size_token(matched.as_str()))
}

fn parse_folder_id_from_html(html: &str) -> Option<String> {
    static FOLDER_ID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)loadImages\s*\(\s*["']folder["']\s*,\s*["'](\d+)["']"#)
            .expect("folder id regex is valid")
    });
    FOLDER_ID.captures(html).map(|caps| caps[1].to_string())
}

fn load_files_body(page_type: &str, node_id: &str, page: usize) -> String {
    format!(
        "pageType={page_type}&nodeId={node_id}&perPage={YETI_PAGE_SIZE}&filterOrderBy=&additionalParams%5BsearchTerm%5D=&additionalParams%5BfilterUploadedDateRange%5D=&pageStart={page}"
    )
}

fn json_html(value: &Value, cx: &CrawlContext) -> Result<String, PluginError> {
    let Some(object) = value.as_object() else {
        return Err(defect("invalid folder json response"));
    };
    if let Some(script) = object.get("javascript").and_then(Value::as_str) {
        if script.contains("showErrorNotification") {
            cx.logger.info(format!("folder error: {script}"));
        }
    }
    Ok(object
        .get("html")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

fn has_next_yeti_page(html: &str, expected: usize) -> bool {
    static ANCHOR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").expect("anchor regex is valid"));
    static PAGE_ARG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)loadImages\s*\(\s*["'](?:folder|nonaccountshared)["']\s*,\s*["'][^"']*["']\s*,\s*(\d+)"#,
        )
        .expect("loadImages page regex is valid")
    });
    for caps in ANCHOR.captures_iter(html) {
        let attrs = &caps[1];
        if !attrs.to_ascii_lowercase().contains("loadimages(") {
            continue;
        }
        let Some(page_caps) = PAGE_ARG.captures(attrs) else {
            continue;
        };
        let Ok(page) = page_caps[1].parse::<usize>() else {
            continue;
        };
        if page != expected {
            continue;
        }
        let label = html::strip_tags(&caps[2]);
        let label = label.trim();
        if label == expected.to_string() || label.eq_ignore_ascii_case("next") {
            return true;
        }
    }
    false
}

struct LocalAnchor {
    href: String,
    attrs: String,
    text: String,
}

fn anchors_with_text(html: &str) -> Vec<LocalAnchor> {
    static ANCHOR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").expect("anchor regex is valid"));
    static HREF: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
            .expect("href regex is valid")
    });
    let mut out = Vec::new();
    for caps in ANCHOR.captures_iter(html) {
        let attrs = caps[1].to_string();
        let Some(href_caps) = HREF.captures(&attrs) else {
            continue;
        };
        let href = href_caps
            .get(1)
            .or_else(|| href_caps.get(2))
            .or_else(|| href_caps.get(3))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        out.push(LocalAnchor {
            href,
            attrs,
            text: html::strip_tags(&caps[2]).trim().to_string(),
        });
    }
    out
}

fn is_old_file_url(url: &Url) -> bool {
    let segments: Vec<&str> = url
        .path_segments()
        .map(|segments| {
            segments
                .filter(|segment| !segment.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if segments.is_empty() || segments.len() > 2 {
        return false;
    }
    segments[0].chars().all(|ch| ch.is_ascii_alphanumeric()) && !looks_like_folder_url(url)
}

fn yeti_filename_from_url(url: &Url) -> Option<String> {
    let rest = url.path().trim_start_matches('/');
    let slash = rest.find('/')?;
    let name = &rest[slash + 1..];
    if name.is_empty() {
        return None;
    }
    let decoded = html::percent_decode(name);
    let decoded = html::html_unescape(&decoded);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_old_files(html: &str, base: &Url, config: &YetiFolderConfig) -> Vec<ParsedFile> {
    static TABLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<table\b[^>]*id\s*=\s*["']fileData["'][^>]*>.*?</table>"#)
            .expect("file table regex is valid")
    });
    static ROW: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<tr\b[^>]*>.*?</tr>").expect("row regex is valid"));
    static TARGET_BLANK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\btarget\s*=\s*["']_blank["']"#).expect("target regex is valid")
    });
    let folder_host = base.host_str().unwrap_or("");
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    if let Some(table) = TABLE.find(html).map(|matched| matched.as_str()) {
        for row in ROW.find_iter(table).map(|matched| matched.as_str()) {
            let Some(anchor) = anchors_with_text(row).into_iter().find(|anchor| {
                html::resolve_url(base, &anchor.href)
                    .and_then(|resolved| Url::parse(&resolved).ok())
                    .is_some_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && host_allowed(config, folder_host, &url)
                            && is_old_file_url(&url)
                    })
            }) else {
                continue;
            };
            let Some(resolved) = html::resolve_url(base, &anchor.href) else {
                continue;
            };
            let Ok(url) = Url::parse(&resolved) else {
                continue;
            };
            if !seen.insert(normalize_url(&url)) {
                continue;
            }
            let name = if anchor.text.is_empty() {
                yeti_filename_from_url(&url)
            } else {
                Some(anchor.text)
            };
            let size = parse_paren_size(row);
            files.push(ParsedFile {
                url: url.to_string(),
                name,
                size,
                availability: Availability::Unchecked,
                properties: Vec::new(),
            });
        }
        return files;
    }
    for anchor in anchors_with_text(html) {
        if !TARGET_BLANK.is_match(&anchor.attrs) {
            continue;
        }
        let Some(resolved) = html::resolve_url(base, &anchor.href) else {
            continue;
        };
        let Ok(url) = Url::parse(&resolved) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https")
            || !host_allowed(config, folder_host, &url)
            || !is_old_file_url(&url)
        {
            continue;
        }
        if !seen.insert(normalize_url(&url)) {
            continue;
        }
        files.push(ParsedFile {
            url: url.to_string(),
            name: yeti_filename_from_url(&url),
            size: None,
            availability: Availability::Unchecked,
            properties: Vec::new(),
        });
    }
    files
}

fn file_snippets(html: &str) -> Vec<&str> {
    static SNIPPET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<div[^>]*dttitle.*?(?:</span></div>|</div></div>)")
            .expect("file snippet regex is valid")
    });
    let snippets: Vec<&str> = SNIPPET
        .find_iter(html)
        .map(|matched| matched.as_str())
        .collect();
    if !snippets.is_empty() {
        return snippets;
    }
    static FALLBACK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<div\b[^>]*\bdtfullurl\s*=\s*"[^"]+"[^>]*>"#)
            .expect("file tag fallback regex is valid")
    });
    FALLBACK
        .find_iter(html)
        .map(|matched| matched.as_str())
        .collect()
}

fn parse_new_page(
    config: &YetiFolderConfig,
    state: &mut YetiCrawlState,
    html: &str,
    base: &Url,
) -> ParsedNewPage {
    static FULLURL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bdtfullurl\s*=\s*"([^"]*)""#).expect("dtfullurl regex is valid")
    });
    static FILENAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bdtfilename\s*=\s*"([^"]*)""#).expect("dtfilename regex is valid")
    });
    static SIZE_RAW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\bdtsizeraw\s*=\s*["']?(\d+)"#).expect("dtsizeraw regex is valid")
    });
    static FILE_ID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\bfileId\s*=\s*["']?(\d+)"#).expect("fileId regex is valid")
    });
    static UPLOAD_DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bdtuploaddate\s*=\s*"([^"]*)""#).expect("dtuploaddate regex is valid")
    });
    static FOLDER_HASH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"/folder/[a-f0-9]{32}").expect("folder hash regex is valid"));
    let folder_host = base.host_str().unwrap_or("");
    let mut files = Vec::new();
    for snippet in file_snippets(html) {
        let Some(full_once) = FULLURL.captures(snippet).map(|caps| caps[1].to_string()) else {
            continue;
        };
        let Some(file_id) = FILE_ID.captures(snippet).map(|caps| caps[1].to_string()) else {
            continue;
        };
        if full_once.is_empty() || file_id.is_empty() {
            continue;
        }
        let raw_url = html::html_unescape(&full_once);
        let resolved = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
            raw_url
        } else {
            let Some(resolved) = html::resolve_url(base, &raw_url) else {
                continue;
            };
            resolved
        };
        let Ok(url) = Url::parse(&resolved) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https")
            || !host_allowed(config, folder_host, &url)
            || looks_like_folder_url(&url)
        {
            continue;
        }
        if !state.seen_files.insert(normalize_url(&url)) {
            continue;
        }
        let name = FILENAME
            .captures(snippet)
            .map(|caps| html::html_unescape(&caps[1]).trim().to_string())
            .filter(|name| !name.is_empty());
        let size = SIZE_RAW
            .captures(snippet)
            .and_then(|caps| caps[1].parse::<i64>().ok());
        let mut properties = vec![("INTERNALFILEID".to_string(), Value::String(file_id))];
        if let Some(upload_date) = UPLOAD_DATE.captures(snippet) {
            properties.push((
                "UPLOADDATE_RAW".to_string(),
                Value::String(upload_date[1].to_string()),
            ));
        }
        files.push(ParsedFile {
            url: url.to_string(),
            name,
            size,
            availability: Availability::Online,
            properties,
        });
    }
    let mut folders = Vec::new();
    for matched in FOLDER_HASH.find_iter(html) {
        let Ok(child) = base.join(matched.as_str()) else {
            continue;
        };
        if !host_allowed(config, folder_host, &child) || !looks_like_folder_url(&child) {
            continue;
        }
        let key = normalize_url(&child);
        if state.seen_folders.insert(key) {
            folders.push(child);
        }
    }
    let new_items = files.len() + folders.len();
    ParsedNewPage {
        files,
        folders,
        new_items,
    }
}

fn distribute_files(
    cx: &CrawlContext,
    state: &mut YetiCrawlState,
    files: Vec<ParsedFile>,
    folder_url: &Url,
) -> Result<(), PluginError> {
    if files.is_empty() {
        return Ok(());
    }
    check_cancel(cx)?;
    let now = cx.clock.now_ms();
    let mut links = Vec::with_capacity(files.len());
    for file in files {
        let Ok(parsed) = Url::parse(&file.url) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let mut link =
            CrawledLink::new(LinkId(state.next_id), file.url, PluginId::hoster(host), now);
        state.next_id += 1;
        if let Some(name) = file.name {
            let name = name.trim();
            if !name.is_empty() {
                link.name = name.to_string();
            }
        }
        link.size = file.size;
        link.availability = file.availability;
        link.url_origin = Some(folder_url.to_string());
        for (key, value) in file.properties {
            link.properties.insert(key, value);
        }
        links.push(link);
    }
    state.files_emitted += links.len();
    cx.distribute(links);
    Ok(())
}

async fn crawl_new_folder(crawl: &mut NewCrawl<'_>, page: FolderPage) -> Result<(), PluginError> {
    let FolderPage {
        url: folder_url,
        kind,
        final_url,
        mut html,
        depth,
        password,
    } = page;
    let folder_id = parse_folder_id_from_html(&html);
    if kind.requires_folder_id() && folder_id.is_none() {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::NoAccount,
            "folder requires account",
        ));
    }
    let page_type = if folder_id.is_some() {
        "folder"
    } else {
        "nonaccountshared"
    };
    let node_id = folder_id.unwrap_or_default();
    let load_url = final_url
        .join("/account/ajax/load_files")
        .map_err(|_| defect("invalid folder ajax url"))?;
    let mut request_page = 1usize;
    let mut json = post_json_value(
        crawl.cx,
        load_url.clone(),
        load_files_body(page_type, &node_id, request_page),
    )
    .await?;
    html = json_html(&json, crawl.cx)?;
    if let Some(form_block) = find_password_form(&html) {
        let Some(password) = password.as_deref() else {
            return Err(password_error("folder password required"));
        };
        let (action, body) = prepare_password_form(&form_block, &final_url, password)?;
        let response = post_json_value(crawl.cx, action, body).await?;
        if !response
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(password_error("wrong folder password"));
        }
        json = post_json_value(
            crawl.cx,
            load_url.clone(),
            load_files_body(page_type, &node_id, request_page),
        )
        .await?;
        html = json_html(&json, crawl.cx)?;
    }
    loop {
        check_cancel(crawl.cx)?;
        let parsed = parse_new_page(crawl.config, &mut crawl.state, &html, &final_url);
        let new_items = parsed.new_items;
        let folders = parsed.folders;
        distribute_files(crawl.cx, &mut crawl.state, parsed.files, &folder_url)?;
        if depth < MAX_FOLDER_DEPTH {
            for child in folders {
                crawl.queue.push_back(PendingFolder {
                    url: child,
                    depth: depth + 1,
                    password: None,
                    preloaded: None,
                });
            }
        }
        if new_items < YETI_PAGE_SIZE || request_page >= MAX_FOLDER_PAGES {
            break;
        }
        if !has_next_yeti_page(&html, request_page + 1) {
            break;
        }
        request_page += 1;
        let json = post_json_value(
            crawl.cx,
            load_url.clone(),
            load_files_body(page_type, &node_id, request_page),
        )
        .await?;
        html = json_html(&json, crawl.cx)?;
    }
    Ok(())
}

async fn run_new_crawl(crawl: &mut NewCrawl<'_>) -> Result<(), PluginError> {
    while let Some(pending) = crawl.queue.pop_front() {
        check_cancel(crawl.cx)?;
        if crawl.state.folders_visited >= MAX_FOLDERS {
            break;
        }
        crawl.state.folders_visited += 1;
        let kind = classify_folder_url(&pending.url)?;
        let (final_url, html) = match pending.preloaded {
            Some(preloaded) => preloaded,
            None => {
                let fetched = fetch_page(crawl.cx, pending.url.clone()).await;
                match fetched {
                    Ok(value) => value,
                    Err(error)
                        if pending.depth > 0
                            && matches!(
                                error.kind,
                                PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
                            ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        if let Some(content_id) = kind.content_id() {
            if !final_url.as_str().contains(content_id) {
                return Err(file_not_found("invalid folder hash"));
            }
        }
        let page = FolderPage {
            url: pending.url,
            kind,
            final_url,
            html,
            depth: pending.depth,
            password: pending.password,
        };
        crawl_new_folder(crawl, page).await?;
    }
    if crawl.state.files_emitted == 0 {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::EmptyFolder,
            "folder contains no files",
        ));
    }
    Ok(())
}

async fn crawl_new(
    config: &YetiFolderConfig,
    cx: &mut CrawlContext,
    start: Url,
    password: Option<String>,
    preloaded: Option<(Url, String)>,
) -> Result<(), PluginError> {
    let mut state = YetiCrawlState::new();
    state.seen_folders.insert(normalize_url(&start));
    let mut queue = VecDeque::new();
    queue.push_back(PendingFolder {
        url: start,
        depth: 0,
        password,
        preloaded,
    });
    let mut crawl = NewCrawl {
        config,
        cx,
        state,
        queue,
    };
    run_new_crawl(&mut crawl).await
}

async fn crawl_old(
    config: &YetiFolderConfig,
    cx: &mut CrawlContext,
    url: Url,
    password: Option<String>,
) -> Result<(), PluginError> {
    let Some(folder_id) = old_folder_id(&url) else {
        return Err(defect("invalid old folder url"));
    };
    let (mut final_url, mut html) = fetch_page(cx, url.clone()).await?;
    if !final_url.as_str().contains(&folder_id) {
        return Err(file_not_found("invalid folder redirect"));
    }
    if is_old_empty(&html) {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::EmptyFolder,
            "folder contains no files",
        ));
    }
    if let Some(form_block) = find_password_form(&html) {
        let Some(password) = password.as_deref() else {
            return Err(password_error("folder password required"));
        };
        let (action, body) = prepare_password_form(&form_block, &final_url, password)?;
        let (next_url, next_html) = post_form(cx, action, body, false).await?;
        if find_password_form(&next_html).is_some() {
            return Err(password_error("wrong folder password"));
        }
        final_url = next_url;
        html = next_html;
    }
    let files = parse_old_files(&html, &final_url, config);
    if !files.is_empty() {
        let mut state = YetiCrawlState::new();
        distribute_files(cx, &mut state, files, &final_url)?;
        return Ok(());
    }
    crawl_new(config, cx, url, password, Some((final_url, html))).await
}

#[async_trait]
impl DecrypterPlugin for YetiFolderDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn max_concurrent(&self) -> usize {
        1
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let url = parse_folder_url(&input.url)?;
        check_cancel(cx)?;
        let password = extract_password(&input);
        if old_url_regex().is_match(url.as_str()) {
            crawl_old(&self.config, cx, url, password).await
        } else {
            crawl_new(&self.config, cx, url, password, None).await
        }
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};

    use super::*;

    const HASH_A: &str = "0123456789abcdef0123456789abcdef";
    const HASH_B: &str = "fedcba9876543210fedcba9876543210";

    fn builtin_plugin() -> YetiFolderDecrypter {
        YetiFolderDecrypter::new(builtin_config())
    }

    fn all_hosts() -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for group in YETI_DOMAIN_GROUPS {
            for host in *group {
                if !out.contains(host) {
                    out.push(host);
                }
            }
        }
        out
    }

    fn file_snippet(url: &str, name: &str, size: &str, file_id: &str) -> String {
        format!(
            r#"<div class="file-row" dttitle dtfullurl="{url}" dtfilename="{name}" dtsizeraw="{size}" fileId="{file_id}" dtuploaddate="2024-01-02"><span>item</span></div></div>"#
        )
    }

    fn json_html_response(html: &str) -> FixtureResponse {
        FixtureResponse::ok().text(&serde_json::json!({ "html": html }).to_string())
    }

    #[test]
    fn manifest_validates_and_matches_every_legacy_group() {
        let config = builtin_config();
        let manifest = manifest(&config);
        assert!(manifest.url_patterns.len() <= rd_plugin_api::MAX_URL_PATTERNS);
        for pattern in &manifest.url_patterns {
            assert!(pattern.len() <= rd_plugin_api::MAX_PATTERN_BYTES);
        }
        let validated = rd_plugin_api::testkit::assert_manifest_valid(&manifest);
        let hosts = all_hosts();
        assert_eq!(hosts.len(), 25);
        for host in hosts {
            for path in [
                format!("https://{host}/folder/12345"),
                format!("https://www.{host}/folder/12345/folder-name?sharekey=abc_DEF-1"),
                format!("https://{host}/folder/{HASH_A}"),
                format!("https://{host}/shared/abc_DEF-1"),
            ] {
                let url = Url::parse(&path).expect("url");
                assert!(validated.matches_url(&url), "should match {path}");
            }
            let not_folder = Url::parse(&format!("https://{host}/file/abc")).expect("url");
            assert!(
                !validated.matches_url(&not_folder),
                "should not match {not_folder}"
            );
            assert!(config.domains.iter().any(|domain| domain == host));
        }
    }

    #[tokio::test]
    async fn lists_new_style_folder_via_ajax() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let folder_url = format!("https://truefile.cc/folder/{HASH_A}");
        harness.expect(
            Method::Get,
            folder_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '123');</script></body></html>"),
        );
        let item = file_snippet(
            "https://truefile.cc/abc123def456/name.zip",
            "name.zip",
            "2048",
            "99",
        );
        harness.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(&item),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1, "links: {links:?}");
        assert_eq!(links[0].url, "https://truefile.cc/abc123def456/name.zip");
        assert_eq!(links[0].name, "name.zip");
        assert_eq!(links[0].size, Some(2048));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0].properties.get("INTERNALFILEID"),
            Some(&Value::String("99".to_string()))
        );
        assert_eq!(
            links[0].properties.get("UPLOADDATE_RAW"),
            Some(&Value::String("2024-01-02".to_string()))
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        let body = recorded[1].body.clone().expect("post body");
        let body = String::from_utf8(body.to_vec()).expect("utf8");
        for field in [
            "pageType=folder",
            "nodeId=123",
            "perPage=100",
            "pageStart=1",
        ] {
            assert!(body.contains(field), "missing {field} in {body}");
        }
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn lists_shared_folder_without_folder_id() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let folder_url = "https://cyberfile.me/shared/AbC-123";
        harness.expect(
            Method::Get,
            folder_url,
            FixtureResponse::ok().text("<html><body>shared folder page</body></html>"),
        );
        let item = file_snippet(
            "https://cyberfile.me/abc123/shared.zip",
            "shared.zip",
            "4096",
            "7",
        );
        harness.expect(
            Method::Post,
            "https://cyberfile.me/account/ajax/load_files",
            json_html_response(&item),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(folder_url), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "shared.zip");
        assert_eq!(links[0].size, Some(4096));
        let recorded = harness.recorded();
        let body = recorded[1].body.clone().expect("post body");
        let body = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(body.contains("pageType=nonaccountshared"), "body: {body}");
        assert!(body.contains("nodeId=&"), "body: {body}");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn lists_old_style_folder_table() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let folder_url = "https://truefile.cc/folder/12345/old-folder";
        let page = r#"<html><body>
        <h2>Files Within Folder 'old'</h2>
        <table id="fileData">
        <tr><td><a href="https://truefile.cc/abc123def456/old-file.zip" target="_blank">old-file.zip</a>&nbsp;&nbsp;(2.5 MB)</td></tr>
        </table>
        </body></html>"#;
        harness.expect(Method::Get, folder_url, FixtureResponse::ok().text(page));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(folder_url), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "old-file.zip");
        assert_eq!(links[0].size, Some(2_621_440));
        assert_eq!(links[0].availability, Availability::Unchecked);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn paginates_new_style_folder() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let folder_url = format!("https://truefile.cc/folder/{HASH_A}");
        harness.expect(
            Method::Get,
            folder_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '123');</script></body></html>"),
        );
        let mut html = String::new();
        for index in 0..100 {
            html.push_str(&file_snippet(
                &format!("https://truefile.cc/f/{index:020}/file-{index}.zip"),
                &format!("file-{index}.zip"),
                "100",
                &index.to_string(),
            ));
        }
        html.push_str(
            r##"<a href="#" onClick="loadImages('folder', '123', 2, 100); return false;">2</a>"##,
        );
        harness.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(&html),
        );
        let page2 = file_snippet(
            "https://truefile.cc/f/00000000000000000100/file-100.zip",
            "file-100.zip",
            "100",
            "100",
        );
        harness.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(&page2),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 101);
        assert_eq!(links[100].name, "file-100.zip");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        let body = recorded[2].body.clone().expect("post body");
        let body = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(body.contains("pageStart=2"), "body: {body}");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn recurses_nested_new_folders_without_loops() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let root_url = format!("https://truefile.cc/folder/{HASH_A}");
        let child_url = format!("https://truefile.cc/folder/{HASH_B}");
        harness.expect(
            Method::Get,
            root_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '123');</script></body></html>"),
        );
        let mut root_html = file_snippet(
            "https://truefile.cc/abc123/root.zip",
            "root.zip",
            "512",
            "1",
        );
        root_html.push_str(&format!(r#"<a href="/folder/{HASH_B}">subfolder</a>"#));
        harness.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(&root_html),
        );
        harness.expect(
            Method::Get,
            child_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '456');</script></body></html>"),
        );
        let mut child_html = file_snippet(
            "https://truefile.cc/abc456/child.zip",
            "child.zip",
            "1024",
            "2",
        );
        child_html.push_str(&format!(r#"<a href="/folder/{HASH_A}">root</a>"#));
        harness.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(&child_html),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(&root_url), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2, "links: {links:?}");
        assert_eq!(links[0].name, "root.zip");
        assert_eq!(links[1].name, "child.zip");
        assert_eq!(harness.recorded().len(), 4);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_empty_not_found_no_account_and_password() {
        let plugin = builtin_plugin();

        let folder_url = format!("https://truefile.cc/folder/{HASH_A}");
        let empty = CrawlHarness::new(plugin.id().clone());
        empty.expect(
            Method::Get,
            folder_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '123');</script></body></html>"),
        );
        empty.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(""),
        );
        let mut cx = empty.context();
        let err = plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect_err("empty");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(Method::Get, folder_url.as_str(), FixtureResponse::new(404));
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect_err("404");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let no_account = CrawlHarness::new(plugin.id().clone());
        no_account.expect(
            Method::Get,
            folder_url.as_str(),
            FixtureResponse::ok().text("<html><body>login required</body></html>"),
        );
        let mut cx = no_account.context();
        let err = plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect_err("no account");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        ));

        let password_required = CrawlHarness::new(plugin.id().clone());
        password_required.expect(
            Method::Get,
            folder_url.as_str(),
            FixtureResponse::ok()
                .text("<html><body><script>loadImages('folder', '123');</script></body></html>"),
        );
        password_required.expect(
            Method::Post,
            "https://truefile.cc/account/ajax/load_files",
            json_html_response(
                r#"<form id="folderPasswordForm" action="/account/ajax/load_files" method="post"><input type="text" name="folderPassword" value=""></form>"#,
            ),
        );
        let mut cx = password_required.context();
        let err = plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect_err("password");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        ));
        password_required.assert_all_consumed();
    }

    #[tokio::test]
    async fn old_style_empty_folder_and_404_are_mapped() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let folder_url = "https://truefile.cc/folder/12345/empty";
        harness.expect(
            Method::Get,
            folder_url,
            FixtureResponse::ok().text(
                "<html><body><strong>- There are no files within this folder.</strong></body></html>",
            ),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new(folder_url), &mut cx)
            .await
            .expect_err("empty");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));
        harness.assert_all_consumed();

        let missing = CrawlHarness::new(plugin.id().clone());
        let gone_url = "https://truefile.cc/folder/12345/gone";
        missing.expect(Method::Get, gone_url, FixtureResponse::new(404));
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new(gone_url), &mut cx)
            .await
            .expect_err("404");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));
        missing.assert_all_consumed();
    }

    #[test]
    fn custom_overlay_config_builds_valid_manifest() {
        let config = YetiFolderConfig::new(
            "SiteYetiFolder",
            "files.test",
            vec![folder_pattern(&["files.test"])],
        );
        let manifest = manifest(&config);
        assert_eq!(manifest.id, "decrypter:SiteYetiFolder");
        let validated = rd_plugin_api::testkit::assert_manifest_valid(&manifest);
        let old = Url::parse("https://www.files.test/folder/123/name").expect("url");
        let new = Url::parse(&format!("https://files.test/folder/{HASH_A}")).expect("url");
        assert!(validated.matches_url(&old));
        assert!(validated.matches_url(&new));
    }

    #[tokio::test]
    async fn honours_cancellation_before_requests() {
        let plugin = builtin_plugin();
        let harness = CrawlHarness::new(plugin.id().clone());
        let mut cx = harness.context();
        cx.cancel.cancel();
        let folder_url = format!("https://truefile.cc/folder/{HASH_A}");
        let err = plugin
            .decrypt(CryptedLink::new(&folder_url), &mut cx)
            .await
            .expect_err("cancelled");
        assert!(matches!(err.kind, PluginErrorKind::Stopped));
        assert!(harness.recorded().is_empty());
    }
}
