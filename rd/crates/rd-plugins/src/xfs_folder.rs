//! `GenericXFileShareProFolder` family engine driven by per-host config
//! (docs/rust-gpui/09-plugin-migration.md tier 0/1).
//!
//! The built-in config covers the legacy `domains`, `specialDomains`, Takefile virtual domains and
//! `nelion.me` tables. Overlays can build their own [`XfsFolderConfig`] and reuse the same crawler.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::{Availability, Clock, CrawledLink, LinkId, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginErrorKind, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

/// Built-in plugin id name for the legacy XFS folder decrypter.
pub const XFS_FOLDER_ID: &str = "GenericXFileShareProFolder";

/// Legacy `GenericXFileShareProFolder.domains` table (kept verbatim, duplicates included).
pub const XFS_DOMAINS: &[&str] = &[
    "up-4.net",
    "up-4ever.com",
    "up-4ever.net",
    "subyshare.com",
    "brupload.net",
    "powvideo.net",
    "salefiles.com",
    "free-uploading.com",
    "rapidfileshare.net",
    "fireget.com",
    "mixshared.com",
    "novafile.com",
    "novafile.org",
    "qtyfiles.com",
    "free-uploading.com",
    "free-uploading.com",
    "downloadani.me",
    "clicknupload.org",
    "isra.cloud",
    "world-files.com",
    "katfile.vip",
    "katfile.online",
    "katfile.cloud",
    "katfile.com",
    "filefox.cc",
    "cosmobox.org",
    "tstorage.info",
    "fastfile.cc",
    "datanodes.to",
    "filestore.me",
    "ezvn.net",
    "filoz.net",
    "filextras.com",
    "dropload.io",
    "datanodes.to",
    "file-me.top",
    "rapidx.cloud",
    "filekeeper.net",
    "moondl.com",
];

/// Legacy `GenericXFileShareProFolder.specialDomains` table.
pub const XFS_SPECIAL_DOMAINS: &[&str] = &[
    "hotlink.cc",
    "ex-load.com",
    "imgbaron.com",
    "filespace.com",
    "spaceforfiles.com",
    "prefiles.com",
    "file.al",
    "takefile.link",
    "florenfile.com",
];

/// Virtual hosts returned by `TakefileLink.getVirtualPluginDomains()`.
pub const TAKEFILE_VIRTUAL_DOMAINS: &[&str] = &[
    "vip.takefile.link",
    "erofullsets.takefile.link",
    "musiclibrary.takefile.link",
    "mega-rip.takefile.link",
    "webcam.takefile.link",
    "pwc.takefile.link",
    "scat.takefile.link",
    "rare.takefile.link",
    "files.takefile.link",
    "3dmodel.takefile.link",
    "4kuhd.takefile.link",
    "copro.takefile.link",
    "eros.takefile.link",
    "fetish.takefile.link",
    "goldenrain.takefile.link",
    "hentai.takefile.link",
    "hmu.takefile.link",
    "momroleplay.takefile.link",
    "monster.takefile.link",
    "pissing.takefile.link",
    "spy.takefile.link",
    "test.takefile.link",
    "voyeur.takefile.link",
    "gaybb.takefile.link",
    "hdmusic.takefile.link",
    "wandering-voyeur.takefile.link",
    "mh.takefile.link",
    "siteriplinks.takefile.link",
    "88nsm.takefile.link",
    "allvoyeur.takefile.link",
    "asian.takefile.link",
    "avcens.takefile.link",
    "babes.takefile.link",
    "bestero.takefile.link",
    "camvip.takefile.link",
    "eliteporn.takefile.link",
    "erotelki.takefile.link",
    "extremesiterips.takefile.link",
    "goldhiphop.takefile.link",
    "kaprettiscat.takefile.link",
    "npkps.takefile.link",
    "payperview.takefile.link",
    "pornogayphy.takefile.link",
    "premiumbbwcontent.takefile.link",
    "seduction4life.takefile.link",
    "shitting.takefile.link",
    "siterip.takefile.link",
    "siteripz.takefile.link",
    "spanking.takefile.link",
    "spyerotic.takefile.link",
    "submales.takefile.link",
    "supervoyeur.takefile.link",
    "voyeurauthor.takefile.link",
    "voyeurzona.takefile.link",
    "watches.takefile.link",
    "scatbb.takefile.link",
];

/// Extra hosts added directly by legacy `getAllDomains()`.
pub const XFS_EXTRA_DOMAINS: &[&str] = &["nelion.me"];

const MAX_FOLDER_DEPTH: u32 = 8;
const MAX_FOLDER_PAGES: usize = 100;
const MAX_FOLDERS: usize = 200;

/// Per-instance configuration for the generic XFS folder crawler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsFolderConfig {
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

impl XfsFolderConfig {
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

/// Legacy normal-host XFS folder pattern for `domains`.
#[must_use]
pub fn normal_folder_pattern(domains: &[&str]) -> String {
    if domains.is_empty() {
        return r"\A\z".to_string();
    }
    let hosts = host_alternation(domains);
    format!(
        r"https?://(?:www\.)?(?:{hosts})/(users/[a-z0-9_\-]+(?:/[^\?\r\n]+)?|folder/\d+/[^\?\r\n]+|folder/[a-z0-9_\-]{{6,12}}/[^\?\r\n]*|f/[a-z0-9]{{32}})"
    )
}

fn host_alternation(domains: &[&str]) -> String {
    domains
        .iter()
        .map(|domain| regex::escape(domain))
        .collect::<Vec<_>>()
        .join("|")
}

fn push_unique(out: &mut Vec<String>, value: &str) {
    if !out.iter().any(|existing| existing == value) {
        out.push(value.to_string());
    }
}

/// Built-in config covering every legacy XFS folder host.
#[must_use]
pub fn builtin_config() -> XfsFolderConfig {
    let mut normal_hosts: Vec<&str> = Vec::new();
    for host in XFS_DOMAINS {
        if !normal_hosts.contains(host) {
            normal_hosts.push(host);
        }
    }
    let mut patterns = Vec::new();
    patterns.push(normal_folder_pattern(&normal_hosts));
    patterns.push(format!(
        r"https?://(?:www\.)?(?:{})/folder/[a-f0-9\-]+",
        host_alternation(&["hotlink.cc", "ex-load.com"])
    ));
    patterns.push(r"https?://(?:www\.)?imgbaron\.com/g/[A-Za-z0-9]+".to_string());
    patterns.push(format!(
        r"https?://(?:{})/dir/[a-z0-9]+",
        host_alternation(&["filespace.com", "spaceforfiles.com"])
    ));
    patterns.push(r"https?://(?:www\.)?prefiles\.com/folder/\d+[A-Za-z0-9\-_]+".to_string());
    patterns.push(r"https?://(?:www\.)?file\.al/public/\d+/.+".to_string());
    patterns.push(r"https?://(?:www\.)?florenfile\.com/f/[a-z0-9]+".to_string());
    patterns.push(r"https?://(?:www\.)?takefile\.link/folder/[a-f0-9\-]+".to_string());
    patterns.push(format!(
        r"https?://(?:{})/folder/[a-f0-9\-]+",
        host_alternation(TAKEFILE_VIRTUAL_DOMAINS)
    ));
    patterns.push(r"https?://(?:www\.)?nelion\.me/go/[a-z0-9]+".to_string());

    let mut domains = Vec::new();
    for host in XFS_DOMAINS
        .iter()
        .chain(XFS_SPECIAL_DOMAINS)
        .chain(TAKEFILE_VIRTUAL_DOMAINS)
        .chain(XFS_EXTRA_DOMAINS)
    {
        push_unique(&mut domains, host);
    }
    XfsFolderConfig {
        id: XFS_FOLDER_ID.to_string(),
        host: "up-4.net".to_string(),
        main_host: "up-4.net".to_string(),
        domains,
        url_patterns: patterns,
    }
}

/// Manifest for one XFS folder instance.
#[must_use]
pub fn manifest(config: &XfsFolderConfig) -> PluginManifest {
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

/// Manifest for the built-in full-table XFS folder plugin.
#[must_use]
pub fn builtin_manifest() -> PluginManifest {
    manifest(&builtin_config())
}

/// Generic XFS folder decrypter bound to one config.
pub struct XfsFolderDecrypter {
    id: PluginId,
    config: XfsFolderConfig,
}

impl XfsFolderDecrypter {
    /// Bind the crawler to `config`.
    pub fn new(config: XfsFolderConfig) -> Self {
        let id = PluginId::decrypter(&config.id);
        Self { id, config }
    }

    /// Config used by this plugin.
    pub fn config(&self) -> &XfsFolderConfig {
        &self.config
    }
}

/// Registration hook for the built-in XFS folder decrypter.
#[must_use]
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    let config = builtin_config();
    let manifest = manifest(&config);
    vec![(manifest, Arc::new(XfsFolderDecrypter::new(config)))]
}

struct ParsedFile {
    url: String,
    name: Option<String>,
    size: Option<i64>,
}

struct ParsedPage {
    files: Vec<ParsedFile>,
    folders: Vec<Url>,
    new_items: usize,
}

struct CrawlState {
    next_id: u64,
    files_emitted: usize,
    seen_files: HashSet<String>,
    seen_folders: HashSet<String>,
    seen_pages: HashSet<String>,
    folders_visited: usize,
    patterns: Vec<Regex>,
    queue: VecDeque<(Url, u32)>,
}

struct FolderCrawl<'a> {
    config: &'a XfsFolderConfig,
    cx: &'a mut CrawlContext,
    state: CrawlState,
    password: Option<String>,
}

impl<'a> FolderCrawl<'a> {
    fn new(
        config: &'a XfsFolderConfig,
        cx: &'a mut CrawlContext,
        password: Option<String>,
        start: &Url,
        patterns: Vec<Regex>,
    ) -> Self {
        let mut seen_folders = HashSet::new();
        seen_folders.insert(normalize_url(start));
        let mut seen_pages = HashSet::new();
        seen_pages.insert(normalize_url(start));
        Self {
            config,
            cx,
            state: CrawlState {
                next_id: 1,
                files_emitted: 0,
                seen_files: HashSet::new(),
                seen_folders,
                seen_pages,
                folders_visited: 0,
                patterns,
                queue: VecDeque::new(),
            },
            password,
        }
    }
}

fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

fn parse_folder_url(raw: &str) -> Result<Url, PluginError> {
    let url = Url::parse(raw.trim())
        .map_err(|_| PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url"))?;
    if matches!(url.scheme(), "http" | "https") {
        Ok(url)
    } else {
        Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "unsupported url scheme",
        ))
    }
}

fn compile_patterns(patterns: &[String]) -> Result<Vec<Regex>, PluginError> {
    patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern).map_err(|_| {
                PluginError::decrypter(
                    DecrypterRetryReason::PluginDefect,
                    format!("invalid folder pattern: {pattern}"),
                )
            })
        })
        .collect()
}

fn file_not_found(message: impl Into<String>) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, message)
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
    ajax: bool,
) -> Result<(Url, String), PluginError> {
    let mut spec = RequestSpec::post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body);
    if ajax {
        spec = spec
            .header("Accept", "*/*")
            .header("X-Requested-With", "XMLHttpRequest");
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

fn host_allowed(config: &XfsFolderConfig, folder_host: &str, url: &Url) -> bool {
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

fn extract_xfs_boot(html: &str) -> Option<String> {
    static BOOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<script[^>]*id\s*=\s*["']xfs-boot["'][^>]*>\s*(\{.*?\})\s*</script>"#)
            .expect("xfs boot json regex is valid")
    });
    BOOT.captures(html).map(|caps| caps[1].to_string())
}

fn has_offline_marker(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    lower.contains("no such user exist") || lower.contains("no such folder")
}

fn has_guest_marker(html: &str) -> bool {
    static GUEST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)>\s*Guest access not possible").expect("guest regex is valid")
    });
    GUEST.is_match(html)
}

#[derive(Debug)]
struct AnchorText {
    text: String,
    raw_inner: String,
}

fn anchor_texts(html: &str) -> HashMap<String, AnchorText> {
    static ANCHOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").expect("anchor block regex is valid")
    });
    static HREF: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
            .expect("href regex is valid")
    });
    let mut out = HashMap::new();
    for caps in ANCHOR.captures_iter(html) {
        let Some(href_caps) = HREF.captures(&caps[1]) else {
            continue;
        };
        let href = href_caps
            .get(1)
            .or_else(|| href_caps.get(2))
            .or_else(|| href_caps.get(3))
            .map(|m| html::html_unescape(m.as_str()))
            .unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        let raw_inner = caps[2].trim().to_string();
        let text = html::strip_tags(&caps[2]).trim().to_string();
        out.entry(href).or_insert(AnchorText { text, raw_inner });
    }
    out
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

fn rfind_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return Some(hay.len());
    }
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| hay[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

fn snippet_for_link<'a>(html: &'a str, linkid: &str) -> Option<&'a str> {
    let idx = html.find(linkid)?;
    for (open, close) in [("<tr", "</tr>"), ("<td", "</td>"), ("<a", "</a>")] {
        if let Some(start) = rfind_ascii_ci(&html[..idx], open) {
            let after = &html[idx..];
            if let Some(end) = find_ascii_ci(after, close) {
                return Some(&html[start..idx + end + close.len()]);
            }
        }
    }
    Some(&html[idx..])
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

fn is_linkid(segment: &str) -> bool {
    segment.len() == 12
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
}

fn is_xfs_file_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.len() < 12 {
        return false;
    }
    let (id, tail) = rest.split_at(12);
    if !is_linkid(id) {
        return false;
    }
    if tail.is_empty() {
        return true;
    }
    if let Some(after) = tail.strip_prefix(".html") {
        return after.is_empty();
    }
    tail.starts_with('/')
}

fn xfs_linkid(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    let id = rest.get(..12)?;
    is_linkid(id).then_some(id)
}

fn xfs_url_filename(url: &Url) -> Option<String> {
    let rest = url.path().strip_prefix('/')?;
    if rest.len() <= 13 {
        return None;
    }
    let (id, tail) = rest.split_at(12);
    if !is_linkid(id) {
        return None;
    }
    let tail = tail.strip_prefix('/')?;
    let stem = tail.strip_suffix(".html")?;
    if stem.is_empty() {
        None
    } else {
        Some(html::percent_decode(stem))
    }
}

fn parse_classic_page(
    crawl: &mut FolderCrawl<'_>,
    html: &str,
    base: &Url,
    folder_url: &Url,
) -> ParsedPage {
    let texts = anchor_texts(html);
    let folders_host = folder_url.host_str().unwrap_or("");
    let current_path_len = folder_url.path().trim_start_matches('/').len();
    let mut files = Vec::new();
    let mut folders = Vec::new();
    let mut new_items = 0usize;
    for anchor in html::extract_anchors(html) {
        let Some(resolved) = html::resolve_url(base, &anchor.href) else {
            continue;
        };
        let Ok(url) = Url::parse(&resolved) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        if !host_allowed(crawl.config, folders_host, &url) {
            continue;
        }
        if is_xfs_file_path(url.path()) {
            let Some(linkid) = xfs_linkid(url.path()) else {
                continue;
            };
            let key = linkid.to_ascii_lowercase();
            if !crawl.state.seen_files.insert(key) {
                continue;
            }
            let anchor_text = texts.get(&anchor.href);
            let url_name = xfs_url_filename(&url);
            let html_name = anchor_text
                .map(|entry| entry.text.trim().to_string())
                .filter(|text| !text.is_empty());
            let incomplete =
                anchor_text.is_some_and(|entry| entry.raw_inner.trim_end().ends_with("&#133;"));
            let name = match html_name {
                Some(text)
                    if !(incomplete
                        && url_name
                            .as_ref()
                            .is_some_and(|candidate| candidate.len() > text.len())) =>
                {
                    Some(text)
                }
                _ => url_name,
            };
            let size = snippet_for_link(html, linkid).and_then(parse_size_token);
            files.push(ParsedFile {
                url: url.to_string(),
                name,
                size,
            });
            new_items += 1;
            continue;
        }
        let matches_folder = crawl
            .state
            .patterns
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()));
        if !matches_folder {
            continue;
        }
        let child_path_len = url.path().trim_start_matches('/').len();
        if child_path_len <= current_path_len {
            continue;
        }
        let key = normalize_url(&url);
        if crawl.state.seen_folders.insert(key) {
            new_items += 1;
            folders.push(url);
        }
    }
    ParsedPage {
        files,
        folders,
        new_items,
    }
}

fn distribute_parsed_files(
    crawl: &mut FolderCrawl<'_>,
    files: Vec<ParsedFile>,
    folder_url: &Url,
) -> Result<(), PluginError> {
    if files.is_empty() {
        return Ok(());
    }
    check_cancel(crawl.cx)?;
    let now = crawl.cx.clock.now_ms();
    let mut links = Vec::with_capacity(files.len());
    for file in files {
        let Ok(parsed) = Url::parse(&file.url) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let mut link = CrawledLink::new(
            LinkId(crawl.state.next_id),
            file.url,
            PluginId::hoster(host),
            now,
        );
        crawl.state.next_id += 1;
        if let Some(name) = file.name {
            let name = name.trim();
            if !name.is_empty() {
                link.name = name.to_string();
            }
        }
        link.size = file.size;
        link.availability = Availability::Online;
        link.url_origin = Some(folder_url.to_string());
        links.push(link);
    }
    crawl.state.files_emitted += links.len();
    crawl.cx.distribute(links);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FolderQuery {
    op: String,
    usr_login: Option<String>,
    usr_id: Option<String>,
    fld_id: String,
    token: Option<String>,
}

impl FolderQuery {
    fn body(&self, page: usize) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("op", &self.op);
        serializer.append_pair("load", "files");
        serializer.append_pair("fld_id", &self.fld_id);
        if let Some(login) = &self.usr_login {
            serializer.append_pair("usr_login", login);
        } else if let Some(id) = &self.usr_id {
            serializer.append_pair("usr_id", id);
        }
        if let Some(token) = &self.token {
            serializer.append_pair("token", token);
        }
        serializer.append_pair("page", &page.to_string());
        serializer.finish()
    }
}

fn js_field(body: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"(?i)\b{name}\s*:\s*['"]([^'"]*)['"]"#);
    let regex = Regex::new(&pattern).ok()?;
    regex.captures(body).map(|caps| caps[1].to_string())
}

fn parse_js_pagination(html: &str) -> Option<FolderQuery> {
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)(?:setPagination|paging)\s*\(\s*['"][^'"]*files_paging[^'"]*['"]\s*,(.*?)\)\s*;"#,
        )
        .expect("pagination call regex is valid")
    });
    let caps = CALL.captures(html)?;
    let body = &caps[1];
    let op = js_field(body, "op")?;
    let mut fld_id = js_field(body, "fld_id");
    if op.eq_ignore_ascii_case("user_public") && fld_id.is_none() {
        fld_id = Some(String::new());
    }
    let fld_id = fld_id?;
    let usr_login = js_field(body, "usr_login");
    let usr_id = js_field(body, "usr_id");
    if usr_login.is_none() && usr_id.is_none() {
        return None;
    }
    let token = js_field(body, "token");
    Some(FolderQuery {
        op,
        usr_login,
        usr_id,
        fld_id,
        token,
    })
}

fn find_next_page_link(html: &str, base: &Url, next_page: usize) -> Option<Url> {
    static PAGING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<div[^>]*class\s*=\s*["'][^"']*\bpaging\b[^"']*["']"#)
            .expect("paging div regex is valid")
    });
    static GO_PAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^/go/[A-Za-z0-9]{12}/\d+/?$").expect("go page regex is valid")
    });
    let start = PAGING.find(html)?.start();
    let chunk = &html[start..];
    let wanted = next_page.to_string();
    for anchor in html::extract_anchors(chunk) {
        let Some(resolved) = html::resolve_url(base, &anchor.href) else {
            continue;
        };
        let Ok(url) = Url::parse(&resolved) else {
            continue;
        };
        let query_matches = url
            .query_pairs()
            .any(|(key, value)| key == "page" && value == wanted);
        if query_matches || GO_PAGE.is_match(url.path()) {
            return Some(url);
        }
    }
    None
}

async fn crawl_classic(
    crawl: &mut FolderCrawl<'_>,
    folder_url: Url,
    mut final_url: Url,
    mut html: String,
    depth: u32,
) -> Result<(), PluginError> {
    let mut page = 1usize;
    let mut folder_query: Option<FolderQuery> = None;
    loop {
        check_cancel(crawl.cx)?;
        let parsed = parse_classic_page(crawl, &html, &final_url, &folder_url);
        let new_items = parsed.new_items;
        let folders = parsed.folders;
        distribute_parsed_files(crawl, parsed.files, &folder_url)?;
        if depth < MAX_FOLDER_DEPTH {
            for child in folders {
                crawl.state.queue.push_back((child, depth + 1));
            }
        }
        if new_items == 0 || page >= MAX_FOLDER_PAGES {
            break;
        }
        let next_page = page + 1;
        if let Some(next_url) = find_next_page_link(&html, &final_url, next_page) {
            let key = normalize_url(&next_url);
            if !crawl.state.seen_pages.insert(key) {
                break;
            }
            check_cancel(crawl.cx)?;
            let (next_final, next_html) = fetch_page(crawl.cx, next_url).await?;
            final_url = next_final;
            html = next_html;
            page = next_page;
            continue;
        }
        if folder_query.is_none() {
            folder_query = parse_js_pagination(&html);
        }
        let Some(query) = folder_query.as_ref() else {
            break;
        };
        let body = query.body(next_page);
        let (next_final, next_html) = post_form(crawl.cx, final_url.clone(), body, true).await?;
        final_url = next_final;
        html = next_html;
        page = next_page;
    }
    Ok(())
}

fn root_url(final_url: &Url) -> Url {
    let mut url = final_url.clone();
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn value_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn value_u64(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn xfs5_query(folder_url: &Url, token: &str) -> Result<Map<String, Value>, PluginError> {
    static USERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)/users/([^/?#]+)(?:/(\d+))?").expect("users regex is valid")
    });
    static FOLDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)/folder/([^/?#]+)").expect("folder regex is valid"));
    static TOKEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)/f/([^/?#]+)").expect("token regex is valid"));
    let path = folder_url.path();
    let mut query = Map::new();
    if let Some(caps) = USERS.captures(path) {
        query.insert("usr_login".to_string(), Value::String(caps[1].to_string()));
        if let Some(folder_id) = caps.get(2) {
            query.insert(
                "fld_id".to_string(),
                Value::String(folder_id.as_str().to_string()),
            );
        }
    } else if let Some(caps) = FOLDER.captures(path) {
        query.insert("fld_code".to_string(), Value::String(caps[1].to_string()));
    } else if let Some(caps) = TOKEN.captures(path) {
        query.insert("fld_token".to_string(), Value::String(caps[1].to_string()));
    } else {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "unsupported XFS v5 folder URL",
        ));
    }
    query.insert("token".to_string(), Value::String(token.to_string()));
    query.insert("page".to_string(), Value::from(1));
    query.insert("op".to_string(), Value::String("user_public".to_string()));
    Ok(query)
}

async fn call_xfs5(
    crawl: &mut FolderCrawl<'_>,
    origin: &Url,
    query: &Map<String, Value>,
) -> Result<Value, PluginError> {
    let body = serde_json::to_string(&Value::Object(query.clone())).map_err(|_| {
        PluginError::decrypter(DecrypterRetryReason::PluginDefect, "xfs5 request encode")
    })?;
    let spec = RequestSpec::post(origin.clone())
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(body);
    let mut profile = plugin_profile();
    let resp = crawl
        .cx
        .http
        .request(&mut profile, spec)
        .await
        .map_err(map_http_error)?;
    map_status(resp.status)?;
    let text = resp.body.text().await.map_err(map_http_error)?;
    serde_json::from_str(&text).map_err(|_| {
        PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "invalid XFS v5 response json",
        )
    })
}

fn xfs5_login_required(response: &Value) -> bool {
    let error = response.get("error").and_then(Value::as_str).unwrap_or("");
    let redirect = response
        .get("redirect")
        .and_then(Value::as_str)
        .unwrap_or("");
    error
        .to_ascii_lowercase()
        .contains("guest access not possible")
        || redirect.to_ascii_lowercase().contains("login")
}

fn xfs5_locked(response: &Value) -> bool {
    match response.get("locked") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_i64().is_some_and(|value| value != 0),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            !(trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false"))
        }
        Some(_) => true,
    }
}

fn validate_xfs5_response(response: &Value) -> Result<(), PluginError> {
    if xfs5_login_required(response) {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::NoAccount,
            "folder requires login",
        ));
    }
    if let Some(error) = response.get("error").and_then(Value::as_str) {
        let lower = error.to_ascii_lowercase();
        if lower.contains("no such user") || lower.contains("no such folder") {
            return Err(file_not_found("no such user or folder"));
        }
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            error.to_string(),
        ));
    }
    Ok(())
}

async fn crawl_xfs5(
    crawl: &mut FolderCrawl<'_>,
    folder_url: &Url,
    final_url: &Url,
    boot_json: &str,
    depth: u32,
) -> Result<(), PluginError> {
    let boot: Value = serde_json::from_str(boot_json).map_err(|_| {
        PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "invalid XFS v5 boot json",
        )
    })?;
    let token = boot.get("token").and_then(Value::as_str).ok_or_else(|| {
        PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "XFS v5 boot json missing token",
        )
    })?;
    let origin = root_url(final_url);
    let mut query = xfs5_query(folder_url, token)?;
    let mut response = call_xfs5(crawl, &origin, &query).await?;
    validate_xfs5_response(&response)?;
    if xfs5_locked(&response) {
        let Some(password) = crawl.password.clone() else {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Password,
                "folder password required",
            ));
        };
        query.insert("fld_password".to_string(), Value::String(password));
        response = call_xfs5(crawl, &origin, &query).await?;
        validate_xfs5_response(&response)?;
        if xfs5_locked(&response) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Password,
                "wrong folder password",
            ));
        }
    }
    let login = response
        .get("login")
        .and_then(Value::as_str)
        .ok_or_else(|| file_not_found("invalid XFS v5 folder token"))?
        .to_string();
    let folder_host = final_url.host_str().unwrap_or("");
    let mut page = 1usize;
    loop {
        check_cancel(crawl.cx)?;
        let mut new_items = 0usize;
        let mut parsed_files = Vec::new();
        let folders = response
            .get("folders")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for folder in &folders {
            let Some(object) = folder.as_object() else {
                continue;
            };
            let name = object.get("fld_name").and_then(Value::as_str).unwrap_or("");
            let name_url = object
                .get("fld_name_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let slug = if !name_url.is_empty() {
                name_url.to_string()
            } else {
                percent_encode_component(name)
            };
            let code = value_string(object.get("fld_code"));
            let folder_id = value_string(object.get("fld_id")).unwrap_or_default();
            let path = if let Some(code) = code.filter(|code| !code.is_empty() && code != "0") {
                format!("/folder/{code}/{slug}")
            } else if !login.is_empty() {
                format!("/users/{login}/{folder_id}/{slug}")
            } else {
                continue;
            };
            let Ok(child_url) = origin.join(&path) else {
                continue;
            };
            if !host_allowed(crawl.config, folder_host, &child_url) {
                continue;
            }
            let key = normalize_url(&child_url);
            if crawl.state.seen_folders.insert(key) {
                new_items += 1;
                if depth < MAX_FOLDER_DEPTH {
                    crawl.state.queue.push_back((child_url, depth + 1));
                }
            }
        }
        let files = response
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for file in &files {
            let Some(object) = file.as_object() else {
                continue;
            };
            let Some(link) = object.get("download_link").and_then(Value::as_str) else {
                continue;
            };
            let Ok(parsed) = Url::parse(link) else {
                continue;
            };
            if !host_allowed(crawl.config, folder_host, &parsed) {
                continue;
            }
            let key = normalize_url(&parsed);
            if !crawl.state.seen_files.insert(key) {
                continue;
            }
            let name = ["file_name_orig", "file_name_txt", "file_name"]
                .into_iter()
                .find_map(|key| {
                    object
                        .get(key)
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty())
                })
                .map(|value| html::html_unescape(value).trim().to_string());
            let size = object
                .get("file_size")
                .and_then(Value::as_str)
                .and_then(parse_size_token);
            parsed_files.push(ParsedFile {
                url: link.to_string(),
                name,
                size,
            });
            new_items += 1;
        }
        distribute_parsed_files(crawl, parsed_files, folder_url)?;
        let pages = response
            .get("paging")
            .and_then(|paging| paging.get("pages"))
            .and_then(|value| value_u64(Some(value)))
            .unwrap_or(1);
        if new_items == 0 || page as u64 >= pages || page >= MAX_FOLDER_PAGES {
            break;
        }
        page += 1;
        query.insert("page".to_string(), Value::from(page));
        response = call_xfs5(crawl, &origin, &query).await?;
        validate_xfs5_response(&response)?;
    }
    Ok(())
}

#[async_trait]
impl DecrypterPlugin for XfsFolderDecrypter {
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
        let start = parse_folder_url(&input.url)?;
        check_cancel(cx)?;
        let patterns = compile_patterns(&self.config.url_patterns)?;
        let password = extract_password(&input);
        let mut crawl = FolderCrawl::new(&self.config, cx, password, &start, patterns);
        crawl.state.queue.push_back((start, 0));
        while let Some((folder_url, depth)) = crawl.state.queue.pop_front() {
            check_cancel(crawl.cx)?;
            if crawl.state.folders_visited >= MAX_FOLDERS {
                break;
            }
            crawl.state.folders_visited += 1;
            let fetched = fetch_page(crawl.cx, folder_url.clone()).await;
            let (final_url, html) = match fetched {
                Ok(value) => value,
                Err(error)
                    if depth > 0
                        && matches!(
                            error.kind,
                            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
                        ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Some(boot) = extract_xfs_boot(&html) {
                crawl_xfs5(&mut crawl, &folder_url, &final_url, &boot, depth).await?;
                continue;
            }
            if has_offline_marker(&html) {
                return Err(file_not_found("no such user or folder"));
            }
            if has_guest_marker(&html) {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::NoAccount,
                    "folder requires login",
                ));
            }
            crawl_classic(&mut crawl, folder_url, final_url, html, depth).await?;
        }
        if crawl.state.files_emitted == 0 {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::EmptyFolder,
                "folder contains no files",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};

    use super::*;

    const HEX_A: &str = "aaaa1111bbbb";
    const HEX_B: &str = "cccc2222dddd";
    const HEX_C: &str = "eeee5555ffff";

    fn test_config() -> XfsFolderConfig {
        XfsFolderConfig::new(
            "TestXfsFolder",
            "files.test",
            vec![normal_folder_pattern(&["files.test"])],
        )
    }

    fn regular_hosts() -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for host in XFS_DOMAINS {
            if !out.contains(host) {
                out.push(host);
            }
        }
        out
    }

    #[test]
    fn manifest_validates_and_matches_every_legacy_host() {
        let config = builtin_config();
        let manifest = manifest(&config);
        assert!(manifest.url_patterns.len() <= rd_plugin_api::MAX_URL_PATTERNS);
        for pattern in &manifest.url_patterns {
            assert!(pattern.len() <= rd_plugin_api::MAX_PATTERN_BYTES);
        }
        let validated = rd_plugin_api::testkit::assert_manifest_valid(&manifest);
        for host in regular_hosts() {
            for path in [
                format!("https://{host}/folder/123/name"),
                format!("https://www.{host}/users/alice"),
                format!("https://{host}/folder/abc123def456/name"),
                format!("https://{host}/f/0123456789abcdef0123456789abcdef"),
            ] {
                let url = Url::parse(&path).expect("url");
                assert!(validated.matches_url(&url), "should match {path}");
            }
            let not_file = Url::parse(&format!("https://{host}/file/abc")).expect("url");
            assert!(
                !validated.matches_url(&not_file),
                "should not match {not_file}"
            );
        }
        let special_cases = [
            "https://hotlink.cc/folder/ab-cd",
            "https://ex-load.com/folder/ab12",
            "https://www.imgbaron.com/g/AbC123",
            "https://filespace.com/dir/abc123",
            "https://spaceforfiles.com/dir/abc123",
            "https://prefiles.com/folder/123Abc-def",
            "https://www.file.al/public/123/some-name",
            "https://takefile.link/folder/ab-cd",
            "https://florenfile.com/f/abc123",
            "https://nelion.me/go/abc123",
        ];
        for case in special_cases {
            let url = Url::parse(case).expect("url");
            assert!(validated.matches_url(&url), "should match {case}");
        }
        for host in TAKEFILE_VIRTUAL_DOMAINS {
            let url = Url::parse(&format!("https://{host}/folder/ab-cd")).expect("url");
            assert!(validated.matches_url(&url), "should match {host}");
        }
        for domain in XFS_SPECIAL_DOMAINS
            .iter()
            .chain(XFS_EXTRA_DOMAINS)
            .chain(TAKEFILE_VIRTUAL_DOMAINS)
        {
            assert!(
                config.domains.iter().any(|entry| entry == domain),
                "missing domain {domain}"
            );
        }
    }

    #[tokio::test]
    async fn lists_files_and_filters_external_links() {
        let config = builtin_config();
        let plugin = XfsFolderDecrypter::new(config);
        let harness = CrawlHarness::new(plugin.id().clone());
        let page = format!(
            r#"<html><body>
            <table>
            <tr><td><a href="https://up-4.net/{HEX_A}/report-final.zip.html" target="_blank">report-final.zip</a> (12.5 MB)</td></tr>
            <tr><td><a href="https://up-4.net/{HEX_A}/report-final.zip.html">duplicate</a></td></tr>
            <tr><td><a href="https://evil.test/{HEX_B}/other.zip.html">other.zip</a> (1 MB)</td></tr>
            <tr><td><a href="https://up-4.net/not-a-file">not a file</a></td></tr>
            </table>
            </body></html>"#
        );
        harness.expect(
            Method::Get,
            "https://up-4.net/folder/123/report",
            FixtureResponse::ok().text(&page),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://up-4.net/folder/123/report"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1, "links: {links:?}");
        assert_eq!(
            links[0].url,
            format!("https://up-4.net/{HEX_A}/report-final.zip.html")
        );
        assert_eq!(links[0].name, "report-final.zip");
        assert_eq!(links[0].size, Some(13_107_200));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[0].id, LinkId(1));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn follows_html_and_js_pagination() {
        let plugin = XfsFolderDecrypter::new(test_config());
        let harness = CrawlHarness::new(plugin.id().clone());
        let page1 = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_A}/one.zip.html">one.zip</a> (1 MB)</td></tr></table>
            <div class="paging"><a href="?page=2">Next</a></div>
            </body></html>"#
        );
        let page2 = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_B}/two.zip">two.zip</a> (2 MB)</td></tr></table>
            </body></html>"#
        );
        harness.expect(
            Method::Get,
            "https://files.test/folder/123/root",
            FixtureResponse::ok().text(&page1),
        );
        harness.expect(
            Method::Get,
            "https://files.test/folder/123/root?page=2",
            FixtureResponse::ok().text(&page2),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/root"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "one.zip");
        assert_eq!(links[0].size, Some(1_048_576));
        assert_eq!(links[1].name, "two.zip");
        assert_eq!(links[1].size, Some(2_097_152));
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn follows_js_pagination_ajax() {
        let plugin = XfsFolderDecrypter::new(test_config());
        let harness = CrawlHarness::new(plugin.id().clone());
        let page1 = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_A}/one.zip.html">one.zip</a> (1 MB)</td></tr></table>
            <script>setPagination('.files_paging', {{ op: 'user_public', usr_login: 'alice', fld_id: '123', token: 'tok' }});</script>
            </body></html>"#
        );
        let page2 = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_B}/two.zip.html">two.zip</a> (2 MB)</td></tr></table>
            </body></html>"#
        );
        harness.expect(
            Method::Get,
            "https://files.test/folder/123/root",
            FixtureResponse::ok().text(&page1),
        );
        harness.expect(
            Method::Post,
            "https://files.test/folder/123/root",
            FixtureResponse::ok().text(&page2),
        );
        harness.expect(
            Method::Post,
            "https://files.test/folder/123/root",
            FixtureResponse::ok().text("<html><body>empty page</body></html>"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/root"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        let body = recorded[1].body.clone().expect("post body");
        let body = String::from_utf8(body.to_vec()).expect("utf8");
        for field in [
            "op=user_public",
            "load=files",
            "fld_id=123",
            "usr_login=alice",
            "token=tok",
            "page=2",
        ] {
            assert!(body.contains(field), "missing {field} in {body}");
        }
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn recurses_nested_folders_without_loops() {
        let plugin = XfsFolderDecrypter::new(test_config());
        let harness = CrawlHarness::new(plugin.id().clone());
        let root = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_A}/root.zip.html">root.zip</a> (1 MB)</td></tr></table>
            <a href="/users/alice">self</a>
            <a href="/users/alice/456/child">child</a>
            </body></html>"#
        );
        let child = format!(
            r#"<html><body>
            <table><tr><td><a href="/{HEX_C}/child.zip.html">child.zip</a> (3 MB)</td></tr></table>
            <a href="/users/alice">parent</a>
            <a href="/users/alice/456/child">self</a>
            </body></html>"#
        );
        harness.expect(
            Method::Get,
            "https://files.test/users/alice",
            FixtureResponse::ok().text(&root),
        );
        harness.expect(
            Method::Get,
            "https://files.test/users/alice/456/child",
            FixtureResponse::ok().text(&child),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://files.test/users/alice"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2, "links: {links:?}");
        assert_eq!(links[0].name, "root.zip");
        assert_eq!(links[1].name, "child.zip");
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn crawls_xfs5_boot_json() {
        let plugin = XfsFolderDecrypter::new(builtin_config());
        let harness = CrawlHarness::new(plugin.id().clone());
        let page = r#"<html><body><script id="xfs-boot">{"token":"tok-1"}</script></body></html>"#;
        harness.expect(
            Method::Get,
            "https://up-4.net/users/alice",
            FixtureResponse::ok().text(page),
        );
        harness.expect(
            Method::Post,
            "https://up-4.net/",
            FixtureResponse::ok().text(
                r#"{"login":"alice","folder_name":"Alice","folders":[],"files":[{"download_link":"https://up-4.net/aaaa1111bbbb/name.zip","file_name_orig":"name.zip","file_size":"2 MB"}],"paging":{"pages":1}}"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://up-4.net/users/alice"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "name.zip");
        assert_eq!(links[0].size, Some(2_097_152));
        let recorded = harness.recorded();
        let body = recorded[1].body.clone().expect("post body");
        let body = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(body.contains("\"op\":\"user_public\""), "body: {body}");
        assert!(body.contains("\"usr_login\":\"alice\""), "body: {body}");
        assert!(body.contains("\"token\":\"tok-1\""), "body: {body}");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_empty_not_found_and_host_errors() {
        let plugin = XfsFolderDecrypter::new(test_config());

        let empty = CrawlHarness::new(plugin.id().clone());
        empty.expect(
            Method::Get,
            "https://files.test/folder/123/empty",
            FixtureResponse::ok().text("<html><body>nothing here</body></html>"),
        );
        let mut cx = empty.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/empty"),
                &mut cx,
            )
            .await
            .expect_err("empty");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let not_found = CrawlHarness::new(plugin.id().clone());
        not_found.expect(
            Method::Get,
            "https://files.test/folder/123/gone",
            FixtureResponse::new(404),
        );
        let mut cx = not_found.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/gone"),
                &mut cx,
            )
            .await
            .expect_err("not found");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let marker = CrawlHarness::new(plugin.id().clone());
        marker.expect(
            Method::Get,
            "https://files.test/folder/123/invalid",
            FixtureResponse::ok().text("<html>No such folder</html>"),
        );
        let mut cx = marker.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/invalid"),
                &mut cx,
            )
            .await
            .expect_err("marker");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let host_error = CrawlHarness::new(plugin.id().clone());
        host_error.expect(
            Method::Get,
            "https://files.test/folder/123/broken",
            FixtureResponse::new(500),
        );
        let mut cx = host_error.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/broken"),
                &mut cx,
            )
            .await
            .expect_err("host error");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Host)
        ));
    }

    #[tokio::test]
    async fn honours_cancellation_before_requests() {
        let plugin = XfsFolderDecrypter::new(test_config());
        let harness = CrawlHarness::new(plugin.id().clone());
        let mut cx = harness.context();
        cx.cancel.cancel();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://files.test/folder/123/root"),
                &mut cx,
            )
            .await
            .expect_err("cancelled");
        assert!(matches!(err.kind, PluginErrorKind::Stopped));
        assert!(harness.recorded().is_empty());
    }
}
