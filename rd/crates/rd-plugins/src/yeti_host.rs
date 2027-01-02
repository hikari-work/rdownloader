//! `YetiShareCore`-style generic host core driven by a per-host config table.
//!
//! Covers single-domain legacy `YetiShareCore` subclasses that need no login or captcha handling.
//! Configs carry the file URL regex and the folder regex owned by `GenericYetiShareFolder`.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::html::{self, Form, UNKNOWN_FILENAME};
use crate::http_util::{map_http_error, plugin_profile};

const MAX_FOLLOWED_PAGES: usize = 8;

/// Per-host configuration for the generic YetiShare core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YetiHostConfig {
    /// Canonical host (main domain).
    pub host: &'static str,
    /// Unique plugin name for the manifest.
    pub name: &'static str,
    /// Anchored regex matching file download page URLs.
    ///
    /// Rust `regex` has no negative lookahead, so the legacy reserved-prefix exclusion from
    /// `YetiShareCore.getDefaultAnnotationPatternPart()` lives in `match_file_url`. Concrete
    /// hosters route through `manifest.hosts` with the decrypter chain evaluated first, so the
    /// folder decrypter still wins for folder URLs.
    pub file_pattern: &'static str,
    /// Legacy `GenericYetiShareFolder` URL pattern for this host.
    pub folder_pattern: &'static str,
}

/// Config table of legacy `YetiShareCore` subclasses using the generic core.
pub fn yeti_hosts() -> &'static [YetiHostConfig] {
    static HOSTS: &[YetiHostConfig] = &[
        YetiHostConfig {
            host: "anonzip.com",
            name: "AnonzipCom",
            file_pattern: r"^https?://(?:www\.)?anonzip\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:anonzip\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "bippupload.com",
            name: "BippuploadCom",
            file_pattern: r"^https?://(?:www\.)?bippupload\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:bippupload\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "bowfile.com",
            name: "BowfileCom",
            file_pattern: r"^https?://(?:www\.)?bowfile\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:bowfile\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "dasan.co",
            name: "DasanCo",
            file_pattern: r"^https?://(?:www\.)?dasan\.co/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:dasan\.co)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "devdrive.cloud",
            name: "DevdriveCloud",
            file_pattern: r"^https?://(?:www\.)?devdrive\.cloud/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:devdrive\.cloud)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "dosyaupload.com",
            name: "DosyauploadCom",
            file_pattern: r"^https?://(?:www\.)?dosyaupload\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:dosyaupload\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "dr-farfar.net",
            name: "DrFarfarNet",
            file_pattern: r"^https?://(?:www\.)?dr\-farfar\.net/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:dr\-farfar\.net)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "drive.sgpedia.com",
            name: "DriveSgpediaCom",
            file_pattern: r"^https?://(?:www\.)?drive\.sgpedia\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:drive\.sgpedia\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "fhscript.com",
            name: "FhscriptCom",
            file_pattern: r"^https?://(?:www\.)?fhscript\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:fhscript\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "fileknot.io",
            name: "FileknotIo",
            file_pattern: r"^https?://(?:www\.)?fileknot\.io/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:fileknot\.io)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "filestank.com",
            name: "FilestankCom",
            file_pattern: r"^https?://(?:www\.)?filestank\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:filestank\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "filezog.com",
            name: "FilezogCom",
            file_pattern: r"^https?://(?:www\.)?filezog\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:filezog\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "gfxfile.com",
            name: "GfxfileCom",
            file_pattern: r"^https?://(?:www\.)?gfxfile\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:gfxfile\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "iwara.zip",
            name: "IwaraZip",
            file_pattern: r"^https?://(?:www\.)?iwara\.zip/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:iwara\.zip)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "koramaup.com",
            name: "KoramaupCom",
            file_pattern: r"^https?://(?:www\.)?koramaup\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:koramaup\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "sqzfile.com",
            name: "SqzfileCom",
            file_pattern: r"^https?://(?:www\.)?sqzfile\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:sqzfile\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "syncs.online",
            name: "SyncsOnline",
            file_pattern: r"^https?://(?:www\.)?syncs\.online/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:syncs\.online)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "truefile.cc",
            name: "TruefileCc",
            file_pattern: r"^https?://(?:www\.)?truefile\.cc/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:truefile\.cc)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
        YetiHostConfig {
            host: "udrop.com",
            name: "UdropCom",
            file_pattern: r"^https?://(?:www\.)?udrop\.com/[A-Za-z0-9]+(?:/[^/<>]+)?",
            folder_pattern: r#"https?://(?:www\.)?(?:udrop\.com)/(?:folder/(?:[a-f0-9]{32}|\d+(?:/[^<>"]+)?(?:\?sharekey=[A-Za-z0-9\-_]+)?)|shared/[a-z0-9\-_]+)"#,
        },
    ];
    HOSTS
}

/// Find the configured host whose file URL regex matches `url`.
#[cfg(test)]
pub(crate) fn match_file_url(url: &Url) -> Option<&'static YetiHostConfig> {
    static MATCHERS: LazyLock<Vec<(Regex, &'static YetiHostConfig)>> = LazyLock::new(|| {
        yeti_hosts()
            .iter()
            .filter_map(|config| {
                Regex::new(config.file_pattern)
                    .ok()
                    .map(|regex| (regex, config))
            })
            .collect()
    });
    let first = url.path().trim_start_matches('/');
    let first = first.split('/').next().unwrap_or(first);
    if reserved_prefix(first) {
        return None;
    }
    MATCHERS
        .iter()
        .find(|(regex, _)| regex.is_match(url.as_str()))
        .map(|(_, config)| *config)
}

/// Legacy `(?!folder|shared|account|upgrade|faq(?:$|/)|register)` exclusion, without lookahead.
#[cfg(test)]
fn reserved_prefix(segment: &str) -> bool {
    const RESERVED: &[&str] = &["folder", "shared", "account", "upgrade", "register"];
    segment == "faq" || RESERVED.iter().any(|prefix| segment.starts_with(prefix))
}

pub fn manifest(config: &YetiHostConfig) -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{}", config.host),
        kind: PluginKind::Host,
        name: config.name.to_string(),
        display_name: Some(config.host.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![config.host.to_string(), format!("*.{}", config.host)],
        url_patterns: vec![config.file_pattern.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::PREMIUM,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Registration hook for the built-in YetiShare hoster family.
#[must_use]
pub fn builtin_host_plugins() -> Vec<(PluginManifest, Arc<dyn HostPlugin>)> {
    yeti_hosts()
        .iter()
        .map(|config| {
            (
                manifest(config),
                Arc::new(YetiHostPlugin::new(config)) as Arc<dyn HostPlugin>,
            )
        })
        .collect()
}

/// Generic YetiShare host plugin bound to one host config.
pub struct YetiHostPlugin {
    id: PluginId,
    config: &'static YetiHostConfig,
}

impl YetiHostPlugin {
    pub fn new(config: &'static YetiHostConfig) -> Self {
        Self {
            id: PluginId::hoster(config.host),
            config,
        }
    }

    pub fn config(&self) -> &'static YetiHostConfig {
        self.config
    }
}

fn parse_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn response_size(resp: &Response) -> Option<i64> {
    if let Some(total) = resp.content_range().and_then(|range| range.total) {
        return i64::try_from(total).ok();
    }
    if resp.header("content-range").is_some() {
        return None;
    }
    resp.content_length()
        .and_then(|len| i64::try_from(len).ok())
}

fn range_hint(resp: &Response) -> Option<bool> {
    if resp.status == 206 || resp.accepts_ranges() {
        Some(true)
    } else if resp.header("accept-ranges").is_some() {
        Some(false)
    } else {
        None
    }
}

/// True when the response already carries the file payload instead of an HTML page.
fn response_is_download(resp: &Response) -> bool {
    if resp.status == 206 {
        return true;
    }
    if resp.content_disposition_filename().is_some() {
        return true;
    }
    let Some(content_type) = resp.header("content-type") else {
        return false;
    };
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !(mime == "text/html" || mime.starts_with("application/xhtml"))
}

fn pick_filename(
    page_name: Option<String>,
    disposition: Option<&str>,
    final_url: &Url,
    fallback: &str,
) -> String {
    let from_disposition = disposition.map(html::sanitize_filename);
    let from_url = crate::direct_http::filename_from_url(final_url);
    for candidate in [page_name, from_disposition, from_url]
        .into_iter()
        .flatten()
    {
        let sanitized = html::sanitize_filename(&candidate);
        if sanitized != UNKNOWN_FILENAME {
            return sanitized;
        }
    }
    let fallback = html::sanitize_filename(fallback);
    if fallback != UNKNOWN_FILENAME {
        fallback
    } else {
        UNKNOWN_FILENAME.to_string()
    }
}

fn finish_spec(
    link: &mut DownloadLink,
    url: String,
    filename: String,
    size: Option<i64>,
    resumeable: bool,
    range_supported: Option<bool>,
) -> DownloadableSpec {
    link.name = filename.clone();
    link.size = size;
    link.resumeable = Some(resumeable);
    link.availability = Availability::Online;
    DownloadableSpec {
        url,
        headers: Vec::new(),
        filename: Some(filename),
        size,
        resumeable,
        max_chunks: 1,
        range_supported,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PageInfo {
    filename: Option<String>,
    size: Option<i64>,
}

fn extract_page_info(html: &str) -> PageInfo {
    PageInfo {
        filename: extract_page_filename(html),
        // The generic scan runs before `html::parse_file_size` because FileKnot's
        // "Maximum File Upload Size" table yields a false 100 MB match there.
        size: extract_explicit_size(html)
            .or_else(|| generic_page_size(html))
            .or_else(|| html::parse_file_size(html)),
    }
}

fn extract_page_filename(html: &str) -> Option<String> {
    static DL_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)<div\b[^>]*class\s*=\s*["'][^"']*\bdl__name\b[^"']*["'][^>]*>(.*?)</div>"#,
        )
        .expect("dl__name regex is valid")
    });
    static H1_DATA_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<h1\b[^>]*data-name\s*=\s*["']([^"']+)["']"#)
            .expect("h1 data-name regex is valid")
    });
    static H1: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<h1\b[^>]*>(.*?)</h1>").expect("h1 regex is valid"));

    let mut name = DL_NAME
        .captures(html)
        .map(|caps| html::strip_tags(&caps[1]))
        .filter(|text| !text.is_empty());
    if name.is_none() {
        name = H1_DATA_NAME
            .captures(html)
            .map(|caps| html::html_unescape(&caps[1]))
            .filter(|text| !text.is_empty());
    }
    if name.is_none() {
        for caps in H1.captures_iter(html) {
            let text = html::strip_tags(&caps[1]);
            let generic = matches!(
                text.to_ascii_lowercase().as_str(),
                "download" | "free download" | "download file" | "file not found"
            );
            if !text.is_empty() && !generic {
                name = Some(text);
                break;
            }
        }
    }
    if name.is_none() {
        name = html::parse_filename(html);
    }
    name.map(|raw| html::sanitize_filename(&raw))
        .filter(|name| name != UNKNOWN_FILENAME)
}

fn extract_explicit_size(html: &str) -> Option<i64> {
    static DL_SIZE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)<div\b[^>]*class\s*=\s*["'][^"']*\bdl__size\b[^"']*["'][^>]*>(.*?)</div>"#,
        )
        .expect("dl__size regex is valid")
    });
    static SPAN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<span\b[^>]*>(.*?)</span>").expect("span regex is valid")
    });
    if let Some(caps) = DL_SIZE.captures(html) {
        if let Some(size) = parse_size_token(&html::strip_tags(&caps[1])) {
            return Some(size);
        }
    }
    for caps in SPAN.captures_iter(html) {
        let text = html::strip_tags(&caps[1]);
        let lower = text.to_ascii_lowercase();
        if lower.contains("filesize") || lower.contains("file size") {
            if let Some(size) = parse_size_token(&text) {
                return Some(size);
            }
        }
    }
    None
}

fn generic_page_size(html: &str) -> Option<i64> {
    static DROP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<title\b[^>]*>.*?</title>|<meta\b[^>]*>")
            .expect("drop-block regex is valid")
    });
    let cleaned = DROP.replace_all(html, " ");
    parse_size_token(&cleaned)
}

/// Parse a size token like `9.99 KB` into bytes, skipping rate/space markers.
fn parse_size_token(text: &str) -> Option<i64> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(\d+(?:[.,]\d+)?)\s*(bytes?|[kmgt]i?b)\b")
            .expect("size token regex is valid")
    });
    for caps in TOKEN.captures_iter(text) {
        let full = caps.get(0)?;
        let rest = text[full.end()..].trim_start();
        let lower = rest.to_ascii_lowercase();
        let skipped = lower.starts_with('/')
            || lower.starts_with("ps")
            || (lower.starts_with("per")
                && !lower[3..].starts_with(|ch: char| ch.is_ascii_alphanumeric()))
            || lower.starts_with("storage")
            || lower.starts_with("disk")
            || lower.starts_with("space")
            || lower.starts_with("traffic");
        if skipped {
            continue;
        }
        let value: f64 = caps[1].replace(',', ".").parse().ok()?;
        let unit = caps[2].to_ascii_lowercase();
        let multiplier = match unit.as_str() {
            "b" | "byte" | "bytes" => 1.0,
            "kb" | "kib" => 1024.0,
            "mb" | "mib" => 1024.0 * 1024.0,
            "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
            "tb" | "tib" => 1024.0_f64.powi(4),
            _ => continue,
        };
        let bytes = value * multiplier;
        if !bytes.is_finite() || bytes < 0.0 {
            continue;
        }
        return Some(bytes.round() as i64);
    }
    None
}

/// Decoded quoted string literals from HTML/JS (JSON escapes, backslash escapes, entities).
fn quoted_strings(html: &str) -> Vec<String> {
    static DOUBLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).expect("double-quoted regex is valid"));
    static SINGLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"'(?:[^'\\]|\\.)*'").expect("single-quoted regex is valid"));
    let mut out = Vec::new();
    for m in DOUBLE.find_iter(html) {
        let raw = m.as_str();
        match serde_json::from_str::<String>(raw) {
            Ok(decoded) => {
                out.push(html::html_unescape(&decoded));
                out.push(decoded);
            }
            Err(_) => {
                let inner = &raw[1..raw.len() - 1];
                out.push(html::html_unescape(inner));
            }
        }
    }
    for m in SINGLE.find_iter(html) {
        let raw = m.as_str();
        let inner = &raw[1..raw.len() - 1];
        let unescaped = inner.replace("\\/", "/").replace("\\'", "'");
        out.push(html::html_unescape(&unescaped));
    }
    out
}

fn direct_candidate(raw: &str, base: &Url) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let has_token = trimmed.to_ascii_lowercase().contains("download_token=");
    let resolved = html::resolve_url(base, trimmed)?;
    let url = parse_url(&resolved)?;
    let path = url.path();
    let path_match = (path.contains("/files/") && !path.contains("/themes/"))
        || path.contains("/account/direct_download/");
    (has_token || path_match).then(|| url.to_string())
}

fn extract_direct_download(html: &str, base: &Url) -> Option<String> {
    for candidate in quoted_strings(html) {
        if let Some(url) = direct_candidate(&candidate, base) {
            return Some(url);
        }
    }
    static TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"triggerFileDownload\(\s*(\d+)\s*\)").expect("trigger regex is valid")
    });
    let caps = TRIGGER.captures(html)?;
    let resolved = html::resolve_url(base, &format!("/account/direct_download/{}", &caps[1]))?;
    parse_url(&resolved).map(|url| url.to_string())
}

fn extract_continue_link(html: &str, base: &Url) -> Option<String> {
    for candidate in quoted_strings(html) {
        let trimmed = candidate.trim();
        if !trimmed.contains("pt=") || trimmed.chars().any(char::is_whitespace) {
            continue;
        }
        if !(trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("//"))
        {
            continue;
        }
        let Some(resolved) = html::resolve_url(base, trimmed) else {
            continue;
        };
        if parse_url(&resolved).is_some() {
            return Some(resolved);
        }
    }
    None
}

fn has_captcha(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    [
        "g-recaptcha",
        "recaptcha/api",
        "h-captcha",
        "hcaptcha",
        "cf-turnstile",
        "solvemedia",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn looks_offline(html: &str, url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    path == "/error.html"
        || path == "/index.html"
        || html.to_ascii_lowercase().contains("file not found")
}

fn is_login_or_search(form: &Form) -> bool {
    let action = form.action.to_ascii_lowercase();
    if action.contains("login") || action.contains("search") {
        return true;
    }
    let has_password = form.inputs.iter().any(|(name, _)| {
        let name = name.to_ascii_lowercase();
        name.contains("password") || name.contains("pass")
    });
    let has_download_switch = form
        .inputs
        .iter()
        .any(|(name, _)| name == "submitted" || name == "hash" || name.starts_with("method_"));
    has_password && !has_download_switch
}

fn select_download_form(html: &str) -> Option<Form> {
    static FORM_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<form\b[^>]*>.*?</form>").expect("form block regex is valid")
    });
    let mut submitted = None;
    let mut free = None;
    for m in FORM_BLOCK.find_iter(html) {
        let Some(form) = html::extract_form(m.as_str()) else {
            continue;
        };
        if is_login_or_search(&form) {
            continue;
        }
        let has_input = |name: &str| form.inputs.iter().any(|(input, _)| input == name);
        if form.action.contains("pt=") {
            return Some(form);
        }
        if has_input("submitted") && submitted.is_none() {
            submitted = Some(form);
            continue;
        }
        if has_input("method_free") && free.is_none() {
            free = Some(form);
        }
    }
    submitted.or(free)
}

fn form_body(form: &Form, premium: bool) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in &form.inputs {
        if name == "method_premium" && !premium {
            continue;
        }
        if name == "method_free" && premium {
            continue;
        }
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

/// Pre-download wait timer from inline JS, timer markup or JSON payload.
fn parse_wait_seconds(html: &str) -> Option<u64> {
    static VAR_SECONDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)var\s+seconds\s*=\s*(\d+)\s*;").expect("var seconds regex is valid")
    });
    static TIMER_HTML: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\.download-timer-seconds['"]?\)\s*\.html\(\s*(\d+)\s*\)"#)
            .expect("timer html regex is valid")
    });
    static TIMER_BETWEEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)download-timer-seconds[^>]{0,120}>\s*(\d+)\s*<")
            .expect("timer markup regex is valid")
    });
    static JSON_SECONDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)"(?:seconds|cooldown)"\s*:\s*"?(\d+)"#)
            .expect("json seconds regex is valid")
    });
    for regex in [&*VAR_SECONDS, &*TIMER_HTML, &*TIMER_BETWEEN, &*JSON_SECONDS] {
        if let Some(caps) = regex.captures(html) {
            if let Ok(seconds) = caps[1].parse::<u64>() {
                return Some(seconds);
            }
        }
    }
    None
}

async fn wait_for_timer(cx: &PluginContext, seconds: Option<u64>) -> Result<(), PluginError> {
    let Some(seconds) = seconds.filter(|&value| value > 0) else {
        return Ok(());
    };
    // Legacy waitTime adds one second of headroom.
    let wait = Duration::from_secs(seconds.saturating_add(1));
    tokio::select! {
        _ = cx.cancel.cancelled() => Err(PluginError::stopped()),
        _ = tokio::time::sleep(wait) => Ok(()),
    }
}

impl YetiHostPlugin {
    async fn resolve(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
        premium: bool,
    ) -> Result<DownloadableSpec, PluginError> {
        let url = parse_url(&link.url).ok_or_else(|| PluginError::defect("yeti: invalid url"))?;
        let mut profile = plugin_profile();
        let mut request = Some(RequestSpec::get(url));
        let mut page_name: Option<String> = None;
        let mut page_size: Option<i64> = None;
        let mut followed = 0usize;
        loop {
            let Some(spec) = request.take() else {
                return Err(PluginError::defect(
                    "yeti: download form did not yield a download url",
                ));
            };
            let resp = cx
                .http
                .request(&mut profile, spec)
                .await
                .map_err(map_http_error)?;
            let status = resp.status;
            if matches!(status, 404 | 410) {
                link.availability = Availability::Offline;
                return Err(PluginError::offline("yeti file offline"));
            }
            if !(200..300).contains(&status) {
                return Err(PluginError::temp_unavailable(format!(
                    "yeti download page status {status}"
                )));
            }
            if response_is_download(&resp) {
                let final_url = resp.url.clone();
                let disposition = resp.content_disposition_filename();
                let filename =
                    pick_filename(page_name, disposition.as_deref(), &final_url, &link.name);
                let size = response_size(&resp).or(page_size);
                let hint = range_hint(&resp);
                let resumeable = hint == Some(true);
                return Ok(finish_spec(
                    link,
                    final_url.to_string(),
                    filename,
                    size,
                    resumeable,
                    hint,
                ));
            }
            let current_url = resp.url.clone();
            let body = resp.body.text().await.map_err(map_http_error)?;
            let page = extract_page_info(&body);
            if let Some(name) = page.filename {
                page_name = Some(name);
            }
            if page.size.is_some() {
                page_size = page.size;
            }
            let seconds = parse_wait_seconds(&body);

            if let Some(direct) = extract_direct_download(&body, &current_url) {
                wait_for_timer(cx, seconds).await?;
                let direct_url = parse_url(&direct)
                    .ok_or_else(|| PluginError::defect("yeti: invalid direct url"))?;
                let filename = pick_filename(page_name.clone(), None, &direct_url, &link.name);
                return Ok(finish_spec(link, direct, filename, page_size, false, None));
            }
            if has_captcha(&body) {
                return Err(PluginError::captcha_required("yeti: captcha required"));
            }
            let next = if let Some(form) = select_download_form(&body) {
                wait_for_timer(cx, seconds).await?;
                let action = html::resolve_url(&current_url, &form.action)
                    .unwrap_or_else(|| current_url.to_string());
                let post_url = parse_url(&action)
                    .ok_or_else(|| PluginError::defect("yeti: invalid form action"))?;
                let form_body = form_body(&form, premium);
                RequestSpec::post(post_url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(form_body)
            } else if let Some(continue_link) = extract_continue_link(&body, &current_url) {
                wait_for_timer(cx, seconds).await?;
                let next_url = parse_url(&continue_link)
                    .ok_or_else(|| PluginError::defect("yeti: invalid continue url"))?;
                RequestSpec::get(next_url)
            } else if looks_offline(&body, &current_url) {
                link.availability = Availability::Offline;
                return Err(PluginError::offline("yeti file offline"));
            } else {
                return Err(PluginError::defect(
                    "yeti: download form did not yield a download url",
                ));
            };
            if followed >= MAX_FOLLOWED_PAGES {
                return Err(PluginError::defect(
                    "yeti: download form did not yield a download url",
                ));
            }
            followed += 1;
            request = Some(next);
        }
    }
}

#[async_trait]
impl HostPlugin for YetiHostPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::PREMIUM
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(url) = parse_url(&link.url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut profile = plugin_profile();
        let resp = cx
            .http
            .request(&mut profile, RequestSpec::get(url))
            .await
            .map_err(map_http_error)?;
        match resp.status {
            404 | 410 => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            200..=299 => {
                if response_is_download(&resp) {
                    let final_url = resp.url.clone();
                    if let Some(name) = resp.content_disposition_filename() {
                        link.name = html::sanitize_filename(&name);
                    } else if let Some(name) = crate::direct_http::filename_from_url(&final_url) {
                        link.name = name;
                    }
                    if let Some(size) = response_size(&resp) {
                        link.size = Some(size);
                    }
                    link.availability = Availability::Online;
                    return Ok(Availability::Online);
                }
                let final_url = resp.url.clone();
                let body = resp.body.text().await.map_err(map_http_error)?;
                let page = extract_page_info(&body);
                if let Some(name) = page.filename {
                    link.name = name;
                }
                if let Some(size) = page.size {
                    link.size = Some(size);
                }
                if looks_offline(&body, &final_url) {
                    link.availability = Availability::Offline;
                    return Ok(Availability::Offline);
                }
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            _ => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx, false).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx, true).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const FILEKNOT_FIRST_PAGE: &str = r#"<html><head><title>FileKnot</title>
<script>var seconds = 0;
var nextLink = "https:\/\/fileknot.io\/abc123\u003Fpt\u003DtokenA";</script></head><body>
<h1 data-name="Guide.txt">Download file</h1>
<span class="gx-pill">9.99 KB</span>
<span class="gx-pill">750 KB/s</span>
<span class="gx-pill">500 KBps</span>
<span class="gx-pill">15 Seconds</span>
</body></html>"#;

    const FILEKNOT_FORM_PAGE: &str = r#"<html><body>
<h1>Guide.txt</h1>
<form method="POST" action="/download/abc123">
<input type="hidden" name="submitted" value="1">
<input type="hidden" name="hash" value="deadbeef">
<input type="submit" name="method_free" value="True">
<input type="submit" name="method_premium" value="True">
</form></body></html>"#;

    const DIRECT_TOKEN_PAGE: &str = r#"<html><body>
<div class="dl__name">report.pdf</div>
<div class="dl__size">2 MB</div>
<a href="/files/report.pdf?download_token=abc123">Download</a>
</body></html>"#;

    const CAPTCHA_PAGE: &str = r#"<html><body>
<div class="g-recaptcha" data-sitekey="x"></div>
<form method="POST" action="/download/abc123">
<input type="hidden" name="submitted" value="1">
<input type="submit" name="method_free" value="True">
</form></body></html>"#;

    fn config(host: &str) -> &'static YetiHostConfig {
        yeti_hosts()
            .iter()
            .find(|cfg| cfg.host == host)
            .expect("configured host")
    }

    #[test]
    fn manifests_validate_and_registry_holds_every_host() {
        let registry = crate::registry();
        assert_eq!(yeti_hosts().len(), 19);
        let unique: HashSet<(&str, &str)> = yeti_hosts()
            .iter()
            .map(|cfg| (cfg.host, cfg.name))
            .collect();
        assert_eq!(unique.len(), yeti_hosts().len());
        for cfg in yeti_hosts() {
            let manifest = manifest(cfg);
            assert_manifest_valid(&manifest);
            assert_eq!(manifest.id, format!("hoster:{}", cfg.host));
            assert!(registry
                .host_plugin_by_id(&PluginId::hoster(cfg.host))
                .is_some());
            assert_eq!(
                cfg.folder_pattern,
                crate::yeti_folder::folder_pattern(&[cfg.host])
            );
        }
    }

    #[test]
    fn file_url_matcher_matches_hosts_and_rejects_folders() {
        for cfg in yeti_hosts() {
            let file = Url::parse(&format!("https://{}/abc123", cfg.host)).expect("url");
            let matched = match_file_url(&file).expect("matched");
            assert_eq!(matched.host, cfg.host);
            let folder = Url::parse(&format!(
                "https://{}/folder/0123456789abcdef0123456789abcdef",
                cfg.host
            ))
            .expect("url");
            assert!(match_file_url(&folder).is_none());
            let www_file =
                Url::parse(&format!("https://www.{}/abc123/file.bin", cfg.host)).expect("url");
            assert_eq!(
                match_file_url(&www_file).map(|cfg| cfg.host),
                Some(cfg.host)
            );
            for path in ["account/login", "faq", "upgrade"] {
                let reserved = Url::parse(&format!("https://{}/{}", cfg.host, path)).expect("url");
                assert!(match_file_url(&reserved).is_none(), "{}", reserved);
            }
        }
    }

    #[tokio::test]
    async fn live_style_chain_follows_escaped_next_link_and_form_hash() {
        let plugin = YetiHostPlugin::new(config("fileknot.io"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://fileknot.io/abc123/Guide.txt",
            FixtureResponse::ok().text(FILEKNOT_FIRST_PAGE),
        );
        harness.expect(
            Method::Get,
            "https://fileknot.io/abc123?pt=tokenA",
            FixtureResponse::ok().text(FILEKNOT_FORM_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://fileknot.io/download/abc123",
            FixtureResponse::new(302).location(
                "https://fs7.fileknot.io/token/download/free/abc123/Guide.txt?download_token=tok",
            ),
        );
        harness.expect(
            Method::Get,
            "https://fs7.fileknot.io/token/download/free/abc123/Guide.txt?download_token=tok",
            FixtureResponse::ok()
                .header("Content-Disposition", "attachment; filename=\"Guide.txt\"")
                .header("Content-Length", "10229")
                .header("Accept-Ranges", "bytes"),
        );
        let mut link = harness.link("https://fileknot.io/abc123/Guide.txt");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://fs7.fileknot.io/token/download/free/abc123/Guide.txt?download_token=tok"
        );
        assert_eq!(spec.filename.as_deref(), Some("Guide.txt"));
        assert_eq!(spec.size, Some(10229));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(spec.range_supported, Some(true));
        assert_eq!(link.name, "Guide.txt");
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 4);
        assert_eq!(recorded[2].method, Method::Post);
        let body = recorded[2].body.clone().expect("form body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(body.contains("hash=deadbeef"), "body: {body}");
        assert!(body.contains("submitted=1"), "body: {body}");
        assert!(body.contains("method_free=True"), "body: {body}");
        assert!(!body.contains("method_premium"), "body: {body}");
    }

    #[tokio::test]
    async fn direct_token_link_returns_spec_from_page() {
        let plugin = YetiHostPlugin::new(config("anonzip.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://anonzip.com/abc123",
            FixtureResponse::ok().text(DIRECT_TOKEN_PAGE),
        );
        let mut link = harness.link("https://anonzip.com/abc123");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://anonzip.com/files/report.pdf?download_token=abc123"
        );
        assert_eq!(spec.filename.as_deref(), Some("report.pdf"));
        assert_eq!(spec.size, Some(2 * 1024 * 1024));
        assert!(!spec.resumeable);
        assert_eq!(spec.range_supported, None);
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn captcha_offline_and_defect_pages_map_to_errors() {
        let plugin = YetiHostPlugin::new(config("anonzip.com"));

        let captcha = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        captcha.expect(
            Method::Get,
            "https://anonzip.com/abc123",
            FixtureResponse::ok().text(CAPTCHA_PAGE),
        );
        let mut link = captcha.link("https://anonzip.com/abc123");
        let err = captcha
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("captcha");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        assert_eq!(err.message, "yeti: captcha required");
        assert_eq!(captcha.recorded().len(), 1);
        captcha.assert_all_consumed();

        let offline = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        offline.expect(
            Method::Get,
            "https://anonzip.com/abc123",
            FixtureResponse::new(404),
        );
        let mut link = offline.link("https://anonzip.com/abc123");
        let err = offline
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, PluginErrorKind::Offline);
        assert_eq!(link.availability, Availability::Offline);

        let defect = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        defect.expect(
            Method::Get,
            "https://anonzip.com/abc123",
            FixtureResponse::ok().text("<html><body><p>nothing here</p></body></html>"),
        );
        let mut link = defect.link("https://anonzip.com/abc123");
        let err = defect
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("defect");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(
            err.message,
            "yeti: download form did not yield a download url"
        );
    }

    #[tokio::test]
    async fn check_link_reports_online_without_solving_captcha() {
        let plugin = YetiHostPlugin::new(config("anonzip.com"));
        let online = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        online.expect(
            Method::Get,
            "https://anonzip.com/abc123",
            FixtureResponse::ok().text(CAPTCHA_PAGE),
        );
        let mut link = online.link("https://anonzip.com/abc123");
        let availability = online
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        online.assert_all_consumed();
    }

    #[test]
    fn page_info_reads_fileknot_pill_before_upload_limit_table() {
        let html = r#"<html><body>
<li>Speed limited to 750 KB/s</li>
<span class="gx-pill">500 KBps</span>
<span class="gx-pill">15 Seconds</span>
<span class="gx-pill"><i class="fas fa-weight-hanging"></i> 9.99 KB</span>
<table><tr><td>Maximum File Upload Size</td><td>100 MB</td></tr></table>
<h1 class="gx-file__name" data-name="Guide.txt"></h1>
</body></html>"#;
        let page = extract_page_info(html);
        assert_eq!(page.filename.as_deref(), Some("Guide.txt"));
        assert_eq!(page.size, Some(10_230));
    }

    #[test]
    fn wait_parser_reads_seconds_values() {
        assert_eq!(parse_wait_seconds("var seconds = 15;"), Some(15));
        assert_eq!(parse_wait_seconds("var seconds = 0;"), Some(0));
    }
}
