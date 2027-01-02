//! Generic `KernelVideoSharingComV2` host core driven by a per-host config table
//! (`jd/plugins/hoster/KernelVideoSharingComV2.java`).
//!
//! Supports direct and relative progressive media URLs plus HLS URLs found in page HTML and
//! player variables. Login/account flows, encrypted `function/0/` URLs and per-host overrides are
//! out of scope.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::{hls_output_filename, Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::html::{self, UNKNOWN_FILENAME};
use crate::http_util::{map_http_error, plugin_profile};

/// Per-host configuration for the generic KVS core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvsHostConfig {
    pub host: &'static str,
    pub name: &'static str,
    pub file_pattern: &'static str,
    pub embed_pattern: &'static str,
}

static HOSTS: &[KvsHostConfig] = &[
    KvsHostConfig {
        host: "kvs-demo.com",
        name: "KvsDemoCom",
        file_pattern: r"(?i)^https?://(?:www\.)?kvs-demo\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?kvs-demo\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "tktube.com",
        name: "TktubeCom",
        file_pattern: r"(?i)^https?://(?:www\.)?tktube\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?tktube\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "vjav.com",
        name: "VjavCom",
        file_pattern: r"(?i)^https?://(?:www\.)?vjav\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?vjav\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "anyporn.com",
        name: "AnypornCom",
        file_pattern: r"(?i)^https?://(?:www\.)?anyporn\.com/\d+/?(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?anyporn\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "fapality.com",
        name: "FapalityCom",
        file_pattern: r"(?i)^https?://(?:www\.)?fapality\.com/\d+/?(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?fapality\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "porngem.com",
        name: "PorngemCom",
        file_pattern: r"(?i)^https?://(?:www\.)?porngem\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+-\d+(?:/?|\.html)|/(?:[a-z]{2}/)?videos?/[\w-]+/?|/(?:[a-z]{2}/)?\d+/[\w-]+/?|/\d+/?|/(?:[a-z]{2}/)?\d+-[a-z0-9-]+/?|/(?:[a-z]{2}/)?[a-z0-9-]+\.html|/(?:[a-z]{2}/)?[a-z0-9-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?porngem\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "xerotica.com",
        name: "XeroticaCom",
        file_pattern: r"(?i)^https?://(?:www\.)?xerotica\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+-\d+(?:/?|\.html)|/(?:[a-z]{2}/)?videos?/[\w-]+/?|/(?:[a-z]{2}/)?\d+/[\w-]+/?|/\d+/?|/(?:[a-z]{2}/)?\d+-[a-z0-9-]+/?|/(?:[a-z]{2}/)?[a-z0-9-]+\.html|/(?:[a-z]{2}/)?[a-z0-9-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?xerotica\.com/embed/\d+/?(?:[?#].*)?$",
    },
    KvsHostConfig {
        host: "uiporn.com",
        name: "UipornCom",
        file_pattern: r"(?i)^https?://(?:www\.)?uiporn\.com(?:/(?:[a-z]{2}/)?videos?/\d+/[\w-]+/?|/(?:[a-z]{2}/)?videos?/[\w-]+-\d+(?:/?|\.html)|/(?:[a-z]{2}/)?videos?/[\w-]+/?|/(?:[a-z]{2}/)?\d+/[\w-]+/?|/\d+/?|/(?:[a-z]{2}/)?\d+-[a-z0-9-]+/?|/(?:[a-z]{2}/)?[a-z0-9-]+\.html|/(?:[a-z]{2}/)?[a-z0-9-]+/?)(?:[?#].*)?$",
        embed_pattern: r"(?i)^https?://(?:www\.)?uiporn\.com/embed/\d+/?(?:[?#].*)?$",
    },
];

/// Config table of legacy `KernelVideoSharingComV2` subclasses using the generic core.
pub fn kvs_hosts() -> &'static [KvsHostConfig] {
    HOSTS
}

pub fn manifest(config: &KvsHostConfig) -> PluginManifest {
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
        url_patterns: vec![
            config.file_pattern.to_string(),
            config.embed_pattern.to_string(),
        ],
        extensions: Vec::new(),
        features: PluginFeatures::VIDEO_STREAMING | PluginFeatures::XXX,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Generic KVS host plugin bound to one host config.
pub struct KvsPlugin {
    id: PluginId,
    config: &'static KvsHostConfig,
}

impl KvsPlugin {
    pub fn new(config: &'static KvsHostConfig) -> Self {
        Self {
            id: PluginId::hoster(config.host),
            config,
        }
    }
}

/// All built-in KVS host plugins, one per configured host.
pub fn builtin_host_plugins() -> Vec<(PluginManifest, Arc<dyn HostPlugin>)> {
    kvs_hosts()
        .iter()
        .map(|config| {
            (
                manifest(config),
                Arc::new(KvsPlugin::new(config)) as Arc<dyn HostPlugin>,
            )
        })
        .collect()
}

fn parse_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn page_offline(status: u16, final_url: &Url, body: &str) -> bool {
    if matches!(status, 403 | 404 | 410) {
        return true;
    }
    let path = final_url.path();
    if path == "/"
        || path.to_ascii_lowercase().starts_with("/404.php")
        || path.to_ascii_lowercase().starts_with("/410.php")
    {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    [
        "this video has been removed",
        "this video no longer exists",
        "the video has been deleted",
        "this video has been deleted",
        "video is not found",
        "deleted by the owner request",
        "video removed due to dmca",
        "location.href = '/404.php'",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_embed_path(path: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)^/embed/\d+/?$").expect("embed path regex is valid"));
    RE.is_match(path)
}

fn clean_title(text: &str) -> Option<String> {
    let cleaned = html::strip_tags(text);
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn title_from_url(url: &Url) -> Option<String> {
    static LEADING_DIGITS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\d+-").expect("leading digits regex is valid"));
    static TRAILING_DIGITS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"-\d+$").expect("trailing digits regex is valid"));
    let segment = url
        .path_segments()?
        .filter(|part| !part.is_empty())
        .next_back()?;
    let decoded = html::percent_decode(segment);
    let mut value = decoded.as_str();
    if let Some(stripped) = value.strip_suffix(".html") {
        value = stripped;
    }
    let value = LEADING_DIGITS.replace(value, "");
    let value = TRAILING_DIGITS.replace(&value, "");
    if value.is_empty() || value.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let spaced = value.replace('-', " ");
    let title = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() || title.eq_ignore_ascii_case("Related Videos") {
        None
    } else {
        Some(title)
    }
}

fn extract_title(body: &str, page_url: &Url) -> Option<String> {
    static EMBED_TITLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<title[^>]*>\s*([^<"]*?)\s*[/-]\s*Embed\s*(?:Player|Video)\s*</title>"#)
            .expect("embed title regex is valid")
    });
    static HEADING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<h[12]\b[^>]*>(.*?)</h[12]\s*>").expect("heading regex is valid")
    });
    static OG_TITLE_PROPERTY_FIRST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<meta\b[^>]*\bproperty\s*=\s*["']og:title["'][^>]*\bcontent\s*=\s*["']([^"']+)["']"#)
            .expect("og title regex is valid")
    });
    static OG_TITLE_CONTENT_FIRST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bproperty\s*=\s*["']og:title["']"#)
            .expect("og title regex is valid")
    });
    static TITLE_TAG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex is valid")
    });

    if is_embed_path(page_url.path()) {
        if let Some(caps) = EMBED_TITLE.captures(body) {
            if let Some(title) = clean_title(&caps[1]) {
                return Some(title);
            }
        }
    }
    for caps in HEADING.captures_iter(body) {
        if let Some(title) = clean_title(&caps[1]) {
            if !title.eq_ignore_ascii_case("Related Videos") {
                return Some(title);
            }
        }
    }
    for regex in [&*OG_TITLE_PROPERTY_FIRST, &*OG_TITLE_CONTENT_FIRST] {
        if let Some(caps) = regex.captures(body) {
            if let Some(title) = clean_title(&caps[1]) {
                return Some(title);
            }
        }
    }
    if let Some(caps) = TITLE_TAG.captures(body) {
        if let Some(title) = clean_title(&caps[1]) {
            let cut = [title.find(" - "), title.find(" | ")]
                .into_iter()
                .flatten()
                .min();
            let prefix = cut.map(|pos| &title[..pos]).unwrap_or(&title).trim();
            if !prefix.is_empty() {
                return Some(prefix.to_string());
            }
        }
    }
    title_from_url(page_url)
}

fn page_title(body: &str, page_url: &Url, fallback: &str) -> String {
    let raw = extract_title(body, page_url)
        .or_else(|| title_from_url(page_url))
        .or_else(|| {
            let trimmed = fallback.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .unwrap_or_else(|| "video".to_string());
    let sanitized = html::sanitize_filename(&raw);
    let base = if sanitized == UNKNOWN_FILENAME {
        "video".to_string()
    } else {
        sanitized
    };
    hls_output_filename(&base)
}

async fn fetch_page(cx: &PluginContext, url: Url) -> Result<Response, PluginError> {
    let mut profile = plugin_profile();
    cx.http
        .request(&mut profile, RequestSpec::get(url))
        .await
        .map_err(map_http_error)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    url: String,
    quality: Option<u32>,
    hls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MediaChoice {
    url: String,
    quality: Option<u32>,
    hls: bool,
}

enum MediaLookup {
    Found(MediaChoice),
    Encrypted,
    None,
}

struct ResolvedMedia {
    choice: MediaChoice,
    media_base_url: String,
    embed_page: Option<(Url, String)>,
}

static FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*["']([^"']*)["']"#)
        .expect("field regex is valid")
});
static SOURCES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)\bsources\s*[:=]\s*\[(.*?)\]").expect("sources regex is valid")
});
static ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\{([^{}]*)\}").expect("item regex is valid"));
static SOURCE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<source\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).expect("source regex is valid")
});
static VIDEO_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<video\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).expect("video regex is valid")
});
static OG_VIDEO_PROPERTY_FIRST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta\b[^>]*\bproperty\s*=\s*["']og:video(?::url)?["'][^>]*\bcontent\s*=\s*["']([^"']+)["']"#)
        .expect("og video regex is valid")
});
static OG_VIDEO_CONTENT_FIRST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bproperty\s*=\s*["']og:video(?::url)?["']"#)
        .expect("og video regex is valid")
});
static GET_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://[a-z0-9.\-/]+/get_file/[^"'<>\s]+"#)
        .expect("get_file regex is valid")
});
static IFRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).expect("iframe regex is valid")
});

fn quality_from(label: Option<&str>, url_path: &str) -> Option<u32> {
    if let Some(label) = label {
        let lowered = label.trim().to_ascii_lowercase();
        let digits: String = lowered
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        if let Ok(height) = digits.parse::<u32>() {
            if (100..=4320).contains(&height) {
                return Some(height);
            }
        }
        let alias = match lowered.as_str() {
            "hq" | "hd" => Some(720),
            "sd" => Some(480),
            "fhd" => Some(1080),
            "2k" => Some(1440),
            "4k" => Some(2160),
            "standard" => Some(360),
            _ => None,
        };
        if alias.is_some() {
            return alias;
        }
    }
    let lower_path = url_path.to_ascii_lowercase();
    static P_QUALITY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\d{3,4})p").expect("quality regex is valid"));
    if let Some(caps) = P_QUALITY.captures(&lower_path) {
        if let Ok(height) = caps[1].parse::<u32>() {
            return Some(height);
        }
    }
    static EXT_QUALITY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[_-](\d{3,4})\.(?:mp4|flv|m3u8)").expect("quality regex is valid")
    });
    EXT_QUALITY
        .captures(&lower_path)
        .and_then(|caps| caps[1].parse::<u32>().ok())
}

fn add_candidate(
    raw: &str,
    label: Option<&str>,
    base: &Url,
    out: &mut Vec<Candidate>,
    seen: &mut HashSet<String>,
    saw_encrypted: &mut bool,
) {
    let trimmed = raw.trim();
    if trimmed.starts_with("function/0/") {
        *saw_encrypted = true;
        return;
    }
    if !(trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with('/'))
    {
        return;
    }
    let decoded = html::html_unescape(trimmed);
    let normalized = decoded.replace("\\/", "/");
    let Some(resolved) = html::resolve_url(base, &normalized) else {
        return;
    };
    let Ok(url) = Url::parse(&resolved) else {
        return;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return;
    }
    let lower_url = resolved.to_ascii_lowercase();
    let lower_path = url.path().to_ascii_lowercase();
    if [
        "_preview.mp4",
        "_preview_big.mp4",
        "preview_preview.mp4",
        "_trailer.mp4",
    ]
    .iter()
    .any(|marker| lower_url.contains(marker))
        || lower_path.ends_with(".jpg")
        || lower_path.ends_with("/jpg/")
        || lower_url.ends_with(".jpg")
        || lower_url.ends_with("/jpg/")
    {
        return;
    }
    if !lower_path.contains("/get_file/")
        && !(lower_path.ends_with(".mp4")
            || lower_path.ends_with(".flv")
            || lower_path.ends_with(".m3u8"))
    {
        return;
    }
    if !seen.insert(resolved.clone()) {
        return;
    }
    let hls = lower_path.ends_with(".m3u8");
    out.push(Candidate {
        url: resolved,
        quality: quality_from(label, url.path()),
        hls,
    });
}

fn collect_candidates(body: &str, base: &Url) -> (Vec<Candidate>, bool) {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut saw_encrypted = false;

    let mut labels: HashMap<String, String> = HashMap::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    for caps in FIELD_RE.captures_iter(body) {
        let key = caps[1].to_ascii_lowercase();
        let value = caps[2].to_string();
        if key.ends_with("_text") {
            labels.insert(key.trim_end_matches("_text").to_string(), value);
        } else {
            fields.push((key, value));
        }
    }
    for (key, value) in &fields {
        if key.starts_with("video_url") || key.starts_with("video_alt_url") {
            let label = labels.get(key).map(String::as_str);
            add_candidate(value, label, base, &mut out, &mut seen, &mut saw_encrypted);
        }
    }

    for block in SOURCES_RE.captures_iter(body) {
        for item in ITEM_RE.captures_iter(&block[1]) {
            let mut file: Option<String> = None;
            let mut label: Option<String> = None;
            for caps in FIELD_RE.captures_iter(&item[1]) {
                let key = caps[1].to_ascii_lowercase();
                if key == "file" && file.is_none() {
                    file = Some(caps[2].to_string());
                } else if key == "label" && label.is_none() {
                    label = Some(caps[2].to_string());
                }
            }
            if let Some(file) = file {
                add_candidate(
                    &file,
                    label.as_deref(),
                    base,
                    &mut out,
                    &mut seen,
                    &mut saw_encrypted,
                );
            }
        }
    }

    for regex in [
        &*SOURCE_TAG_RE,
        &*VIDEO_TAG_RE,
        &*OG_VIDEO_PROPERTY_FIRST,
        &*OG_VIDEO_CONTENT_FIRST,
    ] {
        for caps in regex.captures_iter(body) {
            add_candidate(
                &caps[1],
                None,
                base,
                &mut out,
                &mut seen,
                &mut saw_encrypted,
            );
        }
    }

    for found in GET_FILE_RE.find_iter(body) {
        let prefix = &body[..found.start()];
        let wrapped = prefix
            .get(prefix.len().saturating_sub("function/0/".len())..)
            .map(|tail| tail.eq_ignore_ascii_case("function/0/"))
            .unwrap_or(false);
        if wrapped {
            saw_encrypted = true;
            continue;
        }
        add_candidate(
            found.as_str(),
            None,
            base,
            &mut out,
            &mut seen,
            &mut saw_encrypted,
        );
    }

    (out, saw_encrypted)
}

fn choose_media(candidates: &[Candidate], saw_encrypted: bool) -> MediaLookup {
    let with_quality: Vec<&Candidate> = candidates.iter().filter(|c| c.quality.is_some()).collect();
    if !with_quality.is_empty() {
        let best = with_quality
            .into_iter()
            .max_by(|a, b| {
                a.quality
                    .cmp(&b.quality)
                    .then_with(|| (!a.hls).cmp(&(!b.hls)))
            })
            .expect("non-empty");
        return MediaLookup::Found(MediaChoice {
            url: best.url.clone(),
            quality: best.quality,
            hls: best.hls,
        });
    }
    if let Some(first) = candidates
        .iter()
        .find(|c| !c.hls)
        .or_else(|| candidates.first())
    {
        return MediaLookup::Found(MediaChoice {
            url: first.url.clone(),
            quality: first.quality,
            hls: first.hls,
        });
    }
    if saw_encrypted {
        MediaLookup::Encrypted
    } else {
        MediaLookup::None
    }
}

fn find_embed_iframe(body: &str, page_url: &Url, config: &KvsHostConfig) -> Option<Url> {
    for caps in IFRAME_RE.captures_iter(body) {
        let Some(resolved) = html::resolve_url(page_url, &caps[1]) else {
            continue;
        };
        let Ok(target) = Url::parse(&resolved) else {
            continue;
        };
        if !matches!(target.scheme(), "http" | "https") {
            continue;
        }
        if !is_embed_path(target.path()) {
            continue;
        }
        if target == *page_url {
            continue;
        }
        let Some(host) = target.host_str() else {
            continue;
        };
        let host = host.to_ascii_lowercase();
        let page_host = page_url.host_str().unwrap_or("").to_ascii_lowercase();
        let host_norm = host.strip_prefix("www.").unwrap_or(&host);
        let page_norm = page_host.strip_prefix("www.").unwrap_or(&page_host);
        let host_ok = host_norm == page_norm || host.ends_with(&format!(".{}", config.host));
        if host_ok {
            return Some(target);
        }
    }
    None
}

async fn resolve_media(
    cx: &PluginContext,
    config: &KvsHostConfig,
    body: &str,
    page_url: &Url,
) -> Result<ResolvedMedia, PluginError> {
    let (candidates, saw_encrypted) = collect_candidates(body, page_url);
    let lookup = choose_media(&candidates, saw_encrypted);
    if let MediaLookup::Found(choice) = lookup {
        return Ok(ResolvedMedia {
            choice,
            media_base_url: page_url.to_string(),
            embed_page: None,
        });
    }
    let original_encrypted = matches!(lookup, MediaLookup::Encrypted);

    if !is_embed_path(page_url.path()) {
        if let Some(embed_url) = find_embed_iframe(body, page_url, config) {
            let resp = fetch_page(cx, embed_url).await?;
            let status = resp.status;
            if matches!(status, 403 | 404 | 410) {
                return Err(PluginError::offline("kvs embed page offline"));
            }
            if !(200..=299).contains(&status) {
                return Err(PluginError::temp_unavailable(format!(
                    "kvs embed page status {status}"
                )));
            }
            let embed_url = resp.url.clone();
            let embed_body = resp.body.text().await.map_err(map_http_error)?;
            if page_offline(status, &embed_url, &embed_body) {
                return Err(PluginError::offline("kvs embed page offline"));
            }
            let (embed_candidates, embed_encrypted) = collect_candidates(&embed_body, &embed_url);
            return match choose_media(&embed_candidates, embed_encrypted) {
                MediaLookup::Found(choice) => Ok(ResolvedMedia {
                    choice,
                    media_base_url: embed_url.to_string(),
                    embed_page: Some((embed_url, embed_body)),
                }),
                MediaLookup::Encrypted => Err(PluginError::defect(
                    "kvs: encrypted direct urls unsupported",
                )),
                MediaLookup::None => Err(PluginError::defect("kvs: no downloadable media url")),
            };
        }
    }

    if original_encrypted {
        Err(PluginError::defect(
            "kvs: encrypted direct urls unsupported",
        ))
    } else {
        Err(PluginError::defect("kvs: no downloadable media url"))
    }
}

#[async_trait]
impl HostPlugin for KvsPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::VIDEO_STREAMING | PluginFeatures::XXX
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
        let resp = fetch_page(cx, url).await?;
        let status = resp.status;
        let final_url = resp.url.clone();
        let body = resp.body.text().await.map_err(map_http_error)?;
        if page_offline(status, &final_url, &body) {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        if (200..=299).contains(&status) {
            link.name = page_title(&body, &final_url, &link.name);
            link.availability = Availability::Online;
            return Ok(Availability::Online);
        }
        link.availability = Availability::Uncheckable;
        Ok(Availability::Uncheckable)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let page_url =
            parse_url(&link.url).ok_or_else(|| PluginError::defect("kvs: invalid url"))?;
        let resp = fetch_page(cx, page_url).await?;
        let status = resp.status;
        if matches!(status, 403 | 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("kvs video offline"));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "kvs page status {status}"
            )));
        }
        let page_url = resp.url.clone();
        let body = resp.body.text().await.map_err(map_http_error)?;
        if page_offline(status, &page_url, &body) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("kvs video offline"));
        }
        let original_title = extract_title(&body, &page_url);
        let resolved = resolve_media(cx, self.config, &body, &page_url).await?;
        let filename = if original_title.is_none() {
            if let Some((embed_url, embed_body)) = &resolved.embed_page {
                page_title(embed_body, embed_url, &link.name)
            } else {
                page_title(&body, &page_url, &link.name)
            }
        } else {
            page_title(&body, &page_url, &link.name)
        };
        let hls = resolved.choice.hls;
        let resumeable = !hls;
        let max_chunks = if hls { 1 } else { 0 };
        link.name = filename.clone();
        link.availability = Availability::Online;
        link.resumeable = Some(resumeable);
        Ok(DownloadableSpec {
            url: resolved.choice.url,
            headers: vec![("Referer".to_string(), resolved.media_base_url)],
            filename: Some(filename),
            size: link.size,
            resumeable,
            max_chunks,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("kvs: accounts not supported"))
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    fn config(host: &str) -> &'static KvsHostConfig {
        kvs_hosts()
            .iter()
            .find(|cfg| cfg.host == host)
            .expect("configured host")
    }

    const TKTUBE_PAGE: &str = r#"<html><head><title>Fixture Video - Tktube</title></head><body>
<h1>Fixture Video</h1>
<script>
var video_url = 'https://www.tktube.com/get_file/1/a/123/123_480p.mp4';
var video_url_text = '480p';
var video_alt_url = 'https://www.tktube.com/get_file/1/a/123/123_720p.mp4';
var video_alt_url_text = '720p';
var video_alt_url2 = 'https://www.tktube.com/get_file/1/a/123/123_1080p.mp4';
var video_alt_url2_text = '1080p';
var preview_url = 'https://www.tktube.com/get_file/1/a/123/123_preview.mp4';
var preview = 'https://www.tktube.com/get_file/1/a/123/preview_preview.mp4';
</script></body></html>"#;

    #[test]
    fn manifests_validate_and_config_table_has_eight_hosts() {
        assert_eq!(kvs_hosts().len(), 8);
        for cfg in kvs_hosts() {
            let manifest = manifest(cfg);
            assert_eq!(
                manifest.features,
                PluginFeatures::VIDEO_STREAMING | PluginFeatures::XXX
            );
            let validated = assert_manifest_valid(&manifest);
            assert_eq!(validated.id, PluginId::hoster(cfg.host));
            assert!(validated.matches_host(cfg.host));
            assert!(validated.matches_host(&format!("www.{}", cfg.host)));
            let file_url = if matches!(cfg.host, "anyporn.com" | "fapality.com") {
                format!("https://{}/1234/", cfg.host)
            } else {
                format!("https://{}/videos/1234/demo/", cfg.host)
            };
            assert!(
                validated.matches_url(&Url::parse(&file_url).expect("file url")),
                "should match {file_url}"
            );
            let embed_url = format!("https://{}/embed/123", cfg.host);
            assert!(
                validated.matches_url(&Url::parse(&embed_url).expect("embed url")),
                "should match {embed_url}"
            );
        }
    }

    #[tokio::test]
    async fn fixture_page_selects_highest_quality_and_title() {
        let plugin = KvsPlugin::new(config("tktube.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://www.tktube.com/videos/123/fixture-video/";
        harness.expect(Method::Get, url, FixtureResponse::ok().text(TKTUBE_PAGE));
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://www.tktube.com/get_file/1/a/123/123_1080p.mp4"
        );
        assert_eq!(spec.filename.as_deref(), Some("Fixture Video.mp4"));
        assert_eq!(link.name, "Fixture Video.mp4");
        assert_eq!(spec.headers, vec![("Referer".to_string(), url.to_string())]);
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn embed_page_parses_relative_source_and_embed_title() {
        let plugin = KvsPlugin::new(config("kvs-demo.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://kvs-demo.com/embed/77";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(
                r#"<html><head><title>Embed Clip - Embed Player</title></head><body><video><source src="/get_file/1/a/77_720p.mp4?x=1" type="video/mp4"></video></body></html>"#,
            ),
        );
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://kvs-demo.com/get_file/1/a/77_720p.mp4?x=1"
        );
        assert_eq!(spec.filename.as_deref(), Some("Embed Clip.mp4"));
        assert_eq!(spec.headers, vec![("Referer".to_string(), url.to_string())]);
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn self_embed_iframe_is_followed_once() {
        let plugin = KvsPlugin::new(config("xerotica.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://www.xerotica.com/videos/fixture-123";
        let embed = "https://www.xerotica.com/embed/123";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(
                r#"<html><body><iframe src="https://www.xerotica.com/embed/123"></iframe></body></html>"#,
            ),
        );
        harness.expect(
            Method::Get,
            embed,
            FixtureResponse::ok().text(
                r#"<html><head><title>Embed Page - Embed Video</title></head><body><source src="/get_file/1/a/123_1080p.mp4" type="video/mp4"></body></html>"#,
            ),
        );
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://www.xerotica.com/get_file/1/a/123_1080p.mp4"
        );
        assert_eq!(
            spec.headers,
            vec![("Referer".to_string(), embed.to_string())]
        );
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn hls_fallback_marks_not_resumeable() {
        let plugin = KvsPlugin::new(config("tktube.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://www.tktube.com/videos/123/hls/";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(
                r#"<html><body><source src="/get_file/1/a/master.m3u8" type="application/vnd.apple.mpegurl"></body></html>"#,
            ),
        );
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://www.tktube.com/get_file/1/a/master.m3u8");
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_parses_title_and_maps_offline_errors() {
        let plugin = KvsPlugin::new(config("kvs-demo.com"));
        let url = "https://www.kvs-demo.com/video/2188/easy/";

        let ok = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        ok.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text("<html><body><h1>Fixture Video</h1></body></html>"),
        );
        let mut link = ok.link(url);
        let availability = ok
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Fixture Video.mp4");
        ok.assert_all_consumed();

        let not_found = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        not_found.expect(Method::Get, url, FixtureResponse::new(404));
        let mut link = not_found.link(url);
        let availability = not_found
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        not_found.assert_all_consumed();

        let server_error =
            PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        server_error.expect(Method::Get, url, FixtureResponse::new(500));
        let mut link = server_error.link(url);
        let availability = server_error
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        server_error.assert_all_consumed();

        let marker = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        marker.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .text("<html><body><p>This video has been deleted</p></body></html>"),
        );
        let mut link = marker.link(url);
        let availability = marker
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        marker.assert_all_consumed();

        let download = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        download.expect(Method::Get, url, FixtureResponse::new(404));
        let mut link = download.link(url);
        let err = download
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, PluginErrorKind::Offline);
        download.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_missing_or_encrypted_media_is_defect() {
        let plugin = KvsPlugin::new(config("tktube.com"));

        let missing = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let missing_url = "https://www.tktube.com/videos/123/no-media/";
        missing.expect(
            Method::Get,
            missing_url,
            FixtureResponse::ok().text("<html><body><h1>No Media</h1></body></html>"),
        );
        let mut link = missing.link(missing_url);
        let err = missing
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("missing media");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "kvs: no downloadable media url");
        missing.assert_all_consumed();

        let encrypted = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let encrypted_url = "https://www.tktube.com/videos/124/encrypted/";
        encrypted.expect(
            Method::Get,
            encrypted_url,
            FixtureResponse::ok().text(
                r#"<html><body><script>var video_url = 'function/0/https://cdn.test/get_file/1/x/1.mp4';</script></body></html>"#,
            ),
        );
        let mut link = encrypted.link(encrypted_url);
        let err = encrypted
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("encrypted media");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "kvs: encrypted direct urls unsupported");
        encrypted.assert_all_consumed();
    }
}
