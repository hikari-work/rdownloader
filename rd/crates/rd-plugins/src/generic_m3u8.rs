//! `GenericM3u8Decrypter`: HLS playlist crawler (`jd/plugins/decrypter/GenericM3u8Decrypter.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rd_core::{Availability, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use super::generic_common::{check_cancel, crawled_link};
use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

/// Stable GenericM3u8Decrypter plugin id.
pub const M3U8_ID: &str = "decrypter:GenericM3u8Decrypter";

/// Legacy URL pattern from the annotation.
///
/// Bounded rewrites for `url::Url` normalization: an empty HTTP path gets a trailing slash
/// (`http://a.m3u8` -> `http://a.m3u8/`), and `m3u8://https://...` loses the colon in the
/// nested scheme (`m3u8://https//...`).
const M3U8_PATTERN: &str =
    r#"(https?://.+\.m3u8/?|m3u8://https?:?//.*)($|(?:\?|%3F)[^\s<>"']*|#.*)"#;

static FORCED_REFERER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\&|\?|#)forced_referer=(.+)").expect("forced referer regex compiles")
});
static HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-fA-F0-9]+$").expect("hex regex compiles"));
static B64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9=]+$").expect("base64 regex compiles"));
static EXTINF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)#EXTINF:\s*([0-9]+(?:\.[0-9]+)?)").expect("extinf regex compiles")
});

/// Legacy `CrawlSpeedMode` enum from `GenericM3u8DecrypterConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CrawlSpeedMode {
    /// Probe each stream in the host plugin.
    Slow,
    /// Trust stream metadata and estimate sizes from the first playlist.
    Fast,
    /// Trust stream metadata without probing sizes.
    Superfast,
    /// Fast when resolution/codec is known, else slow.
    AutomaticFast,
    /// Superfast when resolution/codec is known, else slow.
    #[default]
    AutomaticSuperfast,
}

impl CrawlSpeedMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SLOW" => Some(Self::Slow),
            "FAST" => Some(Self::Fast),
            "SUPERFAST" => Some(Self::Superfast),
            "AUTOMATIC_FAST" => Some(Self::AutomaticFast),
            "AUTOMATIC_SUPERFAST" => Some(Self::AutomaticSuperfast),
            _ => None,
        }
    }
}

fn crawl_speed_mode(cx: &CrawlContext) -> CrawlSpeedMode {
    cx.config
        .get("crawl_speed_mode")
        .and_then(|value| value.as_str().and_then(CrawlSpeedMode::parse))
        .unwrap_or_default()
}

/// Manifest for `GenericM3u8Decrypter`.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: M3U8_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericM3u8Decrypter".to_string(),
        display_name: Some("GenericM3u8Decrypter".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![M3U8_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: Some(json!({
            "type": "object",
            "properties": {
                "crawl_speed_mode": {
                    "type": "string",
                    "default": "AUTOMATIC_SUPERFAST",
                    "enum": ["SLOW", "FAST", "SUPERFAST", "AUTOMATIC_FAST", "AUTOMATIC_SUPERFAST"]
                }
            }
        })),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Decode the legacy `forced_referer` query value (hex, base64, or URI component).
pub fn decode_forced_referer(raw: &str) -> Option<String> {
    let captures = FORCED_REFERER_RE.captures(raw)?;
    let text = captures.get(1)?.as_str().trim();
    if text.is_empty() {
        return None;
    }
    if HEX_RE.is_match(text) && text.len() % 2 == 0 {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.as_chunks::<2>().0 {
            let pair = std::str::from_utf8(pair).ok()?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
        }
        return Some(String::from_utf8_lossy(&out).into_owned());
    }
    if B64_RE.is_match(text) {
        if let Ok(bytes) = STANDARD.decode(text) {
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    Some(html::percent_decode(text))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MediaEntry {
    media_type: String,
    group_id: String,
    name: Option<String>,
    language: Option<String>,
    uri: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Variant {
    url: String,
    program_id: Option<u32>,
    bandwidth: i64,
    average_bandwidth: i64,
    width: u32,
    height: u32,
    framerate: Option<u32>,
    codecs: Option<String>,
    name: Option<String>,
    audio_group: Option<String>,
    subtitles_group: Option<String>,
}

#[derive(Debug, Default)]
struct MasterPlaylist {
    media: Vec<MediaEntry>,
    variants: Vec<Variant>,
    session_title: Option<String>,
}

fn split_attribute_list(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

fn parse_attribute_list(input: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    for part in split_attribute_list(input) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_uppercase();
        let value = value.trim().trim_matches('"').to_string();
        if !key.is_empty() {
            attrs.push((key, value));
        }
    }
    attrs
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn parse_resolution(raw: &str) -> (u32, u32) {
    let Some((width, height)) = raw.split_once('x') else {
        return (0, 0);
    };
    (
        width.trim().parse().unwrap_or(0),
        height.trim().parse().unwrap_or(0),
    )
}

fn parse_rate(raw: &str) -> Option<u32> {
    let integer = raw.split('.').next().unwrap_or(raw);
    integer.trim().parse().ok()
}

fn parse_master(body: &str, base: &Url) -> MasterPlaylist {
    let lines: Vec<&str> = body.lines().collect();
    let mut playlist = MasterPlaylist::default();
    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index].trim();
        if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA:") {
            let attrs = parse_attribute_list(rest);
            let media_type = attr(&attrs, "TYPE").unwrap_or("").to_string();
            if matches!(media_type.as_str(), "AUDIO" | "SUBTITLES") {
                let group_id = attr(&attrs, "GROUP-ID").unwrap_or("").to_string();
                if !group_id.is_empty() {
                    let uri = attr(&attrs, "URI").and_then(|uri| {
                        base.join(uri.trim())
                            .ok()
                            .map(|resolved| resolved.to_string())
                    });
                    playlist.media.push(MediaEntry {
                        media_type,
                        group_id,
                        name: attr(&attrs, "NAME").map(str::to_string),
                        language: attr(&attrs, "LANGUAGE").map(str::to_string),
                        uri,
                    });
                }
            }
            index += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-SESSION-DATA:") {
            let attrs = parse_attribute_list(rest);
            let is_title = attr(&attrs, "DATA-ID").is_some_and(|id| id.contains("title"));
            if is_title && playlist.session_title.is_none() {
                playlist.session_title = attr(&attrs, "VALUE").map(str::to_string);
            }
            index += 1;
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("#EXT-X-STREAM-INF:")
            .or_else(|| line.strip_prefix("#EXT-X-STREAM-INF"))
        {
            let attrs = parse_attribute_list(rest.trim_start_matches(':').trim());
            let next_line = lines.get(index + 1).map(|next| next.trim());
            if let Some(uri) = next_line.filter(|next| !next.is_empty() && !next.starts_with('#')) {
                if let Ok(resolved) = base.join(uri) {
                    let (width, height) = attr(&attrs, "RESOLUTION")
                        .map(parse_resolution)
                        .unwrap_or((0, 0));
                    playlist.variants.push(Variant {
                        url: resolved.to_string(),
                        program_id: attr(&attrs, "PROGRAM-ID")
                            .and_then(|raw| raw.trim().parse().ok()),
                        bandwidth: attr(&attrs, "BANDWIDTH")
                            .and_then(|raw| raw.trim().parse().ok())
                            .unwrap_or(0),
                        average_bandwidth: attr(&attrs, "AVERAGE-BANDWIDTH")
                            .and_then(|raw| raw.trim().parse().ok())
                            .unwrap_or(0),
                        width,
                        height,
                        framerate: attr(&attrs, "FRAME-RATE").and_then(parse_rate),
                        codecs: attr(&attrs, "CODECS").map(str::to_string),
                        name: attr(&attrs, "NAME").map(str::to_string),
                        audio_group: attr(&attrs, "AUDIO").map(str::to_string),
                        subtitles_group: attr(&attrs, "SUBTITLES").map(str::to_string),
                    });
                }
            }
            index += 2;
            continue;
        }
        index += 1;
    }
    collapse_variants(&mut playlist.variants);
    playlist
}

fn collapse_variants(variants: &mut Vec<Variant>) {
    let mut order: Vec<Variant> = Vec::new();
    for item in variants.drain(..) {
        let codecs = item.codecs.clone().unwrap_or_default();
        if codecs.contains("UNKNOWN") {
            order.push(item);
            continue;
        }
        let key = format!(
            "{}_{}x{}_{}_{}_{}_{}",
            item.program_id.unwrap_or(0),
            item.width,
            item.height,
            item.framerate.unwrap_or(0),
            codecs,
            item.audio_group.clone().unwrap_or_default(),
            item.subtitles_group.clone().unwrap_or_default(),
        );
        if let Some(existing) = order.iter_mut().find(|existing| {
            let existing_codecs = existing.codecs.clone().unwrap_or_default();
            format!(
                "{}_{}x{}_{}_{}_{}_{}",
                existing.program_id.unwrap_or(0),
                existing.width,
                existing.height,
                existing.framerate.unwrap_or(0),
                existing_codecs,
                existing.audio_group.clone().unwrap_or_default(),
                existing.subtitles_group.clone().unwrap_or_default(),
            ) == key
        }) {
            let replace = (item.bandwidth > 0
                && existing.bandwidth > 0
                && item.bandwidth > existing.bandwidth)
                || (item.average_bandwidth > 0
                    && existing.average_bandwidth > 0
                    && item.average_bandwidth > existing.average_bandwidth);
            if replace {
                *existing = item;
            }
        } else {
            order.push(item);
        }
    }
    order.sort_by_key(|left| std::cmp::Reverse(left.height));
    *variants = order;
}

fn parse_media_duration_ms(body: &str) -> i64 {
    let mut total_ms = 0.0f64;
    for captures in EXTINF_RE.captures_iter(body) {
        if let Ok(seconds) = captures[1].parse::<f64>() {
            if seconds.is_finite() && seconds > 0.0 {
                total_ms += seconds * 1000.0;
            }
        }
    }
    total_ms.round() as i64
}

fn codecs_flags(codecs: Option<&str>) -> (Option<bool>, Option<bool>) {
    let Some(codecs) = codecs else {
        return (None, None);
    };
    if codecs.trim().is_empty() {
        return (None, None);
    }
    let mut has_video = false;
    let mut has_audio = false;
    for codec in codecs.split(',') {
        let lower = codec.trim().to_ascii_lowercase();
        if lower.starts_with("avc")
            || lower.starts_with("hvc")
            || lower.starts_with("hev")
            || lower.starts_with("vp8")
            || lower.starts_with("vp9")
            || lower.starts_with("av01")
            || lower.starts_with("mp4v")
        {
            has_video = true;
        } else if lower.starts_with("mp4a")
            || lower.starts_with("opus")
            || lower.starts_with("ac-3")
            || lower.starts_with("ec-3")
            || lower.starts_with("vorbis")
            || lower.starts_with("flac")
            || lower.starts_with("mp3")
        {
            has_audio = true;
        }
    }
    (Some(has_video), Some(has_audio))
}

struct VariantLinkContext<'a> {
    m3u8_original: &'a str,
    preset_name: Option<&'a str>,
    session_title: Option<&'a str>,
    referer: Option<&'a str>,
}

fn populate_variant_link(
    link: &mut rd_core::CrawledLink,
    variant: &Variant,
    audio: Option<&MediaEntry>,
    subtitle: Option<&MediaEntry>,
    context: &VariantLinkContext<'_>,
) {
    link.name = build_variant_name(
        variant,
        audio,
        subtitle,
        context.preset_name,
        context.session_title,
    );
    link.properties.insert(
        "m3u8Source".to_string(),
        Value::String(context.m3u8_original.to_string()),
    );
    if let Some(referer) = context.referer {
        link.properties
            .insert("Referer".to_string(), Value::String(referer.to_string()));
    }
    let preset = context
        .preset_name
        .filter(|name| !name.is_empty())
        .or_else(|| context.session_title.filter(|name| !name.is_empty()));
    if let Some(preset) = preset {
        link.properties
            .insert("preSetName".to_string(), Value::String(preset.to_string()));
    }
    if let Some(name) = variant.name.as_deref().filter(|name| !name.is_empty()) {
        link.properties
            .insert("m3u8_name".to_string(), Value::String(name.to_string()));
    }
    if variant.width > 0 {
        link.properties
            .insert("width".to_string(), Value::from(variant.width));
    }
    if variant.height > 0 {
        link.properties
            .insert("height".to_string(), Value::from(variant.height));
    }
    if variant.bandwidth > 0 {
        link.properties
            .insert("hlsBandwidth".to_string(), Value::from(variant.bandwidth));
    }
    if variant.average_bandwidth > 0 {
        link.properties.insert(
            "hlsBandwidthAverage".to_string(),
            Value::from(variant.average_bandwidth),
        );
    }
    if let Some(framerate) = variant.framerate {
        link.properties
            .insert("framerate".to_string(), Value::from(framerate));
    }
    if let Some(codecs) = variant.codecs.as_deref() {
        link.properties
            .insert("m3u8_codecs".to_string(), Value::String(codecs.to_string()));
    }
    if let Some(audio) = audio {
        insert_media_properties(link, "audio", audio);
    }
    if let Some(subtitle) = subtitle {
        insert_media_properties(link, "subtitle", subtitle);
    }
}

fn insert_media_properties(link: &mut rd_core::CrawledLink, prefix: &str, media: &MediaEntry) {
    if let Some(name) = media.name.as_deref().filter(|name| !name.is_empty()) {
        link.properties
            .insert(format!("{prefix}Name"), Value::String(name.to_string()));
    }
    if let Some(language) = media.language.as_deref().filter(|lang| !lang.is_empty()) {
        link.properties.insert(
            format!("{prefix}Language"),
            Value::String(language.to_string()),
        );
    }
    if let Some(uri) = media.uri.as_deref().filter(|uri| !uri.is_empty()) {
        link.properties
            .insert(format!("{prefix}Uri"), Value::String(uri.to_string()));
    }
}

fn build_variant_name(
    variant: &Variant,
    audio: Option<&MediaEntry>,
    subtitle: Option<&MediaEntry>,
    preset_name: Option<&str>,
    session_title: Option<&str>,
) -> String {
    let base = preset_name
        .filter(|name| !name.trim().is_empty())
        .or_else(|| session_title.filter(|name| !name.trim().is_empty()))
        .map(str::to_string)
        .or_else(|| {
            rd_core::url_file_name(&variant.url).map(|name| {
                if name.to_ascii_lowercase().ends_with(".m3u8") {
                    name[..name.len() - 5].to_string()
                } else {
                    name
                }
            })
        })
        .unwrap_or_else(|| html::UNKNOWN_FILENAME.to_string());
    let mut details = Vec::new();
    if variant.height > 0 {
        details.push(format!("{}p", variant.height));
    }
    if let Some(audio) = audio {
        if let Some(label) = audio
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .or_else(|| audio.language.as_deref().filter(|lang| !lang.is_empty()))
        {
            details.push(format!("audio={label}"));
        }
    }
    if let Some(subtitle) = subtitle {
        if let Some(label) = subtitle
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .or_else(|| subtitle.language.as_deref().filter(|lang| !lang.is_empty()))
        {
            details.push(format!("sub={label}"));
        }
    }
    if details.is_empty() {
        base
    } else {
        format!("{base}_{}", details.join("_"))
    }
}

/// Parse master or media playlist and emit HLS child links.
pub struct GenericM3u8Decrypter {
    id: PluginId,
}

impl Default for GenericM3u8Decrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericM3u8Decrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericM3u8Decrypter"),
        }
    }
}

fn strip_m3u8_prefix(raw: &str) -> &str {
    if raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("m3u8://"))
    {
        &raw[7..]
    } else {
        raw
    }
}

/// Restore the nested scheme colon removed by URL normalization of `m3u8://https://...`.
fn repair_normalized_media_url(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("https//") {
        return format!("https://{rest}");
    }
    if let Some(rest) = raw.strip_prefix("http//") {
        return format!("http://{rest}");
    }
    raw.to_string()
}

fn playlist_request(url: &Url, referer: Option<&str>) -> RequestSpec {
    let mut request = RequestSpec::get(url.clone()).header("Accept-Encoding", "identity");
    if let Some(referer) = referer {
        request = request.header("Referer", referer);
    }
    request
}

async fn fetch_estimated_duration(
    cx: &mut CrawlContext,
    url: &Url,
    referer: Option<&str>,
) -> Result<Option<i64>, PluginError> {
    check_cancel(cx)?;
    let mut profile = plugin_profile();
    let request = playlist_request(url, referer);
    let response = match cx.http.request(&mut profile, request).await {
        Ok(response) => response,
        Err(_) => return Ok(None),
    };
    check_cancel(cx)?;
    if !(200..=299).contains(&response.status) {
        return Ok(None);
    }
    let Ok(body) = response.body.text().await else {
        return Ok(None);
    };
    let duration = parse_media_duration_ms(&body);
    Ok((duration > 0).then_some(duration))
}

#[async_trait]
impl DecrypterPlugin for GenericM3u8Decrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let raw = input.url.trim().to_string();
        let forced_referer = decode_forced_referer(&raw);
        let m3u8_original = repair_normalized_media_url(strip_m3u8_prefix(&raw));
        let m3u8_url = Url::parse(&m3u8_original).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid m3u8 url")
        })?;
        let mut profile = plugin_profile();

        if let Some(referer) = forced_referer.as_deref() {
            if let Ok(referer_url) = Url::parse(referer) {
                if matches!(referer_url.scheme(), "http" | "https") {
                    check_cancel(cx)?;
                    // Warm up cookies/current URL like the legacy forced-referer page load;
                    // failures are ignored.
                    let request = RequestSpec::get(referer_url);
                    let _ = cx.http.request(&mut profile, request).await;
                    check_cancel(cx)?;
                }
            }
        }
        let mut referer = forced_referer.clone();
        let request = playlist_request(&m3u8_url, referer.as_deref());
        let mut response = cx
            .http
            .request(&mut profile, request)
            .await
            .map_err(map_http_error)?;
        check_cancel(cx)?;
        let source_url = input
            .container_url
            .clone()
            .filter(|source| Url::parse(source).is_ok());
        if matches!(response.status, 403 | 404) {
            // Legacy retry: reload the request with the parent/source URL as referer.
            if source_url.is_some() {
                referer = source_url;
            }
            let retry = playlist_request(&m3u8_url, referer.as_deref());
            match cx.http.request(&mut profile, retry).await {
                Ok(retried) => response = retried,
                Err(err) => {
                    check_cancel(cx)?;
                    // The legacy retry reload ends in FILE_NOT_FOUND when it still fails.
                    return Err(PluginError::decrypter(
                        DecrypterRetryReason::FileNotFound,
                        format!("m3u8 retry failed: {err}"),
                    ));
                }
            }
            check_cancel(cx)?;
        }
        let status = response.status;
        if matches!(status, 403 | 404 | 410) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                format!("m3u8 url returned status {status}"),
            ));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Host,
                format!("m3u8 url returned status {status}"),
            ));
        }
        let base = response.url.clone();
        let body = response.body.text().await.map_err(map_http_error)?;
        check_cancel(cx)?;
        let mode = crawl_speed_mode(cx);
        let preset_name = input
            .name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .map(str::to_string);

        if body.contains("#EXT-X-STREAM-INF") {
            let playlist = parse_master(&body, &base);
            let mut links = Vec::new();
            let mut duration_ms: Option<i64> = None;
            let mut duration_probed = false;
            let session_title = playlist.session_title.as_deref();
            for variant in &playlist.variants {
                check_cancel(cx)?;
                let audio_options: Vec<Option<&MediaEntry>> = {
                    let matching: Vec<&MediaEntry> = playlist
                        .media
                        .iter()
                        .filter(|media| {
                            media.media_type == "AUDIO"
                                && variant.audio_group.as_deref() == Some(media.group_id.as_str())
                        })
                        .collect();
                    if matching.is_empty() {
                        vec![None]
                    } else {
                        matching.into_iter().map(Some).collect()
                    }
                };
                let subtitle_options: Vec<Option<&MediaEntry>> = {
                    let mut matching: Vec<Option<&MediaEntry>> = playlist
                        .media
                        .iter()
                        .filter(|media| {
                            media.media_type == "SUBTITLES"
                                && variant.subtitles_group.as_deref()
                                    == Some(media.group_id.as_str())
                        })
                        .map(Some)
                        .collect();
                    matching.push(None);
                    matching
                };
                let (has_video, has_audio) = codecs_flags(variant.codecs.as_deref());
                let is_audio_only = has_video == Some(false) && has_audio == Some(true);
                let is_video = has_video == Some(true);
                let automatic_ok = is_audio_only || (is_video && variant.height > 0);
                let fast = mode == CrawlSpeedMode::Fast
                    || (mode == CrawlSpeedMode::AutomaticFast && automatic_ok);
                let superfast = mode == CrawlSpeedMode::Superfast
                    || (mode == CrawlSpeedMode::AutomaticSuperfast && automatic_ok);
                let bandwidth = if variant.average_bandwidth > 0 {
                    variant.average_bandwidth
                } else {
                    variant.bandwidth
                };
                if fast && bandwidth > 0 && !duration_probed {
                    duration_probed = true;
                    if let Ok(variant_url) = Url::parse(&variant.url) {
                        duration_ms =
                            fetch_estimated_duration(cx, &variant_url, referer.as_deref()).await?;
                    }
                }
                for audio in &audio_options {
                    for subtitle in &subtitle_options {
                        let raw_url = format!("m3u8://{}", variant.url);
                        let Some(mut link) =
                            crawled_link(links.len(), &raw_url, PluginId::hoster("m3u8"), cx)
                        else {
                            continue;
                        };
                        let link_context = VariantLinkContext {
                            m3u8_original: &m3u8_original,
                            preset_name: preset_name.as_deref(),
                            session_title,
                            referer: referer.as_deref(),
                        };
                        populate_variant_link(&mut link, variant, *audio, *subtitle, &link_context);
                        if fast || superfast {
                            link.availability = Availability::Online;
                        }
                        if fast {
                            if let Some(duration) = duration_ms {
                                if duration > 0 {
                                    if bandwidth > 0 {
                                        link.size = Some((bandwidth / 8) * (duration / 1000));
                                    }
                                    link.properties.insert(
                                        "duration_estimated_millis".to_string(),
                                        Value::from(duration),
                                    );
                                }
                            }
                        }
                        links.push(link);
                    }
                }
            }
            cx.distribute(links);
            return Ok(());
        }

        let body_trimmed = body.trim();
        let looks_like_playlist = body_trimmed.contains("#EXTM3U")
            || body_trimmed.contains("#EXTINF")
            || body_trimmed.contains("#EXT-X-");
        if !looks_like_playlist {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "response is not an HLS playlist",
            ));
        }
        let estimated_duration_ms = parse_media_duration_ms(&body);
        let raw_url = format!("m3u8://{m3u8_original}");
        let mut link =
            crawled_link(0, &raw_url, PluginId::hoster("m3u8"), cx).ok_or_else(|| {
                PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid m3u8 child url")
            })?;
        link.name = preset_name
            .clone()
            .or_else(|| {
                rd_core::url_file_name(&m3u8_original).map(|name| {
                    if name.to_ascii_lowercase().ends_with(".m3u8") {
                        name[..name.len() - 5].to_string()
                    } else {
                        name
                    }
                })
            })
            .unwrap_or_else(|| html::UNKNOWN_FILENAME.to_string());
        if mode == CrawlSpeedMode::Superfast {
            link.availability = Availability::Online;
        }
        if estimated_duration_ms > 0 {
            link.properties.insert(
                "duration_estimated_millis".to_string(),
                Value::from(estimated_duration_ms),
            );
        }
        if let Some(preset_name) = preset_name.as_deref() {
            link.properties.insert(
                "preSetName".to_string(),
                Value::String(preset_name.to_string()),
            );
        }
        if let Some(referer) = referer.as_deref() {
            link.properties
                .insert("Referer".to_string(), Value::String(referer.to_string()));
        }
        cx.distribute(vec![link]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse, Method};
    use rd_plugin_api::{MemoryPluginConfigStore, PluginConfigStore, PluginErrorKind};
    use std::sync::Arc;

    use super::*;

    const MASTER: &str = r#"#EXTM3U
#EXT-X-SESSION-DATA:DATA-ID="com.example.title",VALUE="Demo Title"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio",NAME="English",LANGUAGE="en",URI="audio.m3u8"
#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="English",LANGUAGE="en",URI="subs.m3u8"
#EXT-X-STREAM-INF:PROGRAM-ID=1,BANDWIDTH=800000,AVERAGE-BANDWIDTH=700000,RESOLUTION=640x360,CODECS="avc1.4d401f,mp4a.40.2",AUDIO="audio",SUBTITLES="subs"
low.m3u8
#EXT-X-STREAM-INF:PROGRAM-ID=1,BANDWIDTH=2800000,AVERAGE-BANDWIDTH=2500000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2",AUDIO="audio",SUBTITLES="subs"
high.m3u8
"#;

    const MEDIA: &str = r#"#EXTM3U
#EXT-X-VERSION:3
#EXTINF:4.0,
seg0.ts
#EXTINF:6.0,
seg1.ts
#EXT-X-ENDLIST
"#;

    fn m3u8_url(url: &str) -> String {
        format!("m3u8://{url}")
    }

    #[test]
    fn manifest_and_forced_referer_decoding() {
        let manifest = manifest();
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        manifest.validate().expect("manifest validates");
        let validated = manifest.validate().unwrap();
        assert!(validated.matches_url(&Url::parse("http://a.m3u8").unwrap()));
        let virtual_url =
            Url::parse("m3u8://https://host.test/master.m3u8?x=1").expect("virtual url");
        assert!(
            validated.matches_url(&virtual_url),
            "normalized virtual url: {virtual_url}"
        );

        let hex = "68747470733a2f2f7265662e746573742f70616765";
        assert_eq!(
            decode_forced_referer(&format!("https://a.test/p.m3u8?forced_referer={hex}")),
            Some("https://ref.test/page".to_string())
        );
        // Use a base64 value that contains only letters/digits/equals for the base64 branch.
        let b64 = STANDARD.encode("https://ref.test/");
        assert_eq!(
            decode_forced_referer(&format!("https://a.test/p.m3u8?forced_referer={b64}")),
            Some("https://ref.test/".to_string())
        );
        assert_eq!(
            decode_forced_referer(
                "https://a.test/p.m3u8?forced_referer=https%3A%2F%2Fref.test%2Fpage"
            ),
            Some("https://ref.test/page".to_string())
        );
    }

    #[tokio::test]
    async fn master_playlist_emits_variants_with_audio_and_subtitle_metadata() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        harness.expect(
            Method::Get,
            "https://cdn.test/master.m3u8",
            FixtureResponse::ok()
                .header("Content-Type", "application/vnd.apple.mpegurl")
                .text(MASTER),
        );
        let plugin = GenericM3u8Decrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://cdn.test/master.m3u8"), &mut cx)
            .await
            .expect("master");
        let links = harness.links();
        // 2 variants x 1 audio x (1 subtitle + no subtitle) = 4 links.
        assert_eq!(links.len(), 4);
        assert!(links
            .iter()
            .all(|link| link.url.starts_with("m3u8://https://cdn.test/")));
        assert_eq!(links[0].url, "m3u8://https://cdn.test/high.m3u8");
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[0].name, "Demo Title_720p_audio=English_sub=English");
        assert_eq!(
            links[0]
                .properties
                .get("m3u8Source")
                .and_then(Value::as_str),
            Some("https://cdn.test/master.m3u8")
        );
        assert_eq!(
            links[0].properties.get("height").and_then(Value::as_u64),
            Some(720)
        );
        assert_eq!(
            links[0].properties.get("audioUri").and_then(Value::as_str),
            Some("https://cdn.test/audio.m3u8")
        );
        assert_eq!(
            links[0]
                .properties
                .get("subtitleUri")
                .and_then(Value::as_str),
            Some("https://cdn.test/subs.m3u8")
        );
        assert_eq!(
            links[0]
                .properties
                .get("preSetName")
                .and_then(Value::as_str),
            Some("Demo Title")
        );
        assert!(links
            .iter()
            .any(|link| !link.properties.contains_key("subtitleUri")));
        assert_eq!(links[2].url, "m3u8://https://cdn.test/low.m3u8");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn media_playlist_emits_single_virtual_link_with_duration() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        harness.expect(
            Method::Get,
            "https://cdn.test/media.m3u8",
            FixtureResponse::ok()
                .header("Content-Type", "application/vnd.apple.mpegurl")
                .text(MEDIA),
        );
        let plugin = GenericM3u8Decrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://cdn.test/media.m3u8"), &mut cx)
            .await
            .expect("media");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "m3u8://https://cdn.test/media.m3u8");
        assert_eq!(links[0].name, "media");
        assert_eq!(
            links[0]
                .properties
                .get("duration_estimated_millis")
                .and_then(Value::as_i64),
            Some(10_000)
        );
        harness.assert_all_consumed();

        // Normalized virtual URL from `url::Url` (`m3u8://https//...`) is repaired.
        let normalized = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        normalized.expect(
            Method::Get,
            "https://cdn.test/media.m3u8",
            FixtureResponse::ok().text(MEDIA),
        );
        let mut cx = normalized.context();
        plugin
            .decrypt(
                CryptedLink::new("m3u8://https//cdn.test/media.m3u8"),
                &mut cx,
            )
            .await
            .expect("normalized virtual url");
        assert_eq!(
            normalized.links()[0].url,
            "m3u8://https://cdn.test/media.m3u8"
        );
        normalized.assert_all_consumed();
    }

    #[tokio::test]
    async fn forced_referer_is_decoded_and_sent_with_retry_on_403() {
        let referer_hex = "68747470733a2f2f7265662e746573742f70616765";
        let url = format!("https://cdn.test/master.m3u8?forced_referer={referer_hex}");
        let harness = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        harness.expect(
            Method::Get,
            "https://ref.test/page",
            FixtureResponse::ok().text("warmup"),
        );
        harness.expect(
            Method::Get,
            url.as_str(),
            FixtureResponse::new(403).text("forbidden"),
        );
        harness.expect(Method::Get, url.as_str(), FixtureResponse::ok().text(MEDIA));
        let plugin = GenericM3u8Decrypter::new();
        let mut cx = harness.context();
        let mut input = CryptedLink::new(m3u8_url(&url));
        input.container_url = Some("https://source.test/page".to_string());
        plugin.decrypt(input, &mut cx).await.expect("retry");
        assert_eq!(harness.links().len(), 1);
        let requests = harness.recorded();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].header("referer"), Some("https://ref.test/page"));
        assert_eq!(
            requests[2].header("referer"),
            Some("https://source.test/page")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_not_found_invalid_playlist_and_speed_mode_config() {
        let plugin = GenericM3u8Decrypter::new();
        let missing = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        missing.expect(
            Method::Get,
            "https://cdn.test/missing.m3u8",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://cdn.test/missing.m3u8"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let invalid = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter"));
        invalid.expect(
            Method::Get,
            "https://cdn.test/not-hls.m3u8",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>not a playlist</html>"),
        );
        let mut cx = invalid.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://cdn.test/not-hls.m3u8"), &mut cx)
            .await
            .expect_err("invalid playlist");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );

        let store = Arc::new(MemoryPluginConfigStore::new());
        store
            .set("crawl_speed_mode", Value::String("SLOW".to_string()))
            .unwrap();
        let slow = CrawlHarness::new(PluginId::decrypter("GenericM3u8Decrypter")).config(store);
        slow.expect(
            Method::Get,
            "https://cdn.test/master.m3u8",
            FixtureResponse::ok().text(MASTER),
        );
        let mut cx = slow.context();
        plugin
            .decrypt(CryptedLink::new("https://cdn.test/master.m3u8"), &mut cx)
            .await
            .expect("slow");
        assert!(slow
            .links()
            .iter()
            .all(|link| link.availability == Availability::Unchecked));
    }
}
