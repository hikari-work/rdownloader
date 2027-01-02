//! `OdyseeCom` native hoster for `odysee.com` and `lbry.tv` links.
//!
//! Ported from `jd/plugins/hoster/OdyseeCom.java` (revision 52613): LBRY resolve/get JSON-RPC
//! metadata flow, unlisted signature handling, preferred stream quality resolution and direct MP4
//! or HLS selection.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{url_file_name, Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::first_wave_cloud::{value_as_i64, value_as_string};
use crate::html::{html_unescape, percent_decode};
use crate::http_util::{map_http_error, plugin_profile};

pub const ODYSEE_ID: &str = "hoster:odysee.com";
pub const ODYSEE_NAME: &str = "OdyseeCom";

const ODYSEE_HOST_ID: &str = "odysee.com";
const RESOLVE_ENDPOINT: &str = "https://api.na-backend.odysee.com/api/v1/proxy?m=resolve";
const GET_ENDPOINT: &str = "https://api.na-backend.odysee.com/api/v1/proxy?m=get";

const VIDEO_EXTS: &str = "3gp asf avi divx xvid flv mp4 h264 h265 m2ts m2t mts tsv tsa ts m4u m4v mov mkv mpeg mpeg4 mpg ogm ogv vob wmv gp3 webm apng";
const AUDIO_EXTS: &str = "dtshd dts ac3 mp3 mo3 wma aac wav flac mid mod ogg oga opus s3m 4mp aif aiff au m3u m4a m4b m4s m4p mka mp1 mp2 mpa midi mmp mmpz omg omf snd spx nsf";
const IMAGE_EXTS: &str = "jxl jpe jpg jpeg jfif jp2 j2k jpf jpg2 jpx jpm mj2 mjp2 avif gif dng gpr eps png bmp tif tiff raw svg ico cur cr2 cr3 webp mview";
const DOCUMENT_EXTS: &str = "css txt log htm html php jsp java js json diz doc docx docm dot dotx doct epub pdb readme mobi prc xml xlsx xltx xls xlsm xlt xltm xla xlam xlsb chm csv rtf pdf nfo usf";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: ODYSEE_ID.to_string(),
        kind: PluginKind::Host,
        name: ODYSEE_NAME.to_string(),
        display_name: Some(ODYSEE_HOST_ID.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![
            "odysee.com".to_string(),
            "www.odysee.com".to_string(),
            "lbry.tv".to_string(),
            "www.lbry.tv".to_string(),
        ],
        url_patterns: vec![
            r"https?://(?:www\.)?(?:odysee\.com|lbry\.tv)/(@?[^:]+:[a-z0-9]+(?:/([^/:]{2,}:[a-z0-9\-]+))?.*|\$/(?:embed|download)/[^/]+/[a-z0-9\-]+).*"
                .to_string(),
        ],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: Some(json!({
            "type": "object",
            "properties": {
                "preferredStreamQuality": {
                    "type": "string",
                    "default": "BEST",
                    "enum": ["BEST", "Q144P", "Q360P", "Q720P", "Q1080P", "Q2160P"],
                    "title": "Preferred stream quality",
                    "description": "If your preferred stream quality is not found, best quality will be downloaded instead.",
                    "ui": "select"
                }
            }
        })),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct OdyseeCom {
    id: PluginId,
}

impl Default for OdyseeCom {
    fn default() -> Self {
        Self::new()
    }
}

impl OdyseeCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(ODYSEE_HOST_ID),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreferredQuality {
    Best,
    Q144P,
    Q360P,
    Q720P,
    Q1080P,
    Q2160P,
}

impl PreferredQuality {
    fn as_str(self) -> &'static str {
        match self {
            Self::Best => "BEST",
            Self::Q144P => "Q144P",
            Self::Q360P => "Q360P",
            Self::Q720P => "Q720P",
            Self::Q1080P => "Q1080P",
            Self::Q2160P => "Q2160P",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "BEST" => Some(Self::Best),
            "Q144P" => Some(Self::Q144P),
            "Q360P" => Some(Self::Q360P),
            "Q720P" => Some(Self::Q720P),
            "Q1080P" => Some(Self::Q1080P),
            "Q2160P" => Some(Self::Q2160P),
            _ => None,
        }
    }

    fn height(self) -> Option<u32> {
        match self {
            Self::Best => None,
            Self::Q144P => Some(144),
            Self::Q360P => Some(360),
            Self::Q720P => Some(720),
            Self::Q1080P => Some(1080),
            Self::Q2160P => Some(2160),
        }
    }
}

static FID_EMBED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:embed|download)/([^/]+/[a-z0-9\-]+)").expect("fid embed regex")
});
static FID_CHANNEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(@[^:]+:[^/]+/[^/:]+:[a-z0-9\-]+)").expect("fid channel regex"));
static FID_SHORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/([^/:]+:[a-z0-9\-]+)").expect("fid short regex"));
static FID_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https?://[^/]+/(.+)").expect("fid path regex"));
static M3U8_REPLACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r".mp4($|\?.+)").expect("m3u8 replace regex"));

fn get_fid(raw_url: &str) -> Option<String> {
    if let Some(caps) = FID_EMBED_RE.captures(raw_url) {
        return caps.get(1).map(|m| m.as_str().replace('/', "#"));
    }
    if let Some(caps) = FID_CHANNEL_RE.captures(raw_url) {
        return caps.get(1).map(|m| m.as_str().replace(':', "#"));
    }
    if let Some(caps) = FID_SHORT_RE.captures(raw_url) {
        return caps.get(1).map(|m| m.as_str().replace(':', "#"));
    }
    FID_PATH_RE
        .captures(raw_url)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Java `URLDecoder.decode` semantics: `+` is space, `%XX` is a byte, invalid escapes fail.
fn form_url_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let high = hex_val(*bytes.get(i + 1)?)?;
                let low = hex_val(*bytes.get(i + 2)?)?;
                out.push(high * 16 + low);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn is_url_coded(raw: &str) -> bool {
    match form_url_decode(raw) {
        Some(decoded) => decoded.encode_utf16().count() != raw.encode_utf16().count(),
        None => false,
    }
}

fn build_resolve_string(raw_urlpart: &str) -> Option<String> {
    let decoded = if is_url_coded(raw_urlpart) {
        html_unescape(&form_url_decode(raw_urlpart)?)
    } else {
        raw_urlpart.to_string()
    };
    Some(format!("lbry://{}", decoded.replace(':', "#")))
}

fn extract_source_extension(source_name: &str) -> Option<String> {
    let mut ret = source_name;
    if let Some(index) = ret.find('?') {
        ret = &ret[..index];
    }
    if let Some(index) = ret.find('#') {
        ret = &ret[..index];
    }
    let ret = ret.rsplit(['/', '\\']).next().unwrap_or(ret);
    let ret = percent_decode(ret);
    let ret = html_unescape(&ret);
    if ret.is_empty() {
        return None;
    }
    let last_index = ret.rfind('.')?;
    Some(ret[last_index..].to_string())
}

fn ends_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack.as_bytes()[haystack.len() - needle.len()..]
            .eq_ignore_ascii_case(needle.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileGroup {
    Video,
    Audio,
    Image,
    Document,
}

fn file_group(ext: &str) -> Option<FileGroup> {
    let ext = ext.trim_start_matches('.');
    let matches = |list: &str| {
        list.split(' ')
            .any(|candidate| candidate.eq_ignore_ascii_case(ext))
    };
    if matches(VIDEO_EXTS) {
        Some(FileGroup::Video)
    } else if matches(AUDIO_EXTS) {
        Some(FileGroup::Audio)
    } else if matches(IMAGE_EXTS) {
        Some(FileGroup::Image)
    } else if matches(DOCUMENT_EXTS) {
        Some(FileGroup::Document)
    } else {
        None
    }
}

fn apply_filename_extension(filename_arg: &str, source_ext: Option<&str>) -> String {
    let Some(source_ext) = source_ext.filter(|ext| !ext.is_empty()) else {
        return filename_arg.to_string();
    };
    let new_ext = if source_ext.starts_with('.') {
        source_ext.to_string()
    } else {
        format!(".{source_ext}")
    };
    if ends_with_ignore_ascii_case(filename_arg, &new_ext) {
        return filename_arg.to_string();
    }
    let needle = new_ext.replace('.', "");
    let filename = if !needle.is_empty() && ends_with_ignore_ascii_case(filename_arg, &needle) {
        &filename_arg[..filename_arg.len() - needle.len()]
    } else {
        filename_arg
    }
    .trim()
    .to_string();
    if !filename.contains('.') {
        return format!("{filename}{new_ext}");
    }
    let last_index = filename.rfind('.').expect("contains dot");
    let current_ext = &filename[last_index..];
    let Some(old_group) = file_group(current_ext) else {
        return format!("{filename}{new_ext}");
    };
    if let Some(new_group) = file_group(&new_ext) {
        if new_group == old_group {
            return format!("{}{new_ext}", &filename[..last_index]);
        }
    }
    format!("{filename}{new_ext}")
}

fn format_date_utc(timestamp_seconds: i64) -> String {
    let days = timestamp_seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn origin_for(link_url: &str) -> String {
    if let Ok(url) = Url::parse(link_url) {
        if let Some(host) = url.host_str() {
            let host = host.to_ascii_lowercase();
            let host = host.strip_prefix("www.").unwrap_or(&host);
            if !host.is_empty() {
                return format!("https://{host}");
            }
        }
    }
    "https://odysee.com".to_string()
}

fn first_query_value(url: &str, key: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    parsed
        .query_pairs()
        .find(|(name, _)| name.as_ref() == key)
        .map(|(_, value)| value.into_owned())
}

fn stored_direct_url(link: &DownloadLink) -> Option<String> {
    link.properties
        .get("free_directlink")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn is_hls_url(raw: &str) -> bool {
    Url::parse(raw).ok().is_some_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.path().to_ascii_lowercase().ends_with(".m3u8")
    })
}

fn preferred_quality(link: &DownloadLink, cx: &PluginContext) -> PreferredQuality {
    if let Some(quality) = link
        .properties
        .get("preferredQuality")
        .and_then(Value::as_str)
        .and_then(PreferredQuality::parse)
    {
        return quality;
    }
    let configured = cx
        .config
        .get("preferredStreamQuality")
        .and_then(|value| value.as_str().and_then(PreferredQuality::parse));
    configured.unwrap_or(PreferredQuality::Best)
}

fn resolve_request(origin: &str, resolve_string: &str) -> RequestSpec {
    let url = Url::parse(RESOLVE_ENDPOINT).expect("static odysee resolve endpoint");
    let body = json!({
        "jsonrpc": "2.0",
        "method": "resolve",
        "params": {
            "urls": [resolve_string],
            "include_purchase_receipt": true,
            "include_is_my_output": true
        }
    })
    .to_string();
    RequestSpec::post(url)
        .header("Origin", origin)
        .header("Referer", format!("{origin}/"))
        .header("Content-Type", "application/json-rpc")
        .body(body)
}

fn get_request(origin: &str, resolve_string: &str, query_url: &str, id_ms: i64) -> RequestSpec {
    let url = Url::parse(GET_ENDPOINT).expect("static odysee get endpoint");
    let mut params = serde_json::Map::new();
    params.insert("environment".to_string(), json!("live"));
    if let Some(signature) = first_query_value(query_url, "signature") {
        params.insert("signature".to_string(), json!(signature));
    }
    if let Some(signature_ts) = first_query_value(query_url, "signature_ts") {
        params.insert("signature_ts".to_string(), json!(signature_ts));
    }
    params.insert("uri".to_string(), json!(resolve_string));
    let body = json!({
        "id": id_ms,
        "jsonrpc": "2.0",
        "method": "get",
        "params": Value::Object(params)
    })
    .to_string();
    RequestSpec::post(url)
        .header("Origin", origin)
        .header("Referer", format!("{origin}/"))
        .header("Content-Type", "application/json-rpc")
        .body(body)
}

async fn send_odysee(
    cx: &PluginContext,
    request: RequestSpec,
) -> Result<(u16, String), PluginError> {
    let resp = cx
        .http
        .request(&mut plugin_profile(), request)
        .await
        .map_err(map_http_error)?;
    let status = resp.status;
    let body = resp.body.text().await.map_err(map_http_error)?;
    Ok((status, body))
}

async fn request_file_information(
    link: &mut DownloadLink,
    cx: &PluginContext,
    is_download: bool,
) -> Result<Option<String>, PluginError> {
    let urlpart = get_fid(&link.url).ok_or_else(|| PluginError::defect("odysee: invalid url"))?;
    if link.name.trim().is_empty()
        || url_file_name(&link.url).as_deref() == Some(link.name.as_str())
    {
        link.name = urlpart.clone();
    }
    let has_signature = first_query_value(&link.url, "signature").is_some();
    let has_signature_ts = first_query_value(&link.url, "signature_ts").is_some();
    let resolve_string =
        build_resolve_string(&urlpart).ok_or_else(|| PluginError::defect("odysee: invalid url"))?;
    let origin = origin_for(&link.url);

    let (status, body) = send_odysee(cx, resolve_request(&origin, &resolve_string)).await?;
    if status == 404 {
        return Err(PluginError::file_not_found("odysee claim not found"));
    }
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "odysee resolve api http {status}"
        )));
    }
    let is_unlisted = body.contains("\"c:unlisted\"");
    let root: Value = serde_json::from_str(&body)
        .map_err(|_| PluginError::defect("odysee: invalid resolve json"))?;
    let result = root
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("odysee: invalid resolve json"))?;
    let claim = result
        .get(&resolve_string)
        .and_then(Value::as_object)
        .filter(|claim| !claim.contains_key("error"))
        .ok_or_else(|| PluginError::file_not_found("odysee claim not found"))?;
    let timestamp = claim
        .get("timestamp")
        .and_then(value_as_i64)
        .ok_or_else(|| PluginError::defect("odysee: resolve missing timestamp"))?;
    let claim_id = claim
        .get("claim_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let slug = claim
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let video_info = claim
        .get("value")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("odysee: resolve missing value"))?;
    let title = video_info
        .get("title")
        .and_then(Value::as_str)
        .filter(|title| !title.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| resolve_string.clone());
    let stream_type = match video_info.get("stream_type") {
        None | Some(Value::Null) => {
            return Err(PluginError::file_not_found("odysee missing stream_type"))
        }
        Some(Value::String(stream_type)) => stream_type.as_str(),
        Some(_) => return Err(PluginError::defect("odysee: invalid stream_type")),
    };
    let source_ext = video_info
        .get("source")
        .and_then(|source| source.get("name"))
        .and_then(Value::as_str)
        .and_then(extract_source_extension);
    let ext = match stream_type {
        "binary" => source_ext.clone().unwrap_or_default(),
        "audio" => ".mp3".to_string(),
        "document" => ".txt".to_string(),
        "image" => ".jpg".to_string(),
        _ => ".mp4".to_string(),
    };
    let file_name = apply_filename_extension(&format!("{title}{ext}"), source_ext.as_deref());
    let date = format_date_utc(timestamp);
    let final_name = if !slug.is_empty() {
        format!("{date}_{slug} - {file_name}")
    } else {
        format!("{date} - {file_name}")
    };
    link.final_filename = Some(final_name.clone());
    link.name = final_name;
    if let Some(description) = video_info
        .get("description")
        .and_then(Value::as_str)
        .filter(|description| !description.is_empty())
    {
        link.comment = Some(description.to_string());
    }
    let Some(download_info) = video_info.get("source").and_then(Value::as_object) else {
        return Ok(None);
    };
    let sd_hash = download_info
        .get("sd_hash")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if claim_id.is_empty() || sd_hash.is_empty() {
        return Ok(None);
    }
    let media_type = download_info
        .get("media_type")
        .and_then(value_as_string)
        .ok_or_else(|| PluginError::defect("odysee: missing media_type"))?;
    link.properties.insert(
        "expected_content_type".to_string(),
        Value::String(media_type),
    );
    if is_unlisted && (!has_signature || !has_signature_ts) {
        return Err(PluginError::file_not_found(
            "Missing required signature params",
        ));
    }
    let quality = preferred_quality(link, cx);
    let (status, body) = send_odysee(
        cx,
        get_request(&origin, &resolve_string, &link.url, cx.clock.now_ms()),
    )
    .await?;
    if status == 404 || status == 410 {
        return Err(PluginError::file_not_found("odysee get api not found"));
    }
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "odysee get api http {status}"
        )));
    }
    let root: Value =
        serde_json::from_str(&body).map_err(|_| PluginError::defect("odysee: invalid get json"))?;
    let result = root
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("odysee: invalid get json"))?;
    let streaming_url = result
        .get("streaming_url")
        .and_then(Value::as_str)
        .ok_or_else(|| PluginError::defect("odysee: missing streaming_url"))?;
    if (quality == PreferredQuality::Best || is_download)
        && streaming_url.to_ascii_lowercase().contains(".mp4")
    {
        let size = download_info
            .get("size")
            .and_then(value_as_i64)
            .unwrap_or(-1);
        if size > 0 {
            link.size = Some(size);
        }
        link.properties.insert(
            "free_directlink".to_string(),
            Value::String(streaming_url.to_string()),
        );
        link.properties.insert(
            "preferredQuality".to_string(),
            Value::String(PreferredQuality::Best.as_str().to_string()),
        );
        return Ok(Some(streaming_url.to_string()));
    }
    let mut m3u8_url = streaming_url.to_string();
    if m3u8_url.to_ascii_lowercase().contains(".mp4") {
        m3u8_url = M3U8_REPLACE_RE
            .replace(&m3u8_url, "/master.m3u8$1")
            .into_owned();
    }
    link.properties.insert(
        "free_directlink".to_string(),
        Value::String(m3u8_url.clone()),
    );
    link.properties.insert(
        "preferredQuality".to_string(),
        Value::String(quality.as_str().to_string()),
    );
    Ok(Some(m3u8_url))
}

struct HlsVariant {
    url: String,
    bandwidth: i64,
    average_bandwidth: i64,
    height: i64,
}

fn parse_variant_attributes(attrs: &str) -> (i64, i64, i64) {
    let mut bandwidth = -1i64;
    let mut average_bandwidth = -1i64;
    let mut height = -1i64;
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in attrs.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
        } else if ch == ',' && !in_quotes {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    parts.push(current);
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        match key {
            "BANDWIDTH" => bandwidth = value.parse().unwrap_or(-1),
            "AVERAGE-BANDWIDTH" => average_bandwidth = value.parse().unwrap_or(-1),
            "RESOLUTION" => {
                if let Some((_, h)) = value.split_once(['x', 'X']) {
                    height = h.parse().unwrap_or(-1);
                }
            }
            _ => {}
        }
    }
    (bandwidth, average_bandwidth, height)
}

async fn select_hls_variant(
    url: &str,
    link: &mut DownloadLink,
    cx: &PluginContext,
) -> Result<String, PluginError> {
    let origin = origin_for(&link.url);
    let base =
        Url::parse(url).map_err(|_| PluginError::defect("odysee: invalid hls variant url"))?;
    let request = RequestSpec::get(base.clone())
        .header("Origin", origin.clone())
        .header("Referer", format!("{origin}/"));
    let resp = cx
        .http
        .request(&mut plugin_profile(), request)
        .await
        .map_err(map_http_error)?;
    let status = resp.status;
    let body = resp.body.text().await.map_err(map_http_error)?;
    if body.contains("this content cannot be accessed") {
        return Err(PluginError::file_not_found(
            "this content cannot be accessed",
        ));
    }
    if status == 404 || status == 410 {
        return Err(PluginError::file_not_found("odysee stream not found"));
    }
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "odysee stream http {status}"
        )));
    }
    let mut variants: Vec<HlsVariant> = Vec::new();
    let mut lines = body.lines();
    while let Some(line) = lines.next() {
        let Some(attrs) = line.strip_prefix("#EXT-X-STREAM-INF:") else {
            continue;
        };
        let Some(next) = lines.next() else {
            continue;
        };
        let candidate = next.trim();
        if candidate.is_empty() || candidate.starts_with('#') {
            continue;
        }
        let variant_url = base
            .join(candidate)
            .map_err(|_| PluginError::defect("odysee: invalid hls variant url"))?
            .to_string();
        let (bandwidth, average_bandwidth, height) = parse_variant_attributes(attrs);
        variants.push(HlsVariant {
            url: variant_url,
            bandwidth,
            average_bandwidth,
            height,
        });
    }
    if variants.is_empty() {
        return Err(PluginError::defect("odysee: hls master has no variants"));
    }
    let effective = |variant: &HlsVariant| {
        if variant.bandwidth != -1 {
            variant.bandwidth
        } else {
            variant.average_bandwidth
        }
    };
    let mut best = &variants[0];
    for variant in &variants[1..] {
        if effective(variant) > effective(best) {
            best = variant;
        }
    }
    let quality = preferred_quality(link, cx);
    let chosen = match quality.height() {
        Some(height) => variants
            .iter()
            .find(|variant| variant.height == i64::from(height))
            .unwrap_or(best),
        None => best,
    };
    Ok(chosen.url.clone())
}

#[async_trait]
impl HostPlugin for OdyseeCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        true
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        match request_file_information(link, cx, false).await {
            Ok(_) => {
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            Err(err) if err.kind == PluginErrorKind::FileNotFound => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            Err(_) => {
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
        let origin = origin_for(&link.url);
        let mut hls_variant = false;
        let chosen =
            if let Some(stored) = stored_direct_url(link).filter(|stored| !is_hls_url(stored)) {
                stored
            } else {
                let Some(direct) = request_file_information(link, cx, true).await? else {
                    return Err(PluginError::temp_unavailable("Stream unavailable"));
                };
                if direct.is_empty() {
                    return Err(PluginError::temp_unavailable("Stream unavailable"));
                }
                if is_hls_url(&direct) {
                    hls_variant = true;
                    select_hls_variant(&direct, link, cx).await?
                } else {
                    direct
                }
            };
        link.availability = Availability::Online;
        link.resumeable = Some(true);
        let headers = if hls_variant {
            vec![("Referer".to_string(), format!("{origin}/"))]
        } else {
            vec![
                ("Referer".to_string(), format!("{origin}/")),
                ("Origin".to_string(), origin),
            ]
        };
        Ok(DownloadableSpec {
            url: chosen,
            headers,
            filename: link
                .final_filename
                .clone()
                .or_else(|| (!link.name.is_empty()).then(|| link.name.clone())),
            size: link.size,
            resumeable: true,
            // Legacy FREE_MAXCHUNKS = 0; engine applies its cap.
            max_chunks: 0,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.handle_free(link, cx).await
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{
        assert_manifest_valid, assert_matcher_table, FixtureResponse, PluginTestHarness,
    };
    use rd_plugin_api::PluginEnvironment;

    use super::*;

    const CHANNEL_URL: &str = "https://odysee.com/@Channel:0/video-name:1";
    const CHANNEL_RESOLVE_STRING: &str = "lbry://@Channel#0/video-name#1";
    const MASTER_URL: &str = "https://cdn.test/stream/master.m3u8";

    fn new_harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(ODYSEE_HOST_ID), env)
    }

    fn claim(timestamp: i64, claim_id: Option<&str>, slug: Option<&str>, value: Value) -> Value {
        let mut claim = serde_json::Map::new();
        claim.insert("timestamp".to_string(), json!(timestamp));
        if let Some(claim_id) = claim_id {
            claim.insert("claim_id".to_string(), json!(claim_id));
        }
        if let Some(slug) = slug {
            claim.insert("name".to_string(), json!(slug));
        }
        claim.insert("value".to_string(), value);
        Value::Object(claim)
    }

    fn resolve_body(resolve_string: &str, claim: Value) -> String {
        let mut result = serde_json::Map::new();
        result.insert(resolve_string.to_string(), claim);
        json!({"jsonrpc": "2.0", "result": Value::Object(result)}).to_string()
    }

    fn get_body(streaming_url: &str) -> String {
        json!({"jsonrpc": "2.0", "result": {"streaming_url": streaming_url}}).to_string()
    }

    fn video_claim(streaming_extra: Option<(&str, &str)>) -> Value {
        let mut claim = claim(
            1_700_000_000,
            Some("claimid"),
            Some("video-name"),
            json!({
                "title": "Title",
                "stream_type": "video",
                "source": {
                    "name": "video.mp4",
                    "sd_hash": "sdhash",
                    "media_type": "video/mp4",
                    "size": "321143"
                }
            }),
        );
        if let Some((key, value)) = streaming_extra {
            claim
                .as_object_mut()
                .expect("claim object")
                .insert(key.to_string(), json!(value));
        }
        claim
    }

    #[test]
    fn manifest_registry_and_config_schema_match_legacy() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        assert_eq!(manifest.id, ODYSEE_ID);
        assert_eq!(manifest.name, ODYSEE_NAME);
        assert_eq!(
            manifest.hosts,
            vec!["odysee.com", "www.odysee.com", "lbry.tv", "www.lbry.tv"]
        );
        let schema = manifest.config_schema.as_ref().expect("config schema");
        assert_eq!(
            schema["properties"]["preferredStreamQuality"]["type"],
            "string"
        );
        assert_eq!(
            schema["properties"]["preferredStreamQuality"]["default"],
            "BEST"
        );
        assert_eq!(
            schema["properties"]["preferredStreamQuality"]["enum"],
            json!(["BEST", "Q144P", "Q360P", "Q720P", "Q1080P", "Q2160P"])
        );
        assert_eq!(
            schema["properties"]["preferredStreamQuality"]["ui"],
            "select"
        );
        let registry = crate::registry();
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster(ODYSEE_HOST_ID))
            .is_some());
        assert_matcher_table(
            &registry,
            &[
                (
                    "https://odysee.com/@Channel:0/video-name:1",
                    "hoster:odysee.com",
                ),
                ("https://www.odysee.com/video-name:1", "hoster:odysee.com"),
                (
                    "https://lbry.tv/@Channel:0/video-name:1",
                    "hoster:odysee.com",
                ),
                (
                    "https://odysee.com/$/embed/video-name/abc1",
                    "hoster:odysee.com",
                ),
                (
                    "https://odysee.com/$/download/video-name/abc1",
                    "hoster:odysee.com",
                ),
            ],
        );
        let non_content = Url::parse("https://odysee.com/about").expect("url");
        assert!(!validated.matches_url(&non_content));
    }

    #[test]
    fn fid_decode_extension_and_date_helpers() {
        assert_eq!(
            get_fid("https://odysee.com/$/embed/abc123/xyz-1").as_deref(),
            Some("abc123#xyz-1")
        );
        assert_eq!(
            get_fid("https://odysee.com/@Channel:0/video-name:1").as_deref(),
            Some("@Channel#0/video-name#1")
        );
        assert_eq!(
            get_fid("https://odysee.com/video-name:1").as_deref(),
            Some("video-name#1")
        );
        assert_eq!(
            get_fid("https://odysee.com/something/else").as_deref(),
            Some("something/else")
        );

        assert_eq!(form_url_decode("a+b%20c").as_deref(), Some("a b c"));
        assert_eq!(form_url_decode("bad%zz"), None);
        assert!(is_url_coded("@Channel%3A0/video%2Dname%3A1"));
        assert!(!is_url_coded("@Channel:0/video-name:1"));
        assert_eq!(
            build_resolve_string("@Channel%3A0/video%2Dname%3A1").as_deref(),
            Some(CHANNEL_RESOLVE_STRING)
        );

        assert_eq!(
            extract_source_extension("folder/video.MP4?token=1#frag").as_deref(),
            Some(".MP4")
        );
        assert_eq!(
            extract_source_extension("my%20video%26amp%3B.mp4").as_deref(),
            Some(".mp4")
        );
        assert_eq!(extract_source_extension("no-extension").as_deref(), None);
        assert_eq!(extract_source_extension("").as_deref(), None);

        assert_eq!(
            apply_filename_extension("Title.mp4", Some(".mp4")),
            "Title.mp4"
        );
        assert_eq!(apply_filename_extension("Title.mp4", None), "Title.mp4");
        assert_eq!(apply_filename_extension("Title", Some("")), "Title");
        assert_eq!(
            apply_filename_extension("Title mp4", Some(".mp4")),
            "Title.mp4"
        );
        assert_eq!(
            apply_filename_extension("Title.jpg", Some(".png")),
            "Title.png"
        );
        assert_eq!(
            apply_filename_extension("Title.mp3", Some(".mp4")),
            "Title.mp3.mp4"
        );
        assert_eq!(
            apply_filename_extension("Title.unknown", Some(".mp4")),
            "Title.unknown.mp4"
        );

        assert_eq!(format_date_utc(1_781_293_630), "2026-06-12");
        assert_eq!(format_date_utc(1_700_000_000), "2023-11-14");

        assert_eq!(
            origin_for("https://www.odysee.com/@Channel:0/video-name:1"),
            "https://odysee.com"
        );
        assert_eq!(origin_for("not a url"), "https://odysee.com");
        assert_eq!(
            first_query_value(
                "https://odysee.com/@Channel:0/video-name:1?signature=&signature_ts=123",
                "signature"
            )
            .as_deref(),
            Some("")
        );
        assert_eq!(
            first_query_value("https://odysee.com/@Channel:0/video-name:1", "signature"),
            None
        );
        assert!(is_hls_url("https://cdn.test/master.m3u8?token=1"));
        assert!(!is_hls_url("https://cdn.test/video.mp4"));
    }

    #[tokio::test]
    async fn resolve_success_flow_fetches_resolve_then_get() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        let mut claim = video_claim(None);
        claim
            .get_mut("value")
            .and_then(Value::as_object_mut)
            .expect("value")
            .insert("description".to_string(), json!("Some description"));
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, claim)),
        );
        harness.expect(
            Method::Post,
            GET_ENDPOINT,
            FixtureResponse::ok().text(&get_body(
                "https://player.odycdn.com/v6/streams/abc/def.mp4",
            )),
        );
        let mut link = harness.link(CHANNEL_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(
            link.final_filename.as_deref(),
            Some("2023-11-14_video-name - Title.mp4")
        );
        assert_eq!(link.name, "2023-11-14_video-name - Title.mp4");
        assert_eq!(link.comment.as_deref(), Some("Some description"));
        assert_eq!(link.size, Some(321_143));
        assert_eq!(
            link.properties.get("free_directlink"),
            Some(&json!("https://player.odycdn.com/v6/streams/abc/def.mp4"))
        );
        assert_eq!(
            link.properties.get("preferredQuality"),
            Some(&json!("BEST"))
        );
        assert_eq!(
            link.properties.get("expected_content_type"),
            Some(&json!("video/mp4"))
        );

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, Method::Post);
        assert_eq!(recorded[0].url.as_str(), RESOLVE_ENDPOINT);
        assert_eq!(recorded[0].header("Origin"), Some("https://odysee.com"));
        assert_eq!(recorded[0].header("Referer"), Some("https://odysee.com/"));
        assert_eq!(
            recorded[0].header("Content-Type"),
            Some("application/json-rpc")
        );
        let resolve_json: Value =
            serde_json::from_slice(recorded[0].body.as_deref().expect("resolve body"))
                .expect("resolve json");
        assert_eq!(resolve_json["jsonrpc"], "2.0");
        assert_eq!(resolve_json["method"], "resolve");
        assert_eq!(
            resolve_json["params"]["urls"],
            json!([CHANNEL_RESOLVE_STRING])
        );
        assert_eq!(resolve_json["params"]["include_purchase_receipt"], true);
        assert_eq!(resolve_json["params"]["include_is_my_output"], true);

        assert_eq!(recorded[1].method, Method::Post);
        assert_eq!(recorded[1].url.as_str(), GET_ENDPOINT);
        assert_eq!(recorded[1].header("Origin"), Some("https://odysee.com"));
        assert_eq!(recorded[1].header("Referer"), Some("https://odysee.com/"));
        assert_eq!(
            recorded[1].header("Content-Type"),
            Some("application/json-rpc")
        );
        let get_json: Value =
            serde_json::from_slice(recorded[1].body.as_deref().expect("get body"))
                .expect("get json");
        assert_eq!(get_json["jsonrpc"], "2.0");
        assert_eq!(get_json["method"], "get");
        assert_eq!(get_json["id"], json!(1_700_000_000_000i64));
        assert_eq!(get_json["params"]["environment"], "live");
        assert_eq!(get_json["params"]["uri"], CHANNEL_RESOLVE_STRING);
        assert!(get_json["params"].get("signature").is_none());
        assert!(get_json["params"].get("signature_ts").is_none());
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn resolve_maps_stream_types_to_fixed_extensions() {
        let plugin = OdyseeCom::new();
        for (stream_type, source_name, expected_name) in [
            ("audio", "track.mp3", "2023-11-14_video-name - Song.mp3"),
            ("document", "doc.txt", "2023-11-14_video-name - Doc.txt"),
            ("image", "pic.jpg", "2023-11-14_video-name - Pic.jpg"),
            ("binary", "payload.bin", "2023-11-14_video-name - File.bin"),
        ] {
            let harness = new_harness(PluginEnvironment::LinkCheck);
            let claim = claim(
                1_700_000_000,
                Some("claimid"),
                Some("video-name"),
                json!({
                    "title": match stream_type {
                        "audio" => "Song",
                        "document" => "Doc",
                        "image" => "Pic",
                        _ => "File",
                    },
                    "stream_type": stream_type,
                    "source": {
                        "name": source_name,
                        "sd_hash": "sdhash",
                        "media_type": "application/octet-stream"
                    }
                }),
            );
            harness.expect(
                Method::Post,
                RESOLVE_ENDPOINT,
                FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, claim)),
            );
            harness.expect(
                Method::Post,
                GET_ENDPOINT,
                FixtureResponse::ok().text(&get_body("https://cdn.test/master.m3u8")),
            );
            let mut link = harness.link(CHANNEL_URL);
            harness
                .check_link(&plugin, &mut link, None)
                .await
                .unwrap_or_else(|err| panic!("{stream_type}: {err:?}"));
            assert_eq!(link.name, expected_name, "{stream_type}");
            harness.assert_all_consumed();
        }
    }

    #[tokio::test]
    async fn handle_free_reuses_stored_non_hls_direct_url() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        let mut link = harness.link(CHANNEL_URL);
        link.final_filename = Some("Stored.mp4".to_string());
        link.size = Some(12_345);
        link.properties.insert(
            "free_directlink".to_string(),
            json!("https://cdn.test/stored.mp4"),
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/stored.mp4");
        assert_eq!(spec.filename.as_deref(), Some("Stored.mp4"));
        assert_eq!(spec.size, Some(12_345));
        assert_eq!(
            spec.headers,
            vec![
                ("Referer".to_string(), "https://odysee.com/".to_string()),
                ("Origin".to_string(), "https://odysee.com".to_string()),
            ]
        );
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert!(spec.range_supported.is_none());
        assert!(spec.hash_info.is_none());
        assert!(spec.traffic_required.is_none());
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.resumeable, Some(true));
        assert!(harness.recorded().is_empty());
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_non_best_quality_converts_mp4_to_master_m3u8() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, video_claim(None))),
        );
        harness.expect(
            Method::Post,
            GET_ENDPOINT,
            FixtureResponse::ok().text(&get_body("https://cdn.test/stream.mp4?token=1")),
        );
        let mut link = harness.link(CHANNEL_URL);
        link.properties
            .insert("preferredQuality".to_string(), json!("Q720P"));
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            link.properties.get("free_directlink"),
            Some(&json!("https://cdn.test/stream/master.m3u8?token=1"))
        );
        assert_eq!(
            link.properties.get("preferredQuality"),
            Some(&json!("Q720P"))
        );
        assert_eq!(link.size, None);
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn unlisted_signature_flow_passes_query_params_to_get() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        let url = "https://odysee.com/@Channel:0/video-name:1?signature=abc&signature_ts=123";
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(
                CHANNEL_RESOLVE_STRING,
                video_claim(Some(("claim_type", "c:unlisted"))),
            )),
        );
        harness.expect(
            Method::Post,
            GET_ENDPOINT,
            FixtureResponse::ok().text(&get_body("https://cdn.test/video.mp4")),
        );
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/video.mp4");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        let get_json: Value =
            serde_json::from_slice(recorded[1].body.as_deref().expect("get body"))
                .expect("get json");
        assert_eq!(get_json["params"]["signature"], "abc");
        assert_eq!(get_json["params"]["signature_ts"], "123");
        assert_eq!(get_json["params"]["uri"], CHANNEL_RESOLVE_STRING);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn unlisted_without_signature_params_is_file_not_found() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(
                CHANNEL_RESOLVE_STRING,
                video_claim(Some(("claim_type", "c:unlisted"))),
            )),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "Missing required signature params");
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(
                CHANNEL_RESOLVE_STRING,
                video_claim(Some(("claim_type", "c:unlisted"))),
            )),
        );
        let mut link = harness.link(CHANNEL_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    const MASTER_BODY: &str = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-STREAM-INF:BANDWIDTH=500000,RESOLUTION=640x360\n360.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=1500000,RESOLUTION=1280x720\n720.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1920x1080\n1080.m3u8\n";

    fn expect_hls_resolve_get(harness: &PluginTestHarness) {
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, video_claim(None))),
        );
        harness.expect(
            Method::Post,
            GET_ENDPOINT,
            FixtureResponse::ok().text(&get_body(MASTER_URL)),
        );
    }

    #[tokio::test]
    async fn check_link_does_not_fetch_hls_master() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::LinkCheck);
        expect_hls_resolve_get(&harness);
        let mut link = harness.link(CHANNEL_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            link.properties.get("free_directlink"),
            Some(&json!(MASTER_URL))
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|req| req.url.as_str() != MASTER_URL));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_selects_preferred_hls_variant_with_fallback_to_best() {
        let plugin = OdyseeCom::new();
        for (configured, expected_url) in [
            ("Q720P", "https://cdn.test/stream/720.m3u8"),
            ("Q144P", "https://cdn.test/stream/1080.m3u8"),
        ] {
            let harness = new_harness(PluginEnvironment::Download);
            let ctx = harness.context();
            ctx.config
                .set("preferredStreamQuality", json!(configured))
                .expect("config");
            expect_hls_resolve_get(&harness);
            harness.expect(
                Method::Get,
                MASTER_URL,
                FixtureResponse::ok().text(MASTER_BODY),
            );
            let mut link = harness.link(CHANNEL_URL);
            let spec = harness
                .handle(&plugin, &mut link, None)
                .await
                .expect("spec");
            assert_eq!(spec.url, expected_url, "{configured}");
            assert_eq!(
                spec.headers,
                vec![("Referer".to_string(), "https://odysee.com/".to_string())],
                "{configured}"
            );
            assert_eq!(
                spec.filename.as_deref(),
                Some("2023-11-14_video-name - Title.mp4")
            );
            let recorded = harness.recorded();
            assert_eq!(recorded.len(), 3, "{configured}");
            assert_eq!(recorded[2].method, Method::Get);
            assert_eq!(recorded[2].url.as_str(), MASTER_URL);
            assert_eq!(recorded[2].header("Origin"), Some("https://odysee.com"));
            assert_eq!(recorded[2].header("Referer"), Some("https://odysee.com/"));
            harness.assert_all_consumed();
        }
    }

    #[tokio::test]
    async fn hls_best_uses_bandwidth_over_average_and_keeps_master_order_ties() {
        let plugin = OdyseeCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        expect_hls_resolve_get(&harness);
        harness.expect(
            Method::Get,
            MASTER_URL,
            FixtureResponse::ok().text(
                "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,AVERAGE-BANDWIDTH=5000000,RESOLUTION=640x360\nlow.m3u8\n#EXT-X-STREAM-INF:AVERAGE-BANDWIDTH=2000000,RESOLUTION=1280x720\nmid.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1920x1080\ntie.m3u8\n",
            ),
        );
        let mut link = harness.link(CHANNEL_URL);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/stream/mid.m3u8");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn resolve_and_api_error_mappings() {
        let plugin = OdyseeCom::new();

        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::new(404).text("nope"),
        );
        let mut link = harness.link(CHANNEL_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::new(404).text("nope"),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "odysee claim not found");
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::Download);
        let mut error_claim = claim(1_700_000_000, Some("cid"), Some("slug"), json!({}));
        error_claim
            .as_object_mut()
            .expect("claim object")
            .insert("error".to_string(), json!({"name": "NOT_FOUND"}));
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, error_claim)),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "odysee claim not found");
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(
                CHANNEL_RESOLVE_STRING,
                claim(
                    1_700_000_000,
                    Some("cid"),
                    Some("slug"),
                    json!({"title": "Title", "source": {"name": "video.mp4", "sd_hash": "sd", "media_type": "video/mp4"}}),
                ),
            )),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "odysee missing stream_type");
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            RESOLVE_ENDPOINT,
            FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, video_claim(None))),
        );
        harness.expect(
            Method::Post,
            GET_ENDPOINT,
            FixtureResponse::ok().text(&json!({"jsonrpc": "2.0", "result": {}}).to_string()),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "odysee: missing streaming_url");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_source_claim_id_or_sd_hash_is_online_check_and_temp_unavailable_handle() {
        let plugin = OdyseeCom::new();
        let cases = [
            (
                "no source",
                claim(
                    1_700_000_000,
                    Some("cid"),
                    Some("video-name"),
                    json!({"title": "Title", "stream_type": "video"}),
                ),
            ),
            (
                "no claim_id",
                claim(
                    1_700_000_000,
                    None,
                    Some("video-name"),
                    json!({
                        "title": "Title",
                        "stream_type": "video",
                        "source": {"name": "video.mp4", "sd_hash": "sdhash", "media_type": "video/mp4"}
                    }),
                ),
            ),
            (
                "no sd_hash",
                claim(
                    1_700_000_000,
                    Some("cid"),
                    Some("video-name"),
                    json!({
                        "title": "Title",
                        "stream_type": "video",
                        "source": {"name": "video.mp4", "media_type": "video/mp4"}
                    }),
                ),
            ),
        ];
        for (label, claim) in cases {
            let harness = new_harness(PluginEnvironment::LinkCheck);
            harness.expect(
                Method::Post,
                RESOLVE_ENDPOINT,
                FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, claim.clone())),
            );
            let mut link = harness.link(CHANNEL_URL);
            let availability = harness
                .check_link(&plugin, &mut link, None)
                .await
                .unwrap_or_else(|err| panic!("{label} check: {err:?}"));
            assert_eq!(availability, Availability::Online, "{label}");
            assert_eq!(link.availability, Availability::Online, "{label}");
            harness.assert_all_consumed();

            let harness = new_harness(PluginEnvironment::Download);
            harness.expect(
                Method::Post,
                RESOLVE_ENDPOINT,
                FixtureResponse::ok().text(&resolve_body(CHANNEL_RESOLVE_STRING, claim)),
            );
            let mut link = harness.link(CHANNEL_URL);
            let err = harness
                .handle(&plugin, &mut link, None)
                .await
                .expect_err(label);
            assert_eq!(err.kind, PluginErrorKind::TempUnavailable, "{label}");
            assert_eq!(err.message, "Stream unavailable", "{label}");
            harness.assert_all_consumed();
        }
    }

    #[tokio::test]
    async fn hls_master_errors_map_to_defect_and_file_not_found() {
        let plugin = OdyseeCom::new();

        let harness = new_harness(PluginEnvironment::Download);
        expect_hls_resolve_get(&harness);
        harness.expect(
            Method::Get,
            MASTER_URL,
            FixtureResponse::ok().text("#EXTM3U\n#EXT-X-VERSION:3\n"),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "odysee: hls master has no variants");
        harness.assert_all_consumed();

        let harness = new_harness(PluginEnvironment::Download);
        expect_hls_resolve_get(&harness);
        harness.expect(
            Method::Get,
            MASTER_URL,
            FixtureResponse::ok().text("this content cannot be accessed"),
        );
        let mut link = harness.link(CHANNEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("err");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "this content cannot be accessed");
        harness.assert_all_consumed();
    }
}
