//! `BandCampCom` host plugin (`jd/plugins/hoster/BandCampCom.java`, revision 53400).
//!
//! Resolves `bandcamp.com/track/...` pages from `application/ld+json` metadata and the embedded
//! `data-tralbum` JSON, then streams the `mp3-128` URL. Direct audio URLs short-circuit the
//! HTML parsing.

use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const BANDCAMP_ID: &str = "hoster:bandcamp.com";
pub const BANDCAMP_NAME: &str = "BandCampCom";

const DEFAULT_CUSTOM_DATE: &str = "dd.MM.yyyy_HH-mm-ss";
const DEFAULT_CUSTOM_FILENAME: &str = "*tracknumber*.*artist* - *songtitle**ext*";
const DEFAULT_CUSTOM_VIDEO_FILENAME: &str =
    "*tracknumber*.*artist* - *songtitle*-*video_height*p*ext*";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: BANDCAMP_ID.to_string(),
        kind: PluginKind::Host,
        name: BANDCAMP_NAME.to_string(),
        display_name: Some("bandcamp.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec!["bandcamp.com".to_string(), "*.bandcamp.com".to_string()],
        url_patterns: vec![
            r"https?://(?:[a-z0-9\-]+\.)?bandcamp\.com/track/([a-z0-9\-_]+)".to_string(),
        ],
        extensions: Vec::new(),
        features: PluginFeatures::AUDIO_STREAMING,
        max_concurrent: None,
        config_schema: Some(json!({
            "type": "object",
            "properties": {
                "CUSTOM_DATE": {
                    "type": "string",
                    "default": DEFAULT_CUSTOM_DATE,
                    "ui": "text"
                },
                "CUSTOM_FILENAME": {
                    "type": "string",
                    "default": DEFAULT_CUSTOM_FILENAME,
                    "ui": "text"
                },
                "CUSTOM_VIDEO_FILENAME": {
                    "type": "string",
                    "default": DEFAULT_CUSTOM_VIDEO_FILENAME,
                    "ui": "text"
                },
                "FILENAMELOWERCASE": { "type": "boolean", "default": false },
                "FILENAMESPACE": { "type": "boolean", "default": false }
            }
        })),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

static TRACK_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/track/([a-z0-9\-_]+)").expect("bandcamp track url regex")
});
static USERNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://([^/]*?)\.[^/]+/").expect("bandcamp username regex")
});
static JSON_LD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)<script type="application/(?:json\+ld|ld\+json)">\s*(.*?)\s*</script>"#)
        .expect("bandcamp json-ld regex")
});
static ALBUM_ARTIST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)>\s*by\s*<span>\s*<[^>]*>([^<]+)</a>").expect("bandcamp album artist regex")
});
static TITLE_PIPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<title>\s*(.*?)\s*\|.*?</title>").expect("bandcamp title pipe regex")
});
static TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title>\s*(.*?)\s*</title>").expect("bandcamp title regex"));
static TRACK_ID_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<!-- track id (\d+) -->").expect("bandcamp track id comment regex")
});
static TRALBUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"data-tralbum="([^"]+)"#).expect("bandcamp tralbum regex"));
static SORRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)>\s*Sorry\s*,\s*that something isn(?:'|’)t here|>\s*start at the beginning\s*</a>\s*and you'll certainly find what")
        .expect("bandcamp sorry regex")
});
static WHITESPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("bandcamp whitespace regex"));
static ISO_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$")
        .expect("bandcamp iso date regex")
});

fn legacy_html_only_decode(raw: &str) -> String {
    html::html_unescape(raw)
}

fn legacy_html_decode(raw: &str) -> String {
    html::html_unescape(&html::percent_decode(&raw.replace('+', " ")))
}

fn username_from_url(raw: &str) -> Option<String> {
    let captures = USERNAME_RE.captures(raw)?;
    let username = captures.get(1)?.as_str();
    if username.eq_ignore_ascii_case("www") {
        None
    } else {
        Some(username.to_string())
    }
}

fn prop_str(link: &DownloadLink, key: &str) -> Option<String> {
    link.properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn json_number_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|number| number.trunc() as i64)),
        _ => None,
    }
}

fn prop_int(link: &DownloadLink, key: &str) -> Option<i64> {
    match link.properties.get(key)? {
        Value::String(text) => text.trim().parse::<i64>().ok(),
        other => json_number_i64(other),
    }
}

fn set_prop(link: &mut DownloadLink, key: &str, value: Value) {
    link.properties.insert(key.to_string(), value);
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

fn is_html_content(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/html") || lower.contains("application/xhtml+xml")
}

fn is_plain_text_content(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/plain") || lower.contains("plain/text")
}

fn is_other_text_content(content_type: &str) -> bool {
    if is_html_content(content_type) {
        return false;
    }
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("text/xml") {
        return true;
    }
    let Some(rest) = lower.strip_prefix("application/") else {
        return false;
    };
    if rest.starts_with("vnd") {
        return false;
    }
    let base = rest.split([' ', ';']).next().unwrap_or_default();
    base.contains("json") || base.contains("xml")
}

fn is_text_content(content_type: &str) -> bool {
    is_other_text_content(content_type)
        || is_plain_text_content(content_type)
        || is_html_content(content_type)
}

fn is_mpeg_url_content(content_type: &str) -> bool {
    content_type.eq_ignore_ascii_case("application/vnd.apple.mpegurl")
        || content_type.eq_ignore_ascii_case("application/x-mpegurl")
}

fn looks_like_downloadable(response: &Response) -> bool {
    if response.status != 200 && response.status != 206 {
        return false;
    }
    let content_type = response.header("content-type").unwrap_or_default();
    let has_content_type = !content_type.is_empty();
    let content_length = response.content_length().unwrap_or(0);
    let allows_byte_ranges = response.accepts_ranges();
    let strong_etag = response
        .header("etag")
        .is_some_and(|etag| !etag.is_empty() && !etag.trim_start().starts_with("W/"));
    if let Some(disposition) = response.header("content-disposition") {
        let inline = disposition
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("inline");
        let html_filename = response.content_disposition_filename().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".html") || lower.ends_with(".htm")
        });
        return !(inline && (html_filename || (has_content_type && is_html_content(content_type))));
    }
    if response.content_length().is_none_or(|length| length == 0) {
        return false;
    }
    let is_text = has_content_type && is_text_content(content_type);
    if has_content_type && !is_text {
        let lower = content_type.to_ascii_lowercase();
        let media_prefix = lower.starts_with("application/")
            || lower.starts_with("audio/")
            || lower.starts_with("video/")
            || lower.starts_with("image/");
        if media_prefix && lower.len() > "audio/".len() {
            return !is_mpeg_url_content(content_type);
        }
        if lower.starts_with("binary/octet-stream") {
            return true;
        }
        if content_length > 0 {
            return true;
        }
    }
    if !has_content_type && content_length > 0 && strong_etag {
        return true;
    }
    if !has_content_type && content_length > 0 && allows_byte_ranges {
        return true;
    }
    let size_downloadable_content = 2 * 1024 * 1024;
    if content_length > size_downloadable_content && (!has_content_type || !is_text) {
        return true;
    }
    if content_length > size_downloadable_content && (allows_byte_ranges || response.status == 206)
    {
        return true;
    }
    false
}

fn config_string(cx: &PluginContext, key: &str, default: &str) -> String {
    match cx.config.get(key) {
        Some(Value::String(text)) => text,
        _ => default.to_string(),
    }
}

fn config_bool(cx: &PluginContext, key: &str, default: bool) -> bool {
    match cx.config.get(key) {
        Some(Value::Bool(value)) => value,
        _ => default,
    }
}

fn apply_case_and_space(mut value: String, cx: &PluginContext) -> String {
    if config_bool(cx, "FILENAMELOWERCASE", false) {
        value = value.to_lowercase();
    }
    if config_bool(cx, "FILENAMESPACE", false) {
        value = WHITESPACE_RE.replace_all(&value, "_").into_owned();
    }
    value
}

fn format_track_number(link: &DownloadLink) -> String {
    if let Some(legacy) = prop_str(link, "directtracknumber") {
        return legacy;
    }
    let track = prop_int(link, "show_track_number")
        .or_else(|| prop_int(link, "album_track_number"))
        .unwrap_or(1);
    let total =
        prop_int(link, "show_numberof_tracks").or_else(|| prop_int(link, "album_numberof_tracks"));
    let width = total.map(|total| total.to_string().len()).unwrap_or(2);
    format!("{track:0width$}")
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn timestamp_from_utc(year: i64, month: u32, day: u32, hour: i64, minute: i64, second: i64) -> i64 {
    let days = days_from_civil(year, month, day);
    (days * 86_400 + hour * 3600 + minute * 60 + second) * 1000
}

fn date_to_timestamp(raw: &str) -> Option<i64> {
    let mut parts = raw.split_whitespace();
    let day = parts.next()?.parse::<u32>().ok()?;
    let month_name = parts.next()?;
    let year = parts.next()?.parse::<i64>().ok()?;
    let time = parts.next()?;
    let timezone = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !(1000..=9999).contains(&year) {
        return None;
    }
    let month = match month_name.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour = time_parts.next()?.parse::<i64>().ok()?;
    let minute = time_parts.next()?.parse::<i64>().ok()?;
    let second = time_parts.next()?.parse::<i64>().ok()?;
    if time_parts.next().is_some() || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return None;
    }
    if !(0..=59).contains(&second) {
        return None;
    }
    let offset_seconds = match timezone.to_ascii_uppercase().as_str() {
        "GMT" | "UTC" | "Z" => 0,
        other => {
            let sign = match other.as_bytes().first()? {
                b'+' => 1i64,
                b'-' => -1i64,
                _ => return None,
            };
            let digits = &other[1..];
            let (hours, minutes) = if let Some((h, m)) = digits.split_once(':') {
                (h, m)
            } else if digits.len() == 4 && digits.bytes().all(|byte| byte.is_ascii_digit()) {
                (&digits[..2], &digits[2..])
            } else {
                return None;
            };
            let hours = hours.parse::<i64>().ok()?;
            let minutes = minutes.parse::<i64>().ok()?;
            if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
                return None;
            }
            sign * (hours * 3600 + minutes * 60)
        }
    };
    Some(
        timestamp_from_utc(year, month, day, hour, minute, second)
            .saturating_sub(offset_seconds * 1000),
    )
}

fn format_timestamp(ms: i64, pattern: &str) -> String {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        let mut end = index;
        while end < chars.len() && chars[end] == ch {
            end += 1;
        }
        let len = end - index;
        let token = match (ch, len) {
            ('y', 1) => Some(format!("{year}")),
            ('y', 2) => Some(format!("{:02}", year.rem_euclid(100))),
            ('y', 4) => Some(format!("{year:04}")),
            ('M', 1) => Some(format!("{month}")),
            ('M', 2) => Some(format!("{month:02}")),
            ('d', 1) => Some(format!("{day}")),
            ('d', 2) => Some(format!("{day:02}")),
            ('H', 1) => Some(format!("{hour}")),
            ('H', 2) => Some(format!("{hour:02}")),
            ('m', 1) => Some(format!("{minute}")),
            ('m', 2) => Some(format!("{minute:02}")),
            ('s', 1) => Some(format!("{second}")),
            ('s', 2) => Some(format!("{second:02}")),
            _ => None,
        };
        match token {
            Some(token) => out.push_str(&token),
            None => {
                for ch in &chars[index..end] {
                    out.push(*ch);
                }
            }
        }
        index = end;
    }
    out
}

fn parse_direct_date(raw: &str) -> Option<i64> {
    if raw.len() == 8 && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        let year = raw[0..4].parse::<i64>().ok()?;
        let month = raw[4..6].parse::<u32>().ok()?;
        let day = raw[6..8].parse::<u32>().ok()?;
        if !(1000..=9999).contains(&year)
            || month == 0
            || month > 12
            || day == 0
            || day > days_in_month(year, month)
        {
            return None;
        }
        return Some(timestamp_from_utc(year, month, day, 0, 0, 0));
    }
    let captures = ISO_DATE_RE.captures(raw)?;
    let year = captures.get(1)?.as_str().parse::<i64>().ok()?;
    let month = captures.get(2)?.as_str().parse::<u32>().ok()?;
    let day = captures.get(3)?.as_str().parse::<u32>().ok()?;
    let hour = captures.get(4)?.as_str().parse::<i64>().ok()?;
    let minute = captures.get(5)?.as_str().parse::<i64>().ok()?;
    let second = captures.get(6)?.as_str().parse::<i64>().ok()?;
    if !(1000..=9999).contains(&year)
        || month == 0
        || month > 12
        || day == 0
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let timezone = captures.get(7)?.as_str();
    let offset_seconds = if timezone == "Z" {
        0
    } else {
        let sign = if timezone.starts_with('-') { -1i64 } else { 1 };
        let hours = timezone[1..3].parse::<i64>().ok()?;
        let minutes = timezone[4..6].parse::<i64>().ok()?;
        if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
            return None;
        }
        sign * (hours * 3600 + minutes * 60)
    };
    Some(
        timestamp_from_utc(year, month, day, hour, minute, second)
            .saturating_sub(offset_seconds * 1000),
    )
}

fn format_track_date(link: &DownloadLink, cx: &PluginContext) -> Option<String> {
    let timestamp = match link.properties.get("directdate") {
        Some(Value::String(raw)) => parse_direct_date(raw)?,
        _ => prop_int(link, "datetimestamp")?,
    };
    if timestamp == -1 {
        return None;
    }
    let pattern = config_string(cx, "CUSTOM_DATE", DEFAULT_CUSTOM_DATE);
    Some(format_timestamp(timestamp, &pattern))
}

fn format_album_date(link: &DownloadLink, cx: &PluginContext) -> Option<String> {
    let timestamp = prop_int(link, "album_datetimestamp")?;
    if timestamp == -1 {
        return None;
    }
    let pattern = config_string(cx, "CUSTOM_DATE", DEFAULT_CUSTOM_DATE);
    Some(format_timestamp(timestamp, &pattern))
}

fn strip_trailing_extension_junk(value: &str, ext: &str) -> String {
    if ext.is_empty() || !value.ends_with(ext) {
        return value.to_string();
    }
    let prefix = &value[..value.len() - ext.len()];
    let trimmed = prefix.trim_end_matches(|ch: char| ch == '-' || ch.is_whitespace());
    format!("{trimmed}{ext}")
}

fn format_base_string(link: &DownloadLink, cx: &PluginContext, pattern: &str) -> String {
    let mut formatted = pattern.to_string();
    let content_id = prop_str(link, "content_id").unwrap_or_default();
    let song_title = prop_str(link, "directname").unwrap_or_default();
    let tracknumber = format_track_number(link);
    let artist_full_name = prop_str(link, "directartist").unwrap_or_default();
    let username = prop_str(link, "username").unwrap_or_default();
    let album_artist = prop_str(link, "album_artist").unwrap_or_default();
    let album = prop_str(link, "directalbum").unwrap_or_default();
    let video_width = prop_str(link, "video_width").unwrap_or_default();
    let video_height = prop_str(link, "video_height").unwrap_or_default();
    let ext = match link.properties.get("type") {
        Some(Value::String(kind)) => format!(".{kind}"),
        _ => ".mp3".to_string(),
    };
    let track_date = format_track_date(link, cx).unwrap_or_default();
    let album_date = format_album_date(link, cx).unwrap_or_default();
    formatted = formatted.replace("*content_id*", &content_id);
    formatted = formatted.replace("*date*", &track_date);
    formatted = formatted.replace("*album_date*", &album_date);
    formatted = formatted.replace("*tracknumber*", &tracknumber);
    formatted = formatted.replace("*artist*", &artist_full_name);
    formatted = formatted.replace("*username*", &username);
    formatted = formatted.replace("*username_pretty*", &album_artist);
    formatted = formatted.replace("*album_artist*", &album_artist);
    formatted = formatted.replace("*album*", &album);
    formatted = formatted.replace("*video_width*", &video_width);
    formatted = formatted.replace("*video_height*", &video_height);
    formatted = formatted.replace("*ext*", &ext);
    formatted = formatted.replace("*songtitle*", &song_title);
    let formatted = apply_case_and_space(formatted, cx);
    strip_trailing_extension_junk(&formatted, &ext)
}

fn format_filename(link: &DownloadLink, cx: &PluginContext) -> String {
    let has_video = link
        .properties
        .get("video_width")
        .is_some_and(|value| !value.is_null())
        || link
            .properties
            .get("video_height")
            .is_some_and(|value| !value.is_null());
    let (key, default_pattern) = if has_video {
        ("CUSTOM_VIDEO_FILENAME", DEFAULT_CUSTOM_VIDEO_FILENAME)
    } else {
        ("CUSTOM_FILENAME", DEFAULT_CUSTOM_FILENAME)
    };
    let mut pattern = config_string(cx, key, default_pattern);
    if pattern.is_empty() {
        pattern = default_pattern.to_string();
    }
    let formatted = format_base_string(link, cx, &pattern);
    apply_case_and_space(formatted, cx)
}

fn parse_album_info(
    link: &mut DownloadLink,
    page_url: &str,
    body: &str,
) -> Result<(), PluginError> {
    if let Some(username) = username_from_url(page_url) {
        set_prop(link, "username", Value::String(username));
    }
    let json_album = match JSON_LD_RE.captures(body) {
        Some(captures) => Some(
            serde_json::from_str::<Value>(&captures[1])
                .map_err(|_| PluginError::defect("bandcamp: invalid json-ld"))?,
        ),
        None => None,
    };
    if let Some(captures) = ALBUM_ARTIST_RE.captures(body) {
        let artist = legacy_html_decode(&captures[1]).trim().to_string();
        set_prop(link, "album_artist", Value::String(artist.clone()));
        set_prop(link, "artist", Value::String(artist));
    }
    let album_title = json_album
        .as_ref()
        .and_then(|value| value.pointer("/inAlbum/name"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            TITLE_PIPE_RE
                .captures(body)
                .map(|captures| captures[1].to_string())
        })
        .or_else(|| {
            TITLE_RE
                .captures(body)
                .map(|captures| captures[1].to_string())
        });
    if let Some(title) = album_title {
        set_prop(
            link,
            "directalbum",
            Value::String(legacy_html_only_decode(&title).trim().to_string()),
        );
    }
    if let Some(date_published) = json_album
        .as_ref()
        .and_then(|value| value.get("datePublished"))
        .and_then(Value::as_str)
    {
        if let Some(timestamp) = date_to_timestamp(date_published) {
            let is_single_track =
                TRACK_ID_COMMENT_RE.is_match(body) || TRACK_URL_RE.is_match(page_url);
            if is_single_track {
                set_prop(link, "datetimestamp", Value::Number(timestamp.into()));
            } else {
                set_prop(link, "album_datetimestamp", Value::Number(timestamp.into()));
            }
        }
    }
    Ok(())
}

fn parse_single_track_info(
    link: &mut DownloadLink,
    body: &str,
    track_index: i64,
) -> Result<(), PluginError> {
    set_prop(link, "type", Value::String("mp3".to_string()));
    let track_id_from_html = TRACK_ID_COMMENT_RE
        .captures(body)
        .map(|captures| captures[1].to_string());
    if let Some(track_id) = &track_id_from_html {
        if !link.properties.contains_key("content_id") {
            set_prop(link, "content_id", Value::String(track_id.clone()));
        }
    }
    let Some(track_json_raw) = TRALBUM_RE
        .captures(body)
        .map(|captures| captures[1].to_string())
    else {
        return Ok(());
    };
    let decoded = legacy_html_only_decode(&track_json_raw).trim().to_string();
    let track_info_value: Value = serde_json::from_str(&decoded)
        .map_err(|_| PluginError::defect("bandcamp: invalid data-tralbum json"))?;
    let Some(track_info) = track_info_value.as_object() else {
        return Err(PluginError::defect("bandcamp: invalid data-tralbum json"));
    };
    let top_artist = track_info.get("artist").and_then(scalar_string);
    let Some(trackinfo) = track_info.get("trackinfo").and_then(Value::as_array) else {
        return Err(PluginError::defect("bandcamp: missing trackinfo"));
    };
    let target_id = track_id_from_html.or_else(|| prop_str(link, "content_id"));
    let mut selected: Option<&Value> = None;
    if let Some(target_id) = &target_id {
        selected = trackinfo.iter().find(|entry| {
            entry
                .get("id")
                .and_then(scalar_string)
                .is_some_and(|id| id == *target_id)
        });
    }
    if selected.is_none() && track_index >= 0 && (track_index as usize) < trackinfo.len() {
        selected = Some(&trackinfo[track_index as usize]);
    }
    let mut artist = top_artist.clone();
    let mut artist_and_track_title: Option<String> = None;
    if let Some(track) = selected {
        artist = track
            .get("artist")
            .and_then(scalar_string)
            .or_else(|| top_artist.clone());
        artist_and_track_title = track.get("title").and_then(scalar_string);
        let track_id = track
            .get("id")
            .and_then(scalar_string)
            .or_else(|| track.get("track_id").and_then(scalar_string))
            .ok_or_else(|| PluginError::defect("bandcamp: track missing id"))?;
        set_prop(link, "content_id", Value::String(track_id));
        if let Some(track_num) = track.get("track_num").filter(|value| !value.is_null()) {
            set_prop(link, "album_track_number", track_num.clone());
        }
        if let Some(directurl) = track.pointer("/file/mp3-128").and_then(Value::as_str) {
            if directurl.starts_with("http") {
                set_prop(link, "directurl", Value::String(directurl.to_string()));
            }
        }
        if let Some(duration) = track.get("duration").and_then(json_number_i64) {
            if duration > 0 {
                link.size = Some(duration.saturating_mul(16_384));
            }
        }
    }
    let artist_decoded = artist.map(|artist| legacy_html_only_decode(&artist).trim().to_string());
    if let Some(artist) = &artist_decoded {
        set_prop(link, "directartist", Value::String(artist.clone()));
    }
    if let Some(title) = artist_and_track_title {
        let mut title = legacy_html_only_decode(&title).trim().to_string();
        if let Some(artist) = &artist_decoded {
            let prefix = format!("{artist} - ");
            title = title.replacen(&prefix, "", 1);
        }
        set_prop(link, "directname", Value::String(title));
    }
    Ok(())
}

async fn request_info(
    link: &mut DownloadLink,
    cx: &PluginContext,
    is_download: bool,
) -> Result<Option<String>, PluginError> {
    if let Some(username) = username_from_url(&link.url) {
        set_prop(link, "username", Value::String(username));
    }
    let url = Url::parse(&link.url)
        .map_err(|err| PluginError::defect(format!("bandcamp: invalid url: {err}")))?;
    let mut profile = plugin_profile();
    let request = RequestSpec::get(url).header("Accept-Language", "en-US, en;q=0.9");
    let response = cx
        .http
        .request(&mut profile, request)
        .await
        .map_err(map_http_error)?;
    if looks_like_downloadable(&response) {
        if let Some(length) = response.content_length().filter(|length| *length > 0) {
            link.size = Some(length as i64);
            link.verified_size = Some(length as i64);
        }
        let filename = response.content_disposition_filename().or_else(|| {
            response
                .url
                .path()
                .rsplit('/')
                .find(|segment| !segment.is_empty())
                .map(str::to_string)
        });
        if let Some(filename) = filename {
            let decoded = legacy_html_decode(&filename).trim().to_string();
            if !decoded.is_empty() {
                link.name = decoded.clone();
                link.final_filename = Some(decoded);
            }
        }
        link.availability = Availability::Online;
        return Ok(Some(link.url.clone()));
    }
    let status = response.status;
    let page_url = response.url.to_string();
    let body = response.body.text().await.map_err(map_http_error)?;
    if status == 404 || SORRY_RE.is_match(&body) {
        return Err(PluginError::file_not_found("bandcamp item not found"));
    }
    link.properties.remove("directurl");
    let track_index = prop_int(link, "album_track_number")
        .filter(|track| *track > 0)
        .map(|track| track - 1)
        .unwrap_or(-1);
    parse_album_info(link, &page_url, &body)?;
    parse_single_track_info(link, &body, track_index)?;
    let direct_url = prop_str(link, "directurl");
    let filename = format_filename(link, cx);
    link.name = filename.clone();
    link.final_filename = Some(filename);
    if let Some(direct_url) = &direct_url {
        if link.size.is_none() && link.verified_size.is_none() && !is_download {
            basic_link_check(direct_url, link, cx).await?;
        }
    }
    link.availability = Availability::Online;
    Ok(direct_url)
}

async fn basic_link_check(
    url: &str,
    link: &mut DownloadLink,
    cx: &PluginContext,
) -> Result<(), PluginError> {
    let url = Url::parse(url)
        .map_err(|err| PluginError::defect(format!("bandcamp: invalid direct url: {err}")))?;
    let mut profile = plugin_profile();
    let request = RequestSpec::get(url).header("Accept-Encoding", "identity");
    let response = cx
        .http
        .request(&mut profile, request)
        .await
        .map_err(map_http_error)?;
    if looks_like_downloadable(&response) {
        if let Some(length) = response.content_length().filter(|length| *length > 0) {
            link.size = Some(length as i64);
            link.verified_size = Some(length as i64);
        }
        return Ok(());
    }
    let status = response.status;
    let content_type = response
        .header("content-type")
        .unwrap_or_default()
        .to_string();
    let body = response.body.text().await.map_err(map_http_error)?;
    match status {
        403 | 404 | 408 | 416 => Err(PluginError::temp_unavailable(format!(
            "bandcamp: server error {status}"
        ))
        .with_wait(Duration::from_secs(3600))),
        429 => Err(PluginError::ip_blocked("bandcamp: 429 Too Many Requests")
            .with_wait(Duration::from_secs(60))),
        503 => Err(PluginError::hoster_temp_unavailable(
            "bandcamp: server error 503 connection limit reached",
        )
        .with_wait(Duration::from_secs(300))),
        _ => {
            if body.is_empty() {
                Err(PluginError::fatal("bandcamp: got blank page"))
            } else if body.len() <= 100 && !is_html_content(&content_type) {
                Err(PluginError::fatal(body.trim()))
            } else {
                Err(PluginError::temp_unavailable("bandcamp: content broken?"))
            }
        }
    }
}

/// `BandCampCom` hoster.
pub struct BandCampCom {
    id: PluginId,
}

impl Default for BandCampCom {
    fn default() -> Self {
        Self::new()
    }
}

impl BandCampCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("bandcamp.com"),
        }
    }
}

#[async_trait]
impl HostPlugin for BandCampCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::AUDIO_STREAMING
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        request_info(link, cx, false).await?;
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some(url) = request_info(link, cx, true).await? else {
            return Err(PluginError::account_required(
                "bandcamp: paid content requires account",
            ));
        };
        link.availability = Availability::Online;
        Ok(DownloadableSpec {
            url,
            headers: Vec::new(),
            filename: link
                .final_filename
                .clone()
                .or_else(|| (!link.name.is_empty()).then(|| link.name.clone())),
            size: link.size,
            resumeable: true,
            max_chunks: 1,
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
        Err(PluginError::defect("bandcamp: accounts not supported"))
    }
}

#[cfg(test)]
mod tests {
    use rd_core::{LinkId, PackageId};
    use rd_http::Method;
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, MockPluginContext, PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const TRACK_URL: &str = "https://artist.bandcamp.com/track/test-song";
    const STREAM_URL: &str = "https://cdn.bandcamp.test/stream/12345.mp3";

    fn html_response(body: &str) -> FixtureResponse {
        FixtureResponse::ok()
            .header("Content-Type", "text/html; charset=utf-8")
            .text(body)
    }

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(
            PluginId::hoster("bandcamp.com"),
            PluginEnvironment::LinkCheck,
        )
    }

    fn tralbum_html(json: Value) -> String {
        json.to_string().replace('"', "&quot;")
    }

    fn track_page() -> String {
        let tralbum = tralbum_html(json!({
            "artist": "Artist Name",
            "trackinfo": [{
                "id": 12345,
                "track_num": 1,
                "title": "Artist Name - Test Song",
                "duration": 200,
                "artist": "Artist Name",
                "file": { "mp3-128": STREAM_URL }
            }]
        }));
        format!(
            "<html><head><title>Test Song | Test Album</title>\
<script type=\"application/ld+json\">{{\"inAlbum\":{{\"name\":\"Test Album\"}},\"datePublished\":\"28 Dec 2007 00:00:00 GMT\"}}</script>\
</head><body>\
<div>by <span><a>Artist Name</a>\
<!-- track id 12345 -->\
<div data-tralbum=\"{tralbum}\">\
</body></html>"
        )
    }

    #[test]
    fn manifest_validates_and_matches_track_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("bandcamp.com"));
        assert_eq!(validated.features, PluginFeatures::AUDIO_STREAMING);
        assert!(validated.matches_host("artist.bandcamp.com"));
        assert!(!validated.matches_host("notbandcamp.com"));
        for raw in [
            "https://artist.bandcamp.com/track/song-title_1",
            "http://bandcamp.com/track/a",
            "https://www.bandcamp.com/track/a",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://artist.bandcamp.com/album/x",
            "https://notbandcamp.com/track/a",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should not match {raw}"
            );
        }
    }

    #[tokio::test]
    async fn check_link_and_handle_free_resolve_track_page() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        let page = track_page();
        harness.expect(Method::Get, TRACK_URL, html_response(&page));
        harness.expect(Method::Get, TRACK_URL, html_response(&page));

        let mut link = harness.link(TRACK_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "01.Artist Name - Test Song.mp3");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("01.Artist Name - Test Song.mp3")
        );
        assert_eq!(link.size, Some(3_276_800));
        assert_eq!(link.verified_size, None);
        assert_eq!(prop_str(&link, "content_id").as_deref(), Some("12345"));
        assert_eq!(prop_str(&link, "type").as_deref(), Some("mp3"));
        assert_eq!(prop_str(&link, "directurl").as_deref(), Some(STREAM_URL));
        assert_eq!(prop_str(&link, "directname").as_deref(), Some("Test Song"));
        assert_eq!(
            prop_str(&link, "directartist").as_deref(),
            Some("Artist Name")
        );
        assert_eq!(
            prop_str(&link, "album_artist").as_deref(),
            Some("Artist Name")
        );
        assert_eq!(
            prop_str(&link, "directalbum").as_deref(),
            Some("Test Album")
        );
        assert_eq!(prop_str(&link, "username").as_deref(), Some("artist"));
        assert_eq!(prop_int(&link, "datetimestamp"), Some(1_198_800_000_000));

        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle free");
        assert_eq!(spec.url, STREAM_URL);
        assert_eq!(
            spec.filename.as_deref(),
            Some("01.Artist Name - Test Song.mp3")
        );
        assert_eq!(spec.max_chunks, 1);
        assert!(spec.resumeable);
        assert_eq!(spec.size, Some(3_276_800));

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0].header("accept-language"),
            Some("en-US, en;q=0.9")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn filename_config_applies_date_case_and_space_rules() {
        let plugin = BandCampCom::new();
        let mock = MockPluginContext::new(PluginId::hoster("bandcamp.com"))
            .env(PluginEnvironment::LinkCheck)
            .with_config_value("CUSTOM_DATE", json!("yyyyMMdd"))
            .with_config_value(
                "CUSTOM_FILENAME",
                json!("*artist* - *songtitle* (*date*)*ext*"),
            )
            .with_config_value("FILENAMELOWERCASE", json!(true))
            .with_config_value("FILENAMESPACE", json!(true));
        mock.expect(Method::Get, TRACK_URL, html_response(&track_page()));
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            TRACK_URL,
            PluginId::hoster("bandcamp.com"),
            0,
        );
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "artist_name_-_test_song_(20071228).mp3");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("artist_name_-_test_song_(20071228).mp3")
        );
        mock.mock_http().assert_all_consumed();
    }

    #[test]
    fn date_to_timestamp_rejects_non_ascii_timezone() {
        assert_eq!(date_to_timestamp("28 Dec 2007 00:00:00 +€a"), None);
        assert_eq!(date_to_timestamp("28 Dec 2007 00:00:00 -1€0"), None);
        assert_eq!(
            date_to_timestamp("28 Dec 2007 00:00:00 +0730"),
            Some(1_198_773_000_000)
        );
    }

    #[tokio::test]
    async fn track_without_html_id_uses_album_track_position() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        let second_url = "https://cdn.bandcamp.test/stream/222.mp3";
        let tralbum = tralbum_html(json!({
            "artist": "Artist Name",
            "trackinfo": [
                {
                    "id": 111,
                    "track_num": 1,
                    "title": "Artist Name - First Song",
                    "duration": 50,
                    "file": { "mp3-128": "https://cdn.bandcamp.test/stream/111.mp3" }
                },
                {
                    "id": 222,
                    "track_num": 2,
                    "title": "Artist Name - Second Song",
                    "duration": 100,
                    "file": { "mp3-128": second_url }
                }
            ]
        }));
        let page = format!(
            "<html><head><title>Second Song | Test Album</title></head><body>\
<div data-tralbum=\"{tralbum}\"></body></html>"
        );
        harness.expect(Method::Get, TRACK_URL, html_response(&page));
        let mut link = harness.link(TRACK_URL);
        link.properties
            .insert("album_track_number".to_string(), json!(2));
        link.properties
            .insert("album_numberof_tracks".to_string(), json!(12));
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        assert_eq!(prop_str(&link, "content_id").as_deref(), Some("222"));
        assert_eq!(prop_str(&link, "directurl").as_deref(), Some(second_url));
        assert_eq!(link.size, Some(1_638_400));
        assert_eq!(link.name, "02.Artist Name - Second Song.mp3");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn direct_audio_link_uses_headers_and_skips_page_parsing() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        let url = "https://cdn.bandcamp.test/stream/12345.mp3";
        let response = || {
            FixtureResponse::ok()
                .header("Content-Type", "audio/mpeg")
                .header("Content-Length", "4096")
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"Artist &amp; Song.mp3\"",
                )
        };
        harness.expect(Method::Get, url, response());
        harness.expect(Method::Get, url, response());
        let mut link = harness.link(url);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.size, Some(4096));
        assert_eq!(link.verified_size, Some(4096));
        assert_eq!(link.name, "Artist & Song.mp3");
        assert_eq!(link.final_filename.as_deref(), Some("Artist & Song.mp3"));
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle free");
        assert_eq!(spec.url, url);
        assert_eq!(spec.size, Some(4096));
        assert_eq!(spec.filename.as_deref(), Some("Artist & Song.mp3"));
        assert_eq!(spec.max_chunks, 1);
        assert!(spec.resumeable);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_duration_runs_basic_link_check() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        let tralbum = tralbum_html(json!({
            "artist": "Artist Name",
            "trackinfo": [{
                "id": 12345,
                "track_num": 1,
                "title": "Artist Name - Test Song",
                "artist": "Artist Name",
                "file": { "mp3-128": STREAM_URL }
            }]
        }));
        let page = format!(
            "<html><body><!-- track id 12345 --><div data-tralbum=\"{tralbum}\"></body></html>"
        );
        harness.expect(Method::Get, TRACK_URL, html_response(&page));
        harness.expect(
            Method::Get,
            STREAM_URL,
            FixtureResponse::ok()
                .header("Content-Type", "audio/mpeg")
                .header("Content-Length", "5000"),
        );
        let mut link = harness.link(TRACK_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.size, Some(5000));
        assert_eq!(link.verified_size, Some(5000));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].url.as_str(), TRACK_URL);
        assert_eq!(recorded[1].url.as_str(), STREAM_URL);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn paid_content_returns_account_required_on_handle_free() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        let tralbum = tralbum_html(json!({
            "artist": "Artist Name",
            "trackinfo": [{
                "id": 12345,
                "track_num": 1,
                "title": "Artist Name - Paid Song",
                "duration": 120,
                "artist": "Artist Name",
                "file": {}
            }]
        }));
        let page = format!(
            "<html><body><!-- track id 12345 --><div data-tralbum=\"{tralbum}\"></body></html>"
        );
        harness.expect(Method::Get, TRACK_URL, html_response(&page));
        harness.expect(Method::Get, TRACK_URL, html_response(&page));
        let mut link = harness.link(TRACK_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check link");
        assert_eq!(availability, Availability::Online);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("paid track needs account");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert_eq!(err.message, "bandcamp: paid content requires account");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn not_found_and_sorry_pages_return_file_not_found() {
        let plugin = BandCampCom::new();

        let harness = new_harness();
        harness.expect(
            Method::Get,
            TRACK_URL,
            FixtureResponse::new(404).text("<html>missing</html>"),
        );
        let mut link = harness.link(TRACK_URL);
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("404");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "bandcamp item not found");
        harness.assert_all_consumed();

        let harness = new_harness();
        harness.expect(
            Method::Get,
            TRACK_URL,
            html_response("<html><body>>Sorry, that something isn't here</body></html>"),
        );
        let mut link = harness.link(TRACK_URL);
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("sorry page");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(err.message, "bandcamp item not found");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn malformed_tralbum_json_returns_defect() {
        let harness = new_harness();
        let plugin = BandCampCom::new();
        harness.expect(
            Method::Get,
            TRACK_URL,
            html_response("<html><body><div data-tralbum=\"not-json\"></body></html>"),
        );
        let mut link = harness.link(TRACK_URL);
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("bad json");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "bandcamp: invalid data-tralbum json");
        harness.assert_all_consumed();
    }
}
