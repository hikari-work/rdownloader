//! `FlickrCom` host plugin (`jd/plugins/hoster/FlickrCom.java`, revision 54409).
//!
//! Resolves single `flickr.com` photo/video URLs through the Flickr REST API
//! (`flickr.photos.getInfo`, `flickr.video.getStreamInfo`), picks the configured photo/video
//! quality and validates the resulting direct URL. Account login is cookie-only.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, EntryKind, HostPlugin,
    ManifestEntry, PluginContext, PluginEnvironment, PluginError, PluginErrorKind, PluginFeatures,
    PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::hosters::common::{
    body_text, login_profile, parse_datetime_ms, parse_json, send, value_as_i64,
};
use crate::html;
use crate::http_util::plugin_profile;

pub const FLICKR_ID: &str = "hoster:flickr.com";
pub const FLICKR_NAME: &str = "FlickrCom";
const HOST: &str = "flickr.com";
const SITE: &str = "https://www.flickr.com";
const API_BASE: &str = "https://api.flickr.com/services/rest";
const API_KEY_PAGE: &str = "https://www.flickr.com/photos/0/";
const EMPTY_TAG: &str = "-";

const PHOTO_QUALITIES: [&str; 17] = [
    "o", "6k", "5k", "4k", "3k", "k", "h", "l", "c", "z", "m", "w", "n", "s", "t", "q", "sq",
];
const VIDEO_QUALITIES: [&str; 3] = ["1080p", "720p", "360p"];
const DEFAULT_PHOTO_QUALITY: &str = "o";
const DEFAULT_VIDEO_QUALITY: &str = "1080p";

fn features() -> PluginFeatures {
    PluginFeatures::IMAGE_GALLERY | PluginFeatures::IMAGE_HOST | PluginFeatures::COOKIE_LOGIN_ONLY
}

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: FLICKR_ID.to_string(),
        kind: PluginKind::Host,
        name: FLICKR_NAME.to_string(),
        display_name: Some("flickr.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec!["flickr.com".to_string(), "www.flickr.com".to_string()],
        url_patterns: vec![
            r"https?://(?:www\.)?flickr\.com/photos/([^/]+)/(\d+)(?:/in/album-\d+|/in/gallery-\d+@N\d+-\d+)?" .to_string(),
        ],
        extensions: Vec::new(),
        features: features(),
        max_concurrent: None,
        config_schema: Some(json!({
            "type": "object",
            "properties": {
                "SELECTED_PHOTO_QUALITY": {
                    "type": "string",
                    "default": DEFAULT_PHOTO_QUALITY,
                    "enum": PHOTO_QUALITIES,
                    "ui": "select"
                },
                "SELECTED_VIDEO_QUALITY": {
                    "type": "string",
                    "default": DEFAULT_VIDEO_QUALITY,
                    "enum": VIDEO_QUALITIES,
                    "ui": "select"
                }
            }
        })),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

static TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^https?://(?:www\.)?flickr\.com/photos/([^/]+)/(\d+)(?:/in/album-(\d+)|/in/gallery-(\d+@N\d+)-\d+)?",
    )
    .expect("flickr target regex")
});
static INTERNAL_USERNAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+@N\d+$").expect("flickr internal username regex"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub username: String,
    pub content_id: String,
    pub set_id: Option<String>,
    pub gallery_id: Option<String>,
}

pub fn parse_target(raw: &str) -> Option<Target> {
    let caps = TARGET_RE.captures(raw)?;
    Some(Target {
        username: caps.get(1)?.as_str().to_string(),
        content_id: caps.get(2)?.as_str().to_string(),
        set_id: caps.get(3).map(|m| m.as_str().to_string()),
        gallery_id: caps.get(4).map(|m| m.as_str().to_string()),
    })
}

fn prepare_properties(link: &mut DownloadLink, target: &Target) {
    set_property_if_absent(link, "username_url", &target.username);
    if INTERNAL_USERNAME_RE.is_match(&target.username) {
        set_property_if_absent(link, "username_internal", &target.username);
    } else {
        set_property_if_absent(link, "username", &target.username);
    }
    if let Some(set_id) = &target.set_id {
        set_property_if_absent(link, "set_id", set_id);
    }
    if let Some(gallery_id) = &target.gallery_id {
        set_property_if_absent(link, "gallery_id", gallery_id);
    }
}

fn set_property_if_absent(link: &mut DownloadLink, key: &str, value: &str) {
    if !value.is_empty() && !link.properties.contains_key(key) {
        link.properties
            .insert(key.to_string(), Value::String(value.to_string()));
    }
}

static SITE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"root\.YUI_config\.flickr\.api\.site_key\s*=\s*"([^"]+)""#)
        .expect("flickr site key regex")
});
static API_KEY_JSON_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""api_key"\s*:\s*"([^"]+)""#).expect("flickr api key regex"));

async fn public_api_key(cx: &PluginContext) -> Result<String, PluginError> {
    let url =
        Url::parse(API_KEY_PAGE).map_err(|_| PluginError::defect("flickr: invalid api key url"))?;
    let mut profile = plugin_profile();
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    if !(200..=299).contains(&response.status) {
        return Err(PluginError::temp_unavailable(format!(
            "flickr: api key page http {}",
            response.status
        )));
    }
    let body = body_text(cx, response).await?;
    for pattern in [&*SITE_KEY_RE, &*API_KEY_JSON_RE] {
        if let Some(key) = pattern
            .captures(&body)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str())
            .filter(|key| !key.is_empty())
        {
            return Ok(key.to_string());
        }
    }
    Err(PluginError::temp_unavailable("flickr: api key missing"))
}

async fn api_get(cx: &PluginContext, params: &[(&str, String)]) -> Result<Value, PluginError> {
    let mut url =
        Url::parse(API_BASE).map_err(|_| PluginError::defect("flickr: invalid api url"))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in params {
            pairs.append_pair(key, value);
        }
    }
    let mut profile = plugin_profile();
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    match status {
        200..=299 => parse_json("flickr api", &body),
        404 | 410 => Err(PluginError::file_not_found(format!(
            "flickr: api http {status}"
        ))),
        429 => {
            Err(PluginError::ip_blocked("flickr: api rate limited")
                .with_wait(Duration::from_secs(300)))
        }
        403 if body.contains("Request forbidden by administrative rules") => {
            Err(PluginError::ip_blocked("flickr: api ip blocked")
                .with_wait(Duration::from_secs(300)))
        }
        _ => Err(PluginError::temp_unavailable(format!(
            "flickr: api http {status}"
        ))),
    }
}

fn api_extras() -> String {
    let mut parts: Vec<String> = [
        "date_activity",
        "datecreate",
        "date_taken",
        "date_upload",
        "description",
        "owner_name",
        "path_alias",
        "realname",
        "needs_interstitial",
        "media",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    for quality in PHOTO_QUALITIES {
        parts.push(format!("url_{quality}"));
    }
    parts.join(",")
}

fn account_csrf(account: Option<&AccountHandle>) -> String {
    account
        .and_then(|handle| handle.properties.get("csrf"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn api_stat_fail(payload: &Value) -> bool {
    payload
        .get("stat")
        .and_then(Value::as_str)
        .is_some_and(|stat| stat.eq_ignore_ascii_case("fail"))
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(value_as_string)
        .filter(|text| !text.is_empty())
}

fn property_string(link: &DownloadLink, key: &str) -> Option<String> {
    link.properties
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn is_video(link: &DownloadLink) -> bool {
    property_string(link, "media").is_some_and(|media| media.eq_ignore_ascii_case("video"))
}

fn photo_title(photo: &Value) -> Option<String> {
    match photo.get("title") {
        Some(Value::String(text)) => Some(text.clone()),
        Some(other) => other
            .get("_content")
            .and_then(Value::as_str)
            .map(str::to_string),
        None => None,
    }
}

fn parse_photo_metadata(link: &mut DownloadLink, photo: &Value, fallback_id: &str) {
    let content_id = photo
        .get("id")
        .and_then(value_as_string)
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| fallback_id.to_string());
    link.properties
        .insert("content_id".to_string(), Value::String(content_id));

    if let Some(secret) = string_field(photo, "secret") {
        link.properties
            .insert("secret".to_string(), Value::String(secret));
    }

    let video_media =
        string_field(photo, "media").is_some_and(|media| media.eq_ignore_ascii_case("video"));
    link.properties.insert(
        "media".to_string(),
        Value::String(if video_media { "video" } else { "photo" }.to_string()),
    );
    link.properties.insert(
        "ext".to_string(),
        Value::String(if video_media { ".mp4" } else { ".jpg" }.to_string()),
    );

    if !link.properties.contains_key("title") {
        if let Some(title) = photo_title(photo) {
            let decoded = html::html_unescape(&html::percent_decode(&title))
                .trim()
                .to_string();
            if !decoded.is_empty() {
                link.properties
                    .insert("title".to_string(), Value::String(decoded));
            }
        }
    }

    let owner = photo.get("owner");
    let username = string_field(photo, "pathalias").or_else(|| {
        owner
            .and_then(|value| value.get("path_alias"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    });
    if let Some(username) = username {
        link.properties
            .insert("username".to_string(), Value::String(username));
    }
    if let Some(username_full) = string_field(photo, "realname") {
        link.properties
            .insert("username_full".to_string(), Value::String(username_full));
    }
    if let Some(real_name) = string_field(photo, "ownername") {
        link.properties
            .insert("real_name".to_string(), Value::String(real_name));
    }
    let username_internal = match owner {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Object(_)) => owner
            .and_then(|value| value.get("nsid"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_string),
        _ => None,
    };
    if let Some(username_internal) = username_internal {
        link.properties.insert(
            "username_internal".to_string(),
            Value::String(username_internal),
        );
    }

    let date_uploaded = photo
        .get("dateupload")
        .or_else(|| photo.get("dateuploaded"))
        .and_then(value_as_i64);
    if let Some(ms) = date_uploaded.and_then(|seconds| seconds.checked_mul(1000)) {
        link.properties
            .insert("dateadded".to_string(), Value::Number(ms.into()));
    }

    let taken_unknown = photo
        .get("dates")
        .and_then(|dates| dates.get("takenunknown"))
        .or_else(|| photo.get("datetakenunknown"))
        .and_then(value_as_i64);
    if taken_unknown == Some(0) {
        let datetaken = photo.get("datetaken").and_then(Value::as_str).or_else(|| {
            photo
                .get("dates")
                .and_then(|dates| dates.get("taken"))
                .and_then(Value::as_str)
        });
        if let Some(ms) = datetaken.and_then(|raw| parse_datetime_ms(raw, "%Y-%m-%d %H:%M:%S")) {
            link.properties
                .insert("date_taken".to_string(), Value::Number(ms.into()));
        }
    }

    if link.comment.is_none() {
        let description = photo
            .get("description")
            .and_then(|value| value.get("_content"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty());
        if let Some(description) = description {
            link.comment = Some(html::html_unescape(description));
        }
    }
}

fn select_photo_quality(photo: &Value, preferred: &str) -> Option<(String, String)> {
    let mut best: Option<(String, String)> = None;
    for quality in PHOTO_QUALITIES {
        let key = format!("url_{quality}");
        let Some(raw) = photo
            .get(key.as_str())
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
        else {
            continue;
        };
        let url = match raw.strip_prefix("//") {
            Some(rest) => format!("https://{rest}"),
            None => raw.to_string(),
        };
        if best.is_none() {
            best = Some((quality.to_string(), url.clone()));
        }
        if quality.eq_ignore_ascii_case(preferred) {
            return Some((quality.to_string(), url));
        }
    }
    best
}

fn select_video_stream(
    link: &mut DownloadLink,
    payload: &Value,
    preferred: &str,
) -> Result<(), PluginError> {
    let stream_value = payload
        .get("streams")
        .and_then(|streams| streams.get("stream"));
    let streams: Vec<&Value> = match stream_value {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(value @ Value::Object(_)) => vec![value],
        _ => Vec::new(),
    };
    if streams.is_empty() {
        return Err(PluginError::defect("flickr: no streams available"));
    }
    let mut best: Option<(String, String)> = None;
    for stream in streams {
        let Some(quality) = stream
            .get("type")
            .and_then(value_as_string)
            .filter(|quality| !quality.is_empty())
        else {
            continue;
        };
        if quality.eq_ignore_ascii_case("iphone_wifi") {
            continue;
        }
        let Some(url) = stream
            .get("_content")
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
        else {
            continue;
        };
        if best.is_none() {
            best = Some((quality.clone(), url.to_string()));
        }
        if quality.eq_ignore_ascii_case(preferred) {
            best = Some((quality, url.to_string()));
            break;
        }
    }
    let Some((quality, url)) = best else {
        return Err(PluginError::fatal("flickr: broken video?"));
    };
    link.properties
        .insert("quality".to_string(), Value::String(quality));
    link.properties
        .insert("directurl".to_string(), Value::String(url));
    Ok(())
}

fn strip_trailing_ci(text: &str, suffix: &str) -> String {
    if suffix.is_empty() || text.len() < suffix.len() {
        return text.to_string();
    }
    if text
        .to_ascii_lowercase()
        .ends_with(&suffix.to_ascii_lowercase())
    {
        text[..text.len() - suffix.len()].to_string()
    } else {
        text.to_string()
    }
}

fn photo_extension(link: &DownloadLink, directurl: &str) -> String {
    if let Ok(url) = Url::parse(directurl) {
        let last = url.path().rsplit('/').next().unwrap_or_default();
        if let Some((_, ext)) = last.rsplit_once('.') {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "jpg" | "jpeg" | "png") {
                return format!(".{lower}");
            }
        }
    }
    property_string(link, "ext").unwrap_or_else(|| ".jpg".to_string())
}

fn set_final_filename(link: &mut DownloadLink, target: &Target, directurl: &str) {
    let extension = if is_video(link) {
        ".mp4".to_string()
    } else {
        photo_extension(link, directurl)
    };
    let title_raw = property_string(link, "title").unwrap_or_else(|| EMPTY_TAG.to_string());
    let title = strip_trailing_ci(&title_raw, &extension);
    let username = property_string(link, "username_url")
        .or_else(|| (!target.username.is_empty()).then(|| target.username.clone()))
        .unwrap_or_default();
    let content_id = property_string(link, "content_id")
        .or_else(|| (!target.content_id.is_empty()).then(|| target.content_id.clone()))
        .unwrap_or_default();
    let name = format!("{username}_{content_id}_{title}{extension}");
    link.name = name.clone();
    link.final_filename = Some(name);
}

fn remove_url_parameter_s(url: &str) -> String {
    let (base, fragment) = match url.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (url, None),
    };
    let Some((path, query)) = base.split_once('?') else {
        return url.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|segment| {
            !segment.is_empty() && segment.split('=').next().unwrap_or_default() != "s"
        })
        .collect();
    let mut result = if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    if let Some(fragment) = fragment {
        result.push('#');
        result.push_str(fragment);
    }
    result
}

fn effective_direct_url(
    link: &DownloadLink,
    account: Option<&AccountHandle>,
    stored: &str,
) -> String {
    if account.is_none() && !is_video(link) {
        remove_url_parameter_s(stored)
    } else {
        stored.to_string()
    }
}

fn looks_downloadable(response: &Response) -> bool {
    if response.status != 200 && response.status != 206 {
        return false;
    }
    match response.header("content-type") {
        Some(content_type) => {
            let lower = content_type.trim().to_ascii_lowercase();
            lower.starts_with("image/")
                || lower.starts_with("video/")
                || lower.starts_with("application/octet-stream")
        }
        None => response.content_length().is_some_and(|len| len > 0),
    }
}

fn positive_size(response: &Response) -> Option<i64> {
    response
        .content_length()
        .filter(|&len| len > 0)
        .and_then(|len| i64::try_from(len).ok())
}

async fn check_direct_url(
    link: &mut DownloadLink,
    raw_url: &str,
    video: bool,
    cx: &PluginContext,
) -> Result<Option<i64>, PluginError> {
    let url = Url::parse(raw_url).map_err(|_| PluginError::defect("flickr: invalid directurl"))?;
    let mut profile = plugin_profile();
    let head = send(cx, &mut profile, RequestSpec::head(url.clone())).await?;
    if looks_downloadable(&head) {
        return Ok(positive_size(&head));
    }
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    if looks_downloadable(&response) {
        return Ok(positive_size(&response));
    }
    let status = response.status;
    let final_url = response.url.clone();
    let body = body_text(cx, response).await?;
    let broken = if video {
        "flickr: broken video?"
    } else {
        "flickr: broken image?"
    };
    if final_url.as_str().contains("/photo_unavailable.gif") {
        return Err(PluginError::temp_unavailable(broken));
    }
    if body.contains("Please download this photo from its page on flickr.com") {
        if status == 429 {
            return Err(PluginError::ip_blocked("flickr: too many requests")
                .with_wait(Duration::from_secs(900)));
        }
        return Err(PluginError::defect("flickr: photo page download required"));
    }
    if status == 429 {
        return Err(PluginError::ip_blocked("flickr: too many requests")
            .with_wait(Duration::from_secs(300)));
    }
    if status == 403 && body.contains("Request forbidden by administrative rules") {
        return Err(
            PluginError::ip_blocked("flickr: ip banned").with_wait(Duration::from_secs(300))
        );
    }
    if status == 403
        && (body.contains("Invalid signature")
            || final_url.query_pairs().any(|(key, _)| key == "s"))
    {
        link.properties.remove("directurl");
        return Err(
            PluginError::temp_unavailable("flickr: outdated direct-link")
                .with_wait(Duration::from_secs(900)),
        );
    }
    Err(PluginError::temp_unavailable(broken))
}

static AUTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)root\.auth\s*=\s*(\{.*?\});").expect("flickr auth regex"));

fn config_choice(cx: &PluginContext, key: &str, allowed: &[&str], default: &str) -> String {
    cx.config
        .get(key)
        .and_then(|value| value.as_str().map(str::to_string))
        .filter(|value| allowed.iter().any(|choice| *choice == value))
        .unwrap_or_else(|| default.to_string())
}

async fn resolve(
    link: &mut DownloadLink,
    account: Option<&AccountHandle>,
    target: &Target,
    cx: &PluginContext,
) -> Result<(), PluginError> {
    let preferred_photo = config_choice(
        cx,
        "SELECTED_PHOTO_QUALITY",
        &PHOTO_QUALITIES,
        DEFAULT_PHOTO_QUALITY,
    );
    let preferred_video = config_choice(
        cx,
        "SELECTED_VIDEO_QUALITY",
        &VIDEO_QUALITIES,
        DEFAULT_VIDEO_QUALITY,
    );

    if !is_video(link) {
        if let Some(stored) = property_string(link, "directurl") {
            let quality_matches = property_string(link, "quality")
                .is_some_and(|quality| quality.eq_ignore_ascii_case(&preferred_photo));
            if quality_matches {
                let effective = effective_direct_url(link, account, &stored);
                if cx.env != PluginEnvironment::Download {
                    if let Some(size) = check_direct_url(link, &effective, false, cx).await? {
                        link.size = Some(size);
                    }
                }
                set_final_filename(link, target, &effective);
                link.availability = Availability::Online;
                return Ok(());
            }
        }
    }

    let api_key = public_api_key(cx).await?;
    let csrf = account_csrf(account);
    let photo_params = vec![
        ("api_key", api_key.clone()),
        ("extras", api_extras()),
        ("format", "json".to_string()),
        ("hermes", "1".to_string()),
        ("hermesClient", "1".to_string()),
        ("nojsoncallback", "1".to_string()),
        ("csrf", csrf.clone()),
        ("method", "flickr.photos.getInfo".to_string()),
        ("photo_id", target.content_id.clone()),
    ];
    let info = api_get(cx, &photo_params).await?;
    if api_stat_fail(&info) {
        link.availability = Availability::Offline;
        return Err(PluginError::file_not_found("flickr: photo not found"));
    }
    let photo = info
        .get("photo")
        .filter(|value| value.is_object())
        .ok_or_else(|| PluginError::defect("flickr: missing photo"))?;
    parse_photo_metadata(link, photo, &target.content_id);

    if is_video(link) {
        let secret = property_string(link, "secret")
            .ok_or_else(|| PluginError::defect("flickr: missing secret"))?;
        let photo_id =
            property_string(link, "content_id").unwrap_or_else(|| target.content_id.clone());
        let stream_params = vec![
            ("photo_id", photo_id),
            ("secret", secret),
            ("method", "flickr.video.getStreamInfo".to_string()),
            ("csrf", csrf),
            ("api_key", api_key),
            ("format", "json".to_string()),
            ("hermes", "1".to_string()),
            ("hermesClient", "1".to_string()),
            ("nojsoncallback", "1".to_string()),
        ];
        let streams = api_get(cx, &stream_params).await?;
        if api_stat_fail(&streams) {
            link.availability = Availability::Offline;
            return Err(PluginError::file_not_found("flickr: video not found"));
        }
        select_video_stream(link, &streams, &preferred_video)?;
    } else if let Some((quality, url)) = select_photo_quality(photo, &preferred_photo) {
        link.properties
            .insert("quality".to_string(), Value::String(quality));
        link.properties
            .insert("directurl".to_string(), Value::String(url));
    }

    if cx.env != PluginEnvironment::Download {
        if let Some(stored) = property_string(link, "directurl") {
            let video = is_video(link);
            let effective = effective_direct_url(link, account, &stored);
            if let Some(size) = check_direct_url(link, &effective, video, cx).await? {
                link.size = Some(size);
            }
        }
    }

    let direct = property_string(link, "directurl").unwrap_or_default();
    set_final_filename(link, target, &direct);
    link.availability = Availability::Online;
    Ok(())
}

pub struct FlickrCom {
    id: PluginId,
}

impl Default for FlickrCom {
    fn default() -> Self {
        Self::new()
    }
}

impl FlickrCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

async fn handle_download(
    link: &mut DownloadLink,
    account: Option<&AccountHandle>,
    cx: &PluginContext,
) -> Result<DownloadableSpec, PluginError> {
    let target =
        parse_target(&link.url).ok_or_else(|| PluginError::defect("flickr: invalid url"))?;
    prepare_properties(link, &target);
    resolve(link, account, &target, cx).await?;
    let stored = property_string(link, "directurl")
        .ok_or_else(|| PluginError::defect("flickr: missing directurl"))?;
    let url = effective_direct_url(link, account, &stored);
    let video = is_video(link);
    let mut spec = DownloadableSpec::new(url);
    spec.filename = link
        .final_filename
        .clone()
        .or_else(|| (!link.name.is_empty()).then(|| link.name.clone()));
    spec.size = link.size;
    spec.resumeable = true;
    spec.max_chunks = if video { 0 } else { 1 };
    Ok(spec)
}

#[async_trait]
impl HostPlugin for FlickrCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        features()
    }

    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        true
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let target =
            parse_target(&link.url).ok_or_else(|| PluginError::defect("flickr: invalid url"))?;
        prepare_properties(link, &target);
        resolve(link, account, &target, cx).await?;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        handle_download(link, None, cx).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        handle_download(link, Some(account), cx).await
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        if login.cookies.is_empty() {
            return Err(PluginError::account_invalid(
                "flickr: cookie login required",
            ));
        }
        let mut profile = login_profile(&login.cookies);
        let url = Url::parse(&format!("{SITE}/"))
            .map_err(|_| PluginError::defect("flickr: invalid login url"))?;
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let status = response.status;
        if status == 429 {
            return Err(PluginError::temp_unavailable("flickr: login rate limited")
                .with_wait(Duration::from_secs(60)));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "flickr: login check http {status}"
            )));
        }
        let body = body_text(cx, response).await?;
        let auth_json = AUTH_RE
            .captures(&body)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| {
                PluginError::account_invalid("flickr: login cookies invalid or expired")
            })?;
        let auth: Value = serde_json::from_str(auth_json).map_err(|_| {
            PluginError::account_invalid("flickr: login cookies invalid or expired")
        })?;
        if auth.get("signedIn").and_then(Value::as_bool) != Some(true) {
            return Err(PluginError::account_invalid(
                "flickr: login cookies invalid or expired",
            ));
        }
        let csrf = auth
            .get("csrf")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let user = auth.get("user").and_then(Value::as_object);
        let nsid = user
            .and_then(|user| user.get("nsid"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if csrf.is_empty() || nsid.is_empty() {
            return Err(PluginError::defect("flickr: missing csrf or nsid"));
        }
        let account_type = match user
            .and_then(|user| user.get("ispro"))
            .and_then(value_as_i64)
        {
            Some(1) => AccountType::Premium,
            _ => AccountType::Free,
        };
        let mut properties = BTreeMap::new();
        properties.insert("csrf".to_string(), Value::String(csrf));
        properties.insert("username_internal".to_string(), Value::String(nsid));
        Ok(AccountLoginResult {
            info: rd_core::AccountInfo {
                hoster: HOST.to_string(),
                account_type,
                valid: true,
                concurrent_use_possible: true,
                ..Default::default()
            },
            cookies: Some(profile.cookies.clone()),
            properties,
        })
    }
}

#[cfg(test)]
mod tests {
    use rd_core::{AccountId, LinkId, PackageId};
    use rd_http::{Cookie, CookieJar, Method};
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, MockPluginContext, PluginTestHarness,
    };

    use super::*;

    const KEY_PAGE: &str = r#"root.YUI_config.flickr.api.site_key = "SITEKEY";"#;
    const PHOTO_URL: &str = "https://www.flickr.com/photos/alice/55107848491";
    const PHOTO_ID: &str = "55107848491";
    const PHOTO_API_GLOB: &str = "*method=flickr.photos.getInfo*";
    const VIDEO_API_GLOB: &str = "*method=flickr.video.getStreamInfo*";
    const ORIGINAL_URL: &str = "https://live.staticflickr.com/65535/55107848491_abcdef_o.jpg";
    const LARGE_URL: &str = "https://live.staticflickr.com/65535/55107848491_abcdef_l.jpg";
    const LARGE_2048_URL: &str = "https://live.staticflickr.com/65535/55107848491_abcdef_k.jpg";
    const MEDIUM_URL: &str = "https://live.staticflickr.com/65535/55107848491_abcdef_m.jpg";
    const STREAM_1080: &str = "https://live.staticflickr.com/video/55107848491/clip_1080p.mp4";
    const STREAM_720: &str = "https://live.staticflickr.com/video/55107848491/clip_720p.mp4";

    fn new_harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("flickr.com"), env)
    }

    fn expect_key_page(harness: &PluginTestHarness) {
        harness.expect(
            Method::Get,
            API_KEY_PAGE,
            FixtureResponse::ok().text(KEY_PAGE),
        );
    }

    fn photo_json() -> String {
        json!({
            "stat": "ok",
            "photo": {
                "id": PHOTO_ID,
                "secret": "s3cr3t",
                "media": "photo",
                "pathalias": "alice",
                "owner": {"nsid": "123@N04"},
                "title": {"_content": "Sunset"},
                "dateupload": "1700000000",
                "dates": {"takenunknown": 1},
                "url_o": ORIGINAL_URL
            }
        })
        .to_string()
    }

    fn video_photo_json() -> String {
        json!({
            "stat": "ok",
            "photo": {
                "id": PHOTO_ID,
                "secret": "vidsecret",
                "media": "video",
                "pathalias": "alice",
                "owner": {"nsid": "123@N04"},
                "title": {"_content": "Clip"},
                "dateupload": "1700000000",
                "dates": {"takenunknown": 1}
            }
        })
        .to_string()
    }

    fn account_login(cookies: CookieJar) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), HOST, "user", AccountType::Unknown),
            password: "".into(),
            cookies,
        }
    }

    #[test]
    fn manifest_validates_and_matches_legacy_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("flickr.com"));
        assert_eq!(
            validated.features,
            PluginFeatures::IMAGE_GALLERY
                | PluginFeatures::IMAGE_HOST
                | PluginFeatures::COOKIE_LOGIN_ONLY
        );
        for raw in [
            "https://www.flickr.com/photos/alice/55107848491/",
            "http://flickr.com/photos/alice/55107848491",
            "https://www.flickr.com/photos/alice/55107848491/in/album-123",
            "https://www.flickr.com/photos/alice/55107848491/in/gallery-123@N04-456",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://www.flickr.com/groups/x/",
            "https://www.flickr.com/photos/alice/",
            "https://example.test/photos/a/1",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should not match {raw}"
            );
        }
        let registry = crate::registry();
        let plugin = registry
            .host_plugin_for(
                &Url::parse("https://www.flickr.com/photos/alice/55107848491").expect("url"),
            )
            .expect("flickr plugin");
        assert_eq!(plugin.id(), &PluginId::hoster("flickr.com"));
    }

    #[tokio::test]
    async fn check_link_api_key_page_failure_is_temp_unavailable() {
        let plugin = FlickrCom::new();
        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(Method::Get, API_KEY_PAGE, FixtureResponse::new(503));
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            PHOTO_URL,
            PluginId::hoster("flickr.com"),
            0,
        );
        let error = plugin
            .check_link(&mut link, None, &harness.context())
            .await
            .expect_err("key page failure");
        assert_eq!(error.kind, PluginErrorKind::TempUnavailable);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_photo_success_uses_original_url_and_sets_size() {
        let harness = new_harness(PluginEnvironment::LinkCheck);
        expect_key_page(&harness);
        harness.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(
                &json!({
                    "stat": "ok",
                    "photo": {
                        "id": PHOTO_ID,
                        "secret": "s3cr3t",
                        "media": "photo",
                        "pathalias": "alice",
                        "owner": {"nsid": "123@N04"},
                        "realname": "Alice Real",
                        "ownername": "Alice Full",
                        "title": {"_content": "Sunset"},
                        "description": {"_content": "A &amp; sunset"},
                        "dateupload": "1700000000",
                        "dates": {"takenunknown": 0, "taken": "2024-01-02 03:04:05"},
                        "datetaken": "2024-01-02 03:04:05",
                        "url_o": ORIGINAL_URL,
                        "url_l": LARGE_URL
                    }
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Head,
            ORIGINAL_URL,
            FixtureResponse::ok()
                .header("Content-Type", "image/jpeg")
                .header("Content-Length", "2048"),
        );
        let plugin = FlickrCom::new();
        let mut link = harness.link(&format!("{PHOTO_URL}/"));
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.size, Some(2048));
        assert_eq!(link.name, "alice_55107848491_Sunset.jpg");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("alice_55107848491_Sunset.jpg")
        );
        assert_eq!(
            property_string(&link, "directurl").as_deref(),
            Some(ORIGINAL_URL)
        );
        assert_eq!(property_string(&link, "quality").as_deref(), Some("o"));
        assert_eq!(property_string(&link, "media").as_deref(), Some("photo"));
        assert_eq!(property_string(&link, "title").as_deref(), Some("Sunset"));
        assert_eq!(property_string(&link, "secret").as_deref(), Some("s3cr3t"));
        assert_eq!(
            property_string(&link, "content_id").as_deref(),
            Some(PHOTO_ID)
        );
        assert_eq!(property_string(&link, "username").as_deref(), Some("alice"));
        assert_eq!(
            property_string(&link, "username_full").as_deref(),
            Some("Alice Real")
        );
        assert_eq!(
            property_string(&link, "real_name").as_deref(),
            Some("Alice Full")
        );
        assert_eq!(
            property_string(&link, "username_internal").as_deref(),
            Some("123@N04")
        );
        assert_eq!(
            link.properties.get("dateadded"),
            Some(&json!(1_700_000_000_000i64))
        );
        assert_eq!(
            link.properties.get("date_taken"),
            Some(&json!(1_704_164_645_000i64))
        );
        assert_eq!(link.comment.as_deref(), Some("A & sunset"));
        harness.assert_all_consumed();

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[0].url.as_str(), API_KEY_PAGE);
        assert_eq!(recorded[1].method, Method::Get);
        let query: Vec<(String, String)> = recorded[1].url.query_pairs().into_owned().collect();
        assert!(query.contains(&("api_key".to_string(), "SITEKEY".to_string())));
        assert!(query.contains(&("method".to_string(), "flickr.photos.getInfo".to_string())));
        assert!(query.contains(&("photo_id".to_string(), PHOTO_ID.to_string())));
        assert!(query.contains(&("csrf".to_string(), String::new())));
        assert_eq!(recorded[2].method, Method::Head);
        assert_eq!(recorded[2].url.as_str(), ORIGINAL_URL);
    }

    #[tokio::test]
    async fn check_link_photo_uses_preferred_quality_and_falls_back_to_best() {
        let plugin = FlickrCom::new();
        let preferred = MockPluginContext::new(PluginId::hoster("flickr.com"))
            .env(PluginEnvironment::LinkCheck)
            .with_config_value("SELECTED_PHOTO_QUALITY", json!("l"));
        preferred.expect(
            Method::Get,
            API_KEY_PAGE,
            FixtureResponse::ok().text(KEY_PAGE),
        );
        preferred.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(
                &json!({
                    "stat": "ok",
                    "photo": {
                        "id": PHOTO_ID,
                        "secret": "s3cr3t",
                        "media": "photo",
                        "pathalias": "alice",
                        "owner": {"nsid": "123@N04"},
                        "title": {"_content": "Sunset"},
                        "dateupload": "1700000000",
                        "dates": {"takenunknown": 1},
                        "url_o": ORIGINAL_URL,
                        "url_l": LARGE_URL
                    }
                })
                .to_string(),
            ),
        );
        preferred.expect(
            Method::Head,
            LARGE_URL,
            FixtureResponse::ok()
                .header("Content-Type", "image/jpeg")
                .header("Content-Length", "1000"),
        );
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            PHOTO_URL,
            PluginId::hoster("flickr.com"),
            0,
        );
        let availability = plugin
            .check_link(&mut link, None, &preferred.context())
            .await
            .expect("check preferred");
        assert_eq!(availability, Availability::Online);
        assert_eq!(property_string(&link, "quality").as_deref(), Some("l"));
        assert_eq!(
            property_string(&link, "directurl").as_deref(),
            Some(LARGE_URL)
        );
        assert_eq!(link.size, Some(1000));
        preferred.mock_http().assert_all_consumed();

        let fallback = MockPluginContext::new(PluginId::hoster("flickr.com"))
            .env(PluginEnvironment::LinkCheck)
            .with_config_value("SELECTED_PHOTO_QUALITY", json!("sq"));
        fallback.expect(
            Method::Get,
            API_KEY_PAGE,
            FixtureResponse::ok().text(KEY_PAGE),
        );
        fallback.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(
                &json!({
                    "stat": "ok",
                    "photo": {
                        "id": PHOTO_ID,
                        "secret": "s3cr3t",
                        "media": "photo",
                        "pathalias": "alice",
                        "owner": {"nsid": "123@N04"},
                        "title": {"_content": "Sunset"},
                        "dateupload": "1700000000",
                        "dates": {"takenunknown": 1},
                        "url_k": LARGE_2048_URL,
                        "url_m": MEDIUM_URL
                    }
                })
                .to_string(),
            ),
        );
        fallback.expect(
            Method::Head,
            LARGE_2048_URL,
            FixtureResponse::ok()
                .header("Content-Type", "image/jpeg")
                .header("Content-Length", "500"),
        );
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            PHOTO_URL,
            PluginId::hoster("flickr.com"),
            0,
        );
        let availability = plugin
            .check_link(&mut link, None, &fallback.context())
            .await
            .expect("check fallback");
        assert_eq!(availability, Availability::Online);
        assert_eq!(property_string(&link, "quality").as_deref(), Some("k"));
        assert_eq!(
            property_string(&link, "directurl").as_deref(),
            Some(LARGE_2048_URL)
        );
        fallback.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_video_picks_preferred_stream_skips_iphone_wifi_and_sets_size() {
        let harness = new_harness(PluginEnvironment::LinkCheck);
        expect_key_page(&harness);
        harness.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(&video_photo_json()),
        );
        harness.expect(
            Method::Get,
            VIDEO_API_GLOB,
            FixtureResponse::ok().text(
                &json!({
                    "stat": "ok",
                    "streams": {
                        "stream": [
                            {
                                "type": "iphone_wifi",
                                "_content": "https://live.staticflickr.com/video/55107848491/iphone.mp4"
                            },
                            {"type": "720p", "_content": STREAM_720},
                            {"type": "1080p", "_content": STREAM_1080}
                        ]
                    }
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Head,
            STREAM_1080,
            FixtureResponse::ok()
                .header("Content-Type", "video/mp4")
                .header("Content-Length", "4096"),
        );
        let plugin = FlickrCom::new();
        let mut link = harness.link(PHOTO_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check video");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.size, Some(4096));
        assert_eq!(link.name, "alice_55107848491_Clip.mp4");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("alice_55107848491_Clip.mp4")
        );
        assert_eq!(property_string(&link, "quality").as_deref(), Some("1080p"));
        assert_eq!(
            property_string(&link, "directurl").as_deref(),
            Some(STREAM_1080)
        );
        assert_eq!(harness.recorded().len(), 4);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_api_fail_is_file_not_found() {
        let harness = new_harness(PluginEnvironment::LinkCheck);
        expect_key_page(&harness);
        harness.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(
                r#"{"stat":"fail","code":1,"message":"Photo \"55107848491\" not found (invalid ID)"}"#,
            ),
        );
        let plugin = FlickrCom::new();
        let mut link = harness.link(PHOTO_URL);
        let error = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("api fail");
        assert_eq!(error.kind, PluginErrorKind::FileNotFound);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_direct_url_429_is_ip_blocked() {
        let harness = new_harness(PluginEnvironment::LinkCheck);
        expect_key_page(&harness);
        harness.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(&photo_json()),
        );
        harness.expect(Method::Head, ORIGINAL_URL, FixtureResponse::new(429));
        harness.expect(
            Method::Get,
            ORIGINAL_URL,
            FixtureResponse::new(429).text("too many requests"),
        );
        let plugin = FlickrCom::new();
        let mut link = harness.link(PHOTO_URL);
        let error = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("429");
        assert_eq!(error.kind, PluginErrorKind::IpBlocked);
        assert_eq!(error.wait, Some(Duration::from_secs(300)));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_spec_for_photo_and_video() {
        let plugin = FlickrCom::new();
        let harness = new_harness(PluginEnvironment::Download);
        let mut link = harness.link(PHOTO_URL);
        link.size = Some(2048);
        link.properties.insert(
            "directurl".to_string(),
            Value::String(
                "https://live.staticflickr.com/65535/55107848491_abcdef_o.jpg?s=abc&x=1"
                    .to_string(),
            ),
        );
        link.properties
            .insert("quality".to_string(), Value::String("o".to_string()));
        link.properties
            .insert("media".to_string(), Value::String("photo".to_string()));
        link.properties
            .insert("title".to_string(), Value::String("Sunset".to_string()));
        link.properties.insert(
            "content_id".to_string(),
            Value::String(PHOTO_ID.to_string()),
        );
        link.properties.insert(
            "username_url".to_string(),
            Value::String("alice".to_string()),
        );
        let spec = plugin
            .handle_free(&mut link, &harness.context())
            .await
            .expect("handle photo");
        assert_eq!(
            spec.url,
            "https://live.staticflickr.com/65535/55107848491_abcdef_o.jpg?x=1"
        );
        assert_eq!(
            spec.filename.as_deref(),
            Some("alice_55107848491_Sunset.jpg")
        );
        assert_eq!(spec.size, Some(2048));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert!(harness.recorded().is_empty());
        harness.assert_all_consumed();

        let video = new_harness(PluginEnvironment::Download);
        expect_key_page(&video);
        video.expect(
            Method::Get,
            PHOTO_API_GLOB,
            FixtureResponse::ok().text(&video_photo_json()),
        );
        video.expect(
            Method::Get,
            VIDEO_API_GLOB,
            FixtureResponse::ok().text(
                &json!({
                    "stat": "ok",
                    "streams": {
                        "stream": [
                            {"type": "720p", "_content": STREAM_720},
                            {"type": "1080p", "_content": STREAM_1080}
                        ]
                    }
                })
                .to_string(),
            ),
        );
        let mut link = video.link(PHOTO_URL);
        let spec = plugin
            .handle_free(&mut link, &video.context())
            .await
            .expect("handle video");
        assert_eq!(spec.url, STREAM_1080);
        assert_eq!(spec.filename.as_deref(), Some("alice_55107848491_Clip.mp4"));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert_eq!(video.recorded().len(), 3);
        video.assert_all_consumed();
    }

    #[tokio::test]
    async fn fetch_account_info_cookie_login_sets_premium_properties_and_rejects_invalid() {
        let plugin = FlickrCom::new();
        let harness = new_harness(PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            "https://www.flickr.com/",
            FixtureResponse::ok().text(
                r#"root.auth = {"signedIn":true,"csrf":"csrf123","user":{"nsid":"123@N04","ispro":1}};"#,
            ),
        );
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("cookie_session", "abc", "www.flickr.com"));
        let result = plugin
            .fetch_account_info(account_login(cookies), &harness.context())
            .await
            .expect("login");
        assert_eq!(result.info.hoster, HOST);
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert!(result.info.valid);
        assert!(result.info.concurrent_use_possible);
        assert!(result.cookies.as_ref().is_some_and(|jar| !jar.is_empty()));
        assert_eq!(
            result.properties.get("csrf"),
            Some(&Value::String("csrf123".to_string()))
        );
        assert_eq!(
            result.properties.get("username_internal"),
            Some(&Value::String("123@N04".to_string()))
        );
        harness.assert_all_consumed();

        let invalid = new_harness(PluginEnvironment::AccountCheck);
        invalid.expect(
            Method::Get,
            "https://www.flickr.com/",
            FixtureResponse::ok().text(
                r#"root.auth = {"signedIn":false,"csrf":"csrf123","user":{"nsid":"123@N04","ispro":1}};"#,
            ),
        );
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("cookie_session", "abc", "www.flickr.com"));
        let error = plugin
            .fetch_account_info(account_login(cookies), &invalid.context())
            .await
            .expect_err("invalid cookies");
        assert_eq!(error.kind, PluginErrorKind::AccountInvalid);
        invalid.assert_all_consumed();

        let empty = new_harness(PluginEnvironment::AccountCheck);
        let error = plugin
            .fetch_account_info(account_login(CookieJar::new()), &empty.context())
            .await
            .expect_err("no cookies");
        assert_eq!(error.kind, PluginErrorKind::AccountInvalid);
        assert!(empty.recorded().is_empty());
        empty.assert_all_consumed();
    }

    #[tokio::test]
    async fn invalid_url_is_plugin_defect() {
        let harness = new_harness(PluginEnvironment::LinkCheck);
        let plugin = FlickrCom::new();
        let mut link = harness.link("https://www.flickr.com/groups/x/");
        let error = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("invalid url");
        assert_eq!(error.kind, PluginErrorKind::PluginDefect);
        assert!(harness.recorded().is_empty());
        harness.assert_all_consumed();
    }
}
