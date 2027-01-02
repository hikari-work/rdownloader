//! `ImgurComHoster` native hoster for `imgur.com/download/<id>` links.
//!
//! Ported from `jd/plugins/hoster/ImgurComHoster.java` (revision 53400): website metadata flow,
//! Imgur API v3 flow, MP4/GIF fallback and OAuth token account login.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountInfo, AccountType, Availability, Clock, DownloadLink, PluginId};
use rd_http::{BrowserProfile, Cookie, CookieJar, RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::hosters::common::{
    body_text, encode_form, hoster_manifest, parse_json, send, value_as_i64,
};
use crate::html;
use crate::http_util::plugin_profile;

pub const IMGUR_ID: &str = "hoster:imgur.com";
pub const IMGUR_NAME: &str = "ImgurComHoster";

const HOST: &str = "imgur.com";
const API_BASE: &str = "https://api.imgur.com";
const API_BASE_VERSION: &str = "https://api.imgur.com/3";
const SETTING_MP4: &str = "SETTING_MP4_2021_05";
const SETTING_USE_API: &str = "SETTING_USE_API_2020_10_07";
const SETTING_USE_API_ANON: &str = "SETTING_USE_API_IN_ANONYMOUS_MODE_2020_10_09";
const SETTING_CUSTOM_FILENAME: &str = "SETTING_CUSTOM_FILENAME";
const SETTING_DOUBLE_OFFLINE_CHECK: &str =
    "SETTING_MISC_ENABLE_DOUBLE_OFFLINE_CHECK_IF_DIRECTURL_IS_GIVEN";
const SETTING_DEBUG_TRAFFIC: &str =
    "SETTING_DEBUG_DISPLAY_NUMBEROF_REMAINING_API_REQUESTS_IN_ACCOUNT_TRAFFICLEFT";
const CLIENT_ID_KEY: &str = "CLIENT_ID";
const CLIENT_SECRET_KEY: &str = "CLIENT_SECRET";
const DEFAULT_CUSTOM_FILENAME: &str = "*username* - *title*_*orderid*_*imgid**ext*";
const PROP_DIRECT_URL: &str = "directlink";
const PROP_TITLE: &str = "directtitle";
const PROP_GALLERY_ID: &str = "galleryid";
const PROP_ORDER_ID: &str = "orderid";
const PROP_USERNAME: &str = "directusername";
const PROP_FILETYPE: &str = "filetype";
const PROP_TS_MP4_FAILED: &str = "timestamp_mp4_failed";
const PROP_TS_GIFV_FAILED: &str = "timestamp_gifv_failed";
const BROKEN_CACHE_MS: i64 = 300_000;
const RETRY_WAIT: Duration = Duration::from_secs(300);
const LONG_WAIT: Duration = Duration::from_secs(600);
const TWO_MIB: u64 = 2 * 1024 * 1024;

const URL_PATTERN: &str =
    r"^https?://(?:www\.)?imgur\.com/download/(?:[A-Za-z0-9]{7}|[A-Za-z0-9]{5})(?:[?#].*)?$";

pub fn manifest() -> PluginManifest {
    let mut manifest = hoster_manifest(
        IMGUR_ID,
        IMGUR_NAME,
        &[HOST, "www.imgur.com"],
        &[URL_PATTERN],
        PluginFeatures::PREMIUM,
    );
    manifest.config_schema = Some(json!({
        "type": "object",
        "properties": {
            "SETTING_MP4_2021_05": { "type": "boolean", "default": true },
            "SETTING_USE_API_2020_10_07": { "type": "boolean", "default": false },
            "SETTING_USE_API_IN_ANONYMOUS_MODE_2020_10_09": { "type": "boolean", "default": false },
            "CLIENT_ID": { "type": "string", "default": "JDDEFAULT", "ui": "text" },
            "CLIENT_SECRET": { "type": "string", "default": "JDDEFAULT", "ui": "password" },
            "SETTING_CUSTOM_FILENAME": {
                "type": "string",
                "default": DEFAULT_CUSTOM_FILENAME,
                "ui": "text"
            },
            "SETTING_MISC_ENABLE_DOUBLE_OFFLINE_CHECK_IF_DIRECTURL_IS_GIVEN": {
                "type": "boolean",
                "default": true
            },
            "SETTING_DEBUG_DISPLAY_NUMBEROF_REMAINING_API_REQUESTS_IN_ACCOUNT_TRAFFICLEFT": {
                "type": "boolean",
                "default": false
            }
        }
    }));
    manifest
}

pub struct ImgurComHoster {
    id: PluginId,
}

impl Default for ImgurComHoster {
    fn default() -> Self {
        Self::new()
    }
}

impl ImgurComHoster {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

fn config_bool(cx: &PluginContext, key: &str, default: bool) -> bool {
    match cx.config.get(key) {
        Some(Value::Bool(value)) => value,
        _ => default,
    }
}

fn config_string(cx: &PluginContext, key: &str, default: &str) -> String {
    match cx.config.get(key) {
        Some(Value::String(text)) => text,
        _ => default.to_string(),
    }
}

fn configured_credentials(cx: &PluginContext) -> Option<(String, String)> {
    let client_id = config_string(cx, CLIENT_ID_KEY, "").trim().to_string();
    let client_secret = config_string(cx, CLIENT_SECRET_KEY, "").trim().to_string();
    let valid = |value: &str| !value.is_empty() && !value.eq_ignore_ascii_case("JDDEFAULT");
    (valid(&client_id) && valid(&client_secret)).then_some((client_id, client_secret))
}

fn can_use_api(cx: &PluginContext) -> bool {
    config_bool(cx, SETTING_USE_API, false) && configured_credentials(cx).is_some()
}

fn img_id(link: &DownloadLink) -> Option<String> {
    let url = Url::parse(&link.url).ok()?;
    let id = url.path_segments()?.last()?;
    if (id.len() == 5 || id.len() == 7) && id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(id.to_string())
    } else {
        None
    }
}

fn generate_url_direct(id: &str, ext: &str) -> String {
    format!("https://i.imgur.com/{id}.{ext}")
}

fn generate_url_mp4(id: &str) -> String {
    generate_url_direct(id, "mp4")
}

fn generate_url_gif(id: &str) -> String {
    generate_url_direct(id, "gif")
}

fn prop_str(link: &DownloadLink, key: &str) -> Option<String> {
    link.properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn prop_i64(link: &DownloadLink, key: &str) -> Option<i64> {
    link.properties.get(key).and_then(value_as_i64)
}

fn set_prop(link: &mut DownloadLink, key: &str, value: Value) {
    link.properties.insert(key.to_string(), value);
}

fn broken_mp4_cached(link: &DownloadLink, now_ms: i64) -> bool {
    prop_i64(link, PROP_TS_MP4_FAILED).is_some_and(|ts| now_ms.saturating_sub(ts) < BROKEN_CACHE_MS)
}

fn broken_gifv_cached(link: &DownloadLink, now_ms: i64) -> bool {
    prop_i64(link, PROP_TS_GIFV_FAILED)
        .is_some_and(|ts| now_ms.saturating_sub(ts) < BROKEN_CACHE_MS)
}

fn user_prefers_mp4(cx: &PluginContext) -> bool {
    config_bool(cx, SETTING_MP4, true)
}

fn get_stored_directurl(_cx: &PluginContext, link: &DownloadLink, now_ms: i64) -> Option<String> {
    let stored = prop_str(link, PROP_DIRECT_URL)?;
    if stored.to_ascii_lowercase().ends_with(".mp4") && broken_mp4_cached(link, now_ms) {
        if let Some(id) = img_id(link) {
            return Some(generate_url_gif(&id));
        }
    } else if broken_gifv_cached(link, now_ms) {
        if let Some(id) = img_id(link) {
            return Some(generate_url_mp4(&id));
        }
    }
    Some(stored)
}

fn corrected_ext(cx: &PluginContext, link: &DownloadLink, now_ms: i64, suggested: &str) -> String {
    let lower = suggested.to_ascii_lowercase();
    if lower == "gif" || lower == "gifv" || lower == "mp4" {
        if user_prefers_mp4(cx) && !broken_mp4_cached(link, now_ms) {
            return "mp4".to_string();
        }
        if broken_gifv_cached(link, now_ms) {
            return "mp4".to_string();
        }
    }
    suggested.to_string()
}

static SINGLE_DIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^https?://i\.[^/]+/[A-Za-z0-9]{5,7}\..+$")
        .expect("imgur single direct url regex")
});

fn get_filetype(cx: &PluginContext, link: &DownloadLink, now_ms: i64) -> Option<String> {
    if let Some(raw) = prop_str(link, PROP_FILETYPE) {
        let cleaned = raw.trim().trim_start_matches('.');
        let lower = cleaned.to_ascii_lowercase();
        let image = lower
            .find("images/")
            .map(|pos| pos + "images/".len())
            .or_else(|| lower.find("image/").map(|pos| pos + "image/".len()));
        if let Some(start) = image {
            let extracted = &cleaned[start..];
            if extracted.eq_ignore_ascii_case("jpeg") {
                return Some("jpg".to_string());
            }
            return Some(extracted.to_string());
        }
        if let Some(video) = lower.strip_prefix("video/") {
            let _ = video;
            let subtype = &cleaned["video/".len()..];
            return Some(corrected_ext(cx, link, now_ms, subtype));
        }
        if cleaned.eq_ignore_ascii_case("jpeg") {
            return Some("jpg".to_string());
        }
        return Some(corrected_ext(cx, link, now_ms, cleaned));
    }
    let stored = get_stored_directurl(cx, link, now_ms)?;
    if !SINGLE_DIRECT_RE.is_match(&stored) {
        return None;
    }
    let clean = strip_url_params(&stored);
    let file = clean.rsplit('/').next().unwrap_or(&clean);
    let ext = extension_from_filename(file)?;
    Some(corrected_ext(cx, link, now_ms, &ext))
}

fn extension_from_filename(name: &str) -> Option<String> {
    let (_, ext) = name.rsplit_once('.')?;
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    (!ext.is_empty()).then_some(ext)
}

fn get_formatted_filename(cx: &PluginContext, link: &DownloadLink, now_ms: i64) -> Option<String> {
    let ext = get_filetype(cx, link, now_ms)?;
    let imgid = img_id(link)?;
    let username = prop_str(link, PROP_USERNAME).unwrap_or_else(|| "-".to_string());
    let title = prop_str(link, PROP_TITLE).unwrap_or_else(|| "-".to_string());
    let orderid = prop_str(link, PROP_ORDER_ID).unwrap_or_else(|| "-".to_string());
    let mut template = config_string(cx, SETTING_CUSTOM_FILENAME, DEFAULT_CUSTOM_FILENAME);
    if !template.contains("*imgid*") && !template.contains("*ext*") {
        template = DEFAULT_CUSTOM_FILENAME.to_string();
    }
    let mut name = template.replace("*orderid*", &orderid);
    name = name.replace("*imgid*", &imgid);
    if let Some(galleryid) = prop_str(link, PROP_GALLERY_ID) {
        name = name.replace("*galleryid*", &galleryid);
    }
    name = name.replace("*ext*", &format!(".{ext}"));
    name = name.replace("*username*", &username);
    name = name.replace("*title*", &title);
    let name = name
        .trim_start_matches(|c| c == ' ' || c == '-' || c == '_')
        .trim()
        .to_string();
    Some(name)
}

static TITLE_ON_IMGUR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i) - [A-Za-z0-9]+ on Imgur").expect("imgur title suffix regex")
});

fn cleanup_title(raw: &str) -> String {
    let decoded = html::html_unescape(raw);
    let stripped = TITLE_ON_IMGUR_RE.replacen(&decoded, 1, "");
    stripped.trim().to_string()
}

fn website_title(raw: &str) -> Option<String> {
    let title = cleanup_title(raw);
    if title.is_empty()
        || title.eq_ignore_ascii_case("imgur.com")
        || title.contains("Imgur: The magic of the Internet")
    {
        None
    } else {
        Some(title)
    }
}

fn json_title(raw: &str) -> String {
    html::html_unescape(raw).trim().to_string()
}

fn strip_url_params(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

fn mime_extension(content_type: &str) -> Option<String> {
    let ct = content_type.split(';').next()?.trim().to_ascii_lowercase();
    if ct.is_empty() {
        return None;
    }
    let mapped = match ct.as_str() {
        "image/jpeg" | "image/jpg" => Some("jpg"),
        "image/png" => Some("png"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/apng" => Some("apng"),
        "image/avif" => Some("avif"),
        "image/bmp" => Some("bmp"),
        "image/tiff" => Some("tiff"),
        "image/svg+xml" => Some("svg"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "video/quicktime" => Some("mov"),
        _ => None,
    };
    if let Some(ext) = mapped {
        return Some(ext.to_string());
    }
    let (_, subtype) = ct.split_once('/')?;
    let mut cleaned: String = subtype
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned == "jpeg" {
        cleaned = "jpg".to_string();
    }
    Some(cleaned)
}

static OEMBED_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)link rel="alternate" type="application/json\+oembed"[^>]*title="([^"]*?)(?: - Imgur)?""#,
    )
    .expect("imgur oembed title regex")
});
static OG_IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)property="og:image"[^>]*content="(https://[^<>"]+)""#)
        .expect("imgur og:image regex")
});
static POST_DATA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)window\.postDataJSON="([^"].*?)"</script>"#).expect("imgur postData regex")
});

fn unescape_js_string(raw: &str) -> String {
    let quoted = format!("\"{raw}\"");
    match serde_json::from_str::<String>(&quoted) {
        Ok(decoded) => decoded,
        Err(_) => raw.replace("\\\"", "\""),
    }
}

fn parse_website_page(link: &mut DownloadLink, body: &str, cx: &PluginContext, _now_ms: i64) {
    if let Some(caps) = OEMBED_TITLE_RE.captures(body) {
        if let Some(title) = caps.get(1).and_then(|m| website_title(m.as_str())) {
            set_prop(link, PROP_TITLE, Value::String(title));
        }
    }
    let id = img_id(link);
    let mut direct = None;
    if let Some(id) = &id {
        let marker = format!("i.imgur.com/{id}.gifv").to_ascii_lowercase();
        if body.to_ascii_lowercase().contains(&marker) {
            direct = Some(if user_prefers_mp4(cx) {
                generate_url_mp4(id)
            } else {
                generate_url_gif(id)
            });
        }
    }
    if direct.is_none() {
        direct = OG_IMAGE_RE
            .captures(body)
            .and_then(|caps| caps.get(1))
            .map(|m| strip_url_params(m.as_str()));
    }
    if let Some(url) = direct {
        set_prop(link, PROP_DIRECT_URL, Value::String(url));
    }
    if let Some(caps) = POST_DATA_RE.captures(body) {
        let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let unescaped = unescape_js_string(raw);
        let Ok(json) = serde_json::from_str::<Value>(&unescaped) else {
            return;
        };
        let Some(media) = json.get("media").and_then(Value::as_array) else {
            return;
        };
        if media.len() != 1 {
            return;
        }
        let item = &media[0];
        if let Some(url) = item
            .get("url")
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
        {
            set_prop(link, PROP_DIRECT_URL, Value::String(url.to_string()));
        }
        if let Some(title) = item
            .get("metadata")
            .and_then(|m| m.get("title"))
            .and_then(Value::as_str)
            .filter(|title| !title.is_empty())
        {
            set_prop(link, PROP_TITLE, Value::String(json_title(title)));
        }
        if let Some(size) = item.get("size").and_then(value_as_i64) {
            link.size = Some(size);
        }
        if link.comment.is_none() {
            if let Some(description) = item
                .get("metadata")
                .and_then(|m| m.get("description"))
                .and_then(Value::as_str)
                .filter(|description| !description.is_empty())
            {
                link.comment = Some(description.to_string());
            }
        }
    }
}

enum WebsiteInfo {
    Online,
    Offline,
}

async fn fetch_website(
    cx: &PluginContext,
    link: &mut DownloadLink,
    id: &str,
    now_ms: i64,
) -> Result<WebsiteInfo, PluginError> {
    let mut profile = plugin_profile();
    profile.cookies.store(Cookie::new("over18", "1", HOST));
    let url = Url::parse(&format!("https://{HOST}/{id}"))
        .map_err(|_| PluginError::defect("imgur: invalid website url"))?;
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let cf_mitigated = response
        .header("cf-mitigated")
        .map(|value| value.eq_ignore_ascii_case("challenge"))
        .unwrap_or(false);
    let body = body_text(cx, response).await?;
    if status == 502 || body.contains("Imgur is temporarily over capacity") {
        return Err(
            PluginError::hoster_temp_unavailable("502: 'Imgur over capacity'")
                .with_wait(RETRY_WAIT),
        );
    }
    if status == 429 {
        return Err(
            PluginError::hoster_temp_unavailable("imgur: rate limit reached").with_wait(RETRY_WAIT),
        );
    }
    let lower = body.to_ascii_lowercase();
    let challenge_body = [
        "just a moment",
        "cf-challenge",
        "challenge-platform",
        "window._cf_chl_opt",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    if (status == 403 || status == 503) && (cf_mitigated || challenge_body) {
        return Err(PluginError::temp_unavailable(format!(
            "imgur: blocked by Cloudflare challenge (status {status})"
        ))
        .with_wait(RETRY_WAIT));
    }
    if status == 404 || !lower.contains("oembed.json") {
        return Ok(WebsiteInfo::Offline);
    }
    parse_website_page(link, &body, cx, now_ms);
    Ok(WebsiteInfo::Online)
}

fn api_profile() -> BrowserProfile {
    let mut profile = plugin_profile();
    profile.allow_status(401);
    profile
}

fn profile_with_cookies(cookies: &CookieJar) -> BrowserProfile {
    let mut profile = api_profile();
    profile.cookies = cookies.clone();
    profile
}

struct ApiReply {
    status: u16,
    headers: Vec<(String, String)>,
    json: Value,
}

async fn api_request(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    spec: RequestSpec,
) -> Result<ApiReply, PluginError> {
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let headers = response.headers.clone();
    let body = body_text(cx, response).await?;
    match parse_json("imgur", &body) {
        Ok(json) => Ok(ApiReply {
            status,
            headers,
            json,
        }),
        Err(err) => {
            if status == 502 || status == 503 {
                Err(
                    PluginError::hoster_temp_unavailable("502: 'Imgur over capacity'")
                        .with_wait(RETRY_WAIT),
                )
            } else {
                Err(err)
            }
        }
    }
}

fn header_i64(headers: &[(String, String)], name: &str) -> Option<i64> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| value.trim().parse::<i64>().ok())
}

fn rate_limit_wait(headers: &[(String, String)], now_ms: i64) -> Duration {
    if let Some(reset_ms) =
        header_i64(headers, "x-ratelimit-userreset").map(|secs| secs.saturating_mul(1000))
    {
        if reset_ms > now_ms {
            return Duration::from_millis((reset_ms - now_ms + 10_000) as u64);
        }
    }
    Duration::from_millis(300_000)
}

fn rate_limit_error(
    headers: &[(String, String)],
    now_ms: i64,
    message: &str,
    account_context: bool,
) -> PluginError {
    let err = if account_context {
        PluginError::temp_unavailable(message)
    } else {
        PluginError::hoster_temp_unavailable(message)
    };
    err.with_wait(rate_limit_wait(headers, now_ms))
}

fn api_error_message(json: &Value) -> Option<String> {
    json.get("data")
        .and_then(|data| data.get("error"))
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty())
        .map(str::to_string)
}

fn json_status(json: &Value) -> Option<i64> {
    json.get("status").and_then(value_as_i64)
}

fn success_true(json: &Value) -> bool {
    json.get("success") == Some(&Value::Bool(true))
}

fn check_api_errors(
    status: u16,
    headers: &[(String, String)],
    json: &Value,
    account_context: bool,
    now_ms: i64,
) -> Result<(), PluginError> {
    if success_true(json) {
        return Ok(());
    }
    let message =
        api_error_message(json).unwrap_or_else(|| "API user request limit reached".to_string());
    if status == 429 || json_status(json) == Some(429) {
        return Err(rate_limit_error(headers, now_ms, &message, account_context));
    }
    let error_text = api_error_message(json).unwrap_or_default();
    if error_text.to_ascii_lowercase().contains("over capacity") {
        return Err(
            PluginError::hoster_temp_unavailable("502: 'Imgur over capacity'")
                .with_wait(RETRY_WAIT),
        );
    }
    if account_context {
        Err(PluginError::temp_unavailable(error_text).with_wait(RETRY_WAIT))
    } else {
        Err(PluginError::temp_unavailable(error_text))
    }
}

fn api_auth_header(
    cx: &PluginContext,
    account: Option<&AccountHandle>,
    use_anon: bool,
) -> Result<String, PluginError> {
    if use_anon || account.is_none() {
        let (client_id, _) = configured_credentials(cx)
            .ok_or_else(|| PluginError::defect("imgur: missing client id"))?;
        return Ok(format!("Client-ID {client_id}"));
    }
    let account = account.expect("account presence checked above");
    let token = account
        .properties
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| PluginError::account_invalid("imgur: account has no access token"))?;
    Ok(format!("Bearer {token}"))
}

struct ApiImage {
    direct_url: String,
    size: Option<i64>,
}

async fn api_image(
    cx: &PluginContext,
    link: &mut DownloadLink,
    id: &str,
    auth: &str,
    account_context: bool,
    now_ms: i64,
) -> Result<Option<ApiImage>, PluginError> {
    let mut profile = api_profile();
    let url = Url::parse(&format!("{API_BASE_VERSION}/image/{id}"))
        .map_err(|_| PluginError::defect("imgur: invalid api image url"))?;
    let spec = RequestSpec::get(url)
        .header("Authorization", auth)
        .header("Accept", "*/*");
    let reply = api_request(cx, &mut profile, spec).await?;
    if reply.status == 429 || json_status(&reply.json) == Some(429) {
        let message = api_error_message(&reply.json)
            .unwrap_or_else(|| "API user request limit reached".to_string());
        return Err(rate_limit_error(
            &reply.headers,
            now_ms,
            &message,
            account_context,
        ));
    }
    if reply.status == 404
        || reply
            .json
            .to_string()
            .contains("Unable to find an image with the id")
    {
        return Ok(None);
    }
    check_api_errors(
        reply.status,
        &reply.headers,
        &reply.json,
        account_context,
        now_ms,
    )?;
    let data = reply
        .json
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("imgur: api image data missing"))?;
    let title = data.get("title").and_then(Value::as_str).unwrap_or("");
    let description = data
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let size_normal = data.get("size").and_then(value_as_i64).unwrap_or(-1);
    let size_mp4 = data.get("mp4_size").and_then(value_as_i64).unwrap_or(0);
    let mp4 = data.get("mp4").and_then(Value::as_str).unwrap_or("");
    let link_url = data.get("link").and_then(Value::as_str).unwrap_or("");
    let (direct, chosen_size) = if !mp4.is_empty() && user_prefers_mp4(cx) && size_mp4 > 0 {
        (mp4.to_string(), Some(size_mp4))
    } else {
        (
            link_url.to_string(),
            (size_normal > 0).then_some(size_normal),
        )
    };
    if direct.is_empty() {
        return Err(PluginError::defect("imgur: api image has no download url"));
    }
    set_prop(link, PROP_DIRECT_URL, Value::String(direct.clone()));
    if !title.is_empty() {
        let cleaned = json_title(title);
        if !cleaned.is_empty() {
            set_prop(link, PROP_TITLE, Value::String(cleaned));
        }
    }
    if !description.is_empty() && link.comment.is_none() {
        link.comment = Some(description.to_string());
    }
    Ok(Some(ApiImage {
        direct_url: direct,
        size: chosen_size,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveOutcome {
    Online,
    Offline,
}

enum HeadResult {
    Online,
    Offline,
}

enum ConnectionOutcome {
    Ok,
    Offline,
}

fn looks_like_downloadable(response: &Response) -> bool {
    if response.status != 200 && response.status != 206 {
        return false;
    }
    if let Some(disposition) = response.header("content-disposition") {
        let lower = disposition.trim_start().to_ascii_lowercase();
        if lower.starts_with("inline") {
            let html_name = response.content_disposition_filename().is_some_and(|name| {
                let name = name.to_ascii_lowercase();
                name.ends_with(".html") || name.ends_with(".htm")
            });
            let html_type = response
                .header("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("html"));
            if html_name || html_type {
                return false;
            }
        }
        return true;
    }
    if response.content_length() == Some(0) {
        return false;
    }
    if let Some(ct) = response.header("content-type").map(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) {
        if ct == "application/vnd.apple.mpegurl" || ct == "application/x-mpegurl" {
            return false;
        }
        if ct.starts_with("image/")
            || ct.starts_with("audio/")
            || ct.starts_with("video/")
            || ct == "application/octet-stream"
            || ct == "binary/octet-stream"
        {
            return true;
        }
        if ct.contains("html")
            || ct.contains("json")
            || ct.contains("xml")
            || ct.starts_with("text/")
        {
            return false;
        }
        return response.content_length().unwrap_or(0) > 0;
    }
    let Some(length) = response.content_length().filter(|length| *length > 0) else {
        return false;
    };
    let strong_etag = response.header("etag").is_some_and(|etag| {
        let etag = etag.trim();
        !etag.is_empty() && !etag.starts_with("W/") && !etag.starts_with("w/")
    });
    length > TWO_MIB || response.accepts_ranges() || strong_etag
}

fn check_connection(
    response: Response,
    link: &mut DownloadLink,
    id: &str,
    cx: &PluginContext,
    now_ms: i64,
) -> Result<ConnectionOutcome, PluginError> {
    if response.status == 502 {
        return Err(
            PluginError::hoster_temp_unavailable("502: 'Imgur over capacity'")
                .with_wait(RETRY_WAIT),
        );
    }
    if response.status == 429 {
        return Err(
            PluginError::hoster_temp_unavailable("imgur: rate limit reached").with_wait(RETRY_WAIT),
        );
    }
    if response.status == 404 || response.url.as_str().contains("/removed.png") {
        return Ok(ConnectionOutcome::Offline);
    }
    if !looks_like_downloadable(&response) {
        if response.status == 400 {
            return Err(
                PluginError::temp_unavailable("Unknown server error 400").with_wait(LONG_WAIT)
            );
        }
        if (200..=299).contains(&response.status) {
            return Ok(ConnectionOutcome::Offline);
        }
        return Err(PluginError::temp_unavailable(format!(
            "Unknown server error {}",
            response.status
        ))
        .with_wait(LONG_WAIT));
    }
    if response.content_length() == Some(0) {
        return Ok(ConnectionOutcome::Offline);
    }
    let size = response
        .content_range()
        .and_then(|range| range.total)
        .or_else(|| response.content_length());
    if let Some(size) = size.filter(|size| *size > 0) {
        link.size = Some(size as i64);
    }
    let mut fallback = None;
    if let Some(disposition_name) = response.content_disposition_filename() {
        let cleaned = disposition_name
            .replace(" - Imgur", "")
            .replace("- Imgur", "")
            .trim()
            .to_string();
        if let Some(ext) = extension_from_filename(&cleaned) {
            set_prop(link, PROP_FILETYPE, Value::String(ext));
        }
        fallback = Some(cleaned);
    } else if let Some(ext) = response.header("content-type").and_then(mime_extension) {
        fallback = Some(format!("{id}.{ext}"));
        set_prop(link, PROP_FILETYPE, Value::String(ext));
    }
    let final_name = get_formatted_filename(cx, link, now_ms)
        .or(fallback)
        .or_else(|| (!link.name.is_empty()).then(|| link.name.clone()));
    if let Some(name) = final_name {
        link.name = name.clone();
        link.final_filename = Some(name);
    }
    Ok(ConnectionOutcome::Ok)
}

async fn head_and_check(
    cx: &PluginContext,
    link: &mut DownloadLink,
    id: &str,
    dllink: String,
    now_ms: i64,
) -> Result<HeadResult, PluginError> {
    let mut profile = plugin_profile();
    let parse =
        |raw: &str| Url::parse(raw).map_err(|_| PluginError::defect("imgur: invalid direct url"));
    let mut current = dllink;
    let mut response = send(cx, &mut profile, RequestSpec::head(parse(&current)?)).await?;
    if !looks_like_downloadable(&response) {
        let final_url = response.url.as_str().to_ascii_lowercase();
        if final_url.ends_with(".mp4") {
            set_prop(link, PROP_TS_MP4_FAILED, json!(now_ms));
            current = generate_url_gif(id);
            response = send(cx, &mut profile, RequestSpec::head(parse(&current)?)).await?;
        } else if final_url.ends_with(".gifv") {
            set_prop(link, PROP_TS_GIFV_FAILED, json!(now_ms));
            current = generate_url_mp4(id);
            response = send(cx, &mut profile, RequestSpec::head(parse(&current)?)).await?;
        }
    }
    match check_connection(response, link, id, cx, now_ms)? {
        ConnectionOutcome::Ok => Ok(HeadResult::Online),
        ConnectionOutcome::Offline => Ok(HeadResult::Offline),
    }
}

async fn resolve_link(
    cx: &PluginContext,
    link: &mut DownloadLink,
    account: Option<&AccountHandle>,
) -> Result<ResolveOutcome, PluginError> {
    let now = cx.clock.now_ms();
    let Some(id) = img_id(link) else {
        link.availability = Availability::Offline;
        return Ok(ResolveOutcome::Offline);
    };
    let stored = get_stored_directurl(cx, link, now);
    let lacking = link.size.unwrap_or(0) <= 0
        || link.final_filename.is_none()
        || get_filetype(cx, link, now).is_none();
    let dllink;
    let mut enforce_head = false;
    if lacking || stored.is_none() {
        let mut fetched = None;
        if can_use_api(cx) {
            let use_anon = config_bool(cx, SETTING_USE_API_ANON, false);
            let auth = api_auth_header(cx, account, use_anon)?;
            let account_context = account.is_some() && !use_anon;
            if let Some(image) = api_image(cx, link, &id, &auth, account_context, now).await? {
                if let Some(size) = image.size.filter(|size| *size > 0) {
                    link.size = Some(size);
                }
                fetched = Some(image.direct_url);
            }
        } else {
            match fetch_website(cx, link, &id, now).await? {
                WebsiteInfo::Online => {
                    fetched = get_stored_directurl(cx, link, now);
                    if fetched.is_none() {
                        return Err(PluginError::defect("imgur: missing direct url"));
                    }
                }
                WebsiteInfo::Offline => {}
            }
        }
        match fetched {
            Some(url) => dllink = url,
            None => {
                let allow_double_check = config_bool(cx, SETTING_DOUBLE_OFFLINE_CHECK, true);
                if stored.is_some() && allow_double_check {
                    dllink = stored.clone().expect("stored direct url checked");
                    enforce_head = true;
                } else {
                    link.availability = Availability::Offline;
                    return Ok(ResolveOutcome::Offline);
                }
            }
        }
    } else {
        dllink = stored.clone().expect("stored direct url checked");
    }
    if let Some(name) = get_formatted_filename(cx, link, now) {
        link.name = name.clone();
        link.final_filename = Some(name);
    }
    if dllink.is_empty() {
        return Err(PluginError::defect("imgur: missing direct url"));
    }
    if stored.is_some() && stored.as_deref() != Some(dllink.as_str()) && link.bytes_loaded > 0 {
        link.bytes_loaded = 0;
        link.chunks_progress.clear();
        link.verified_size = None;
    }
    if enforce_head || link.size.is_none() {
        match head_and_check(cx, link, &id, dllink, now).await? {
            HeadResult::Online => {}
            HeadResult::Offline => {
                link.availability = Availability::Offline;
                return Ok(ResolveOutcome::Offline);
            }
        }
    }
    link.availability = Availability::Online;
    Ok(ResolveOutcome::Online)
}

fn password_hash(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn password_query_params(raw: &str) -> Vec<(String, String)> {
    if let Ok(url) = Url::parse(raw) {
        return url.query_pairs().into_owned().collect();
    }
    url::form_urlencoded::parse(raw.trim_start_matches('?').as_bytes())
        .into_owned()
        .collect()
}

fn query_param(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

fn api_account_url(username: &str) -> Result<Url, PluginError> {
    let mut url =
        Url::parse(API_BASE_VERSION).map_err(|_| PluginError::defect("imgur: invalid api url"))?;
    url.path_segments_mut()
        .map_err(|_| PluginError::defect("imgur: invalid api url"))?
        .pop_if_empty()
        .push("account")
        .push(username);
    Ok(url)
}

fn account_data_valid(reply: &ApiReply) -> bool {
    success_true(&reply.json)
        && reply
            .json
            .get("data")
            .and_then(Value::as_object)
            .and_then(|data| data.get("id"))
            .is_some_and(|id| !id.is_null())
}

struct AccountContext {
    properties: BTreeMap<String, Value>,
    cookies: CookieJar,
}

fn json_token(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
}

async fn login_api(
    cx: &PluginContext,
    login: &AccountLogin,
) -> Result<(AccountContext, ApiReply), PluginError> {
    if !config_bool(cx, SETTING_USE_API, false) {
        return Err(PluginError::account_invalid(
            "API usage is disabled. Enable API usage in settings to be able to use this account.",
        ));
    }
    let (client_id, client_secret) = configured_credentials(cx).ok_or_else(|| {
        PluginError::account_invalid(
            "Can't add account because custom API credentials need to be added in plugin settings first!",
        )
    })?;
    let original = login.password.expose_secret().to_string();
    let raw = if original.contains('?') {
        original.clone()
    } else {
        original.replace("/#", "/?")
    };
    let params = password_query_params(&raw);
    let auth_access_token = query_param(&params, "access_token");
    let auth_expires_in = query_param(&params, "expires_in");
    let auth_refresh_token = query_param(&params, "refresh_token");
    let auth_username = query_param(&params, "account_username");
    if auth_access_token.is_none()
        || auth_expires_in.is_none()
        || auth_refresh_token.is_none()
        || auth_username.is_none()
    {
        if raw.contains("error=") {
            return Err(PluginError::account_invalid("imgur: authorization failed"));
        }
        return Err(PluginError::account_invalid(
            "Try again and enter your authorization URL in the password field.\r\nDo NOT enter your password into the password field!",
        ));
    }
    let auth_username = auth_username.expect("account_username validated");
    let auth_access_token = auth_access_token.expect("access_token validated");
    let auth_refresh_token = auth_refresh_token.expect("refresh_token validated");
    let auth_expires_in = auth_expires_in.expect("expires_in validated");
    let now = cx.clock.now_ms();
    let hash = password_hash(&raw);
    let mut properties = login.account.properties.clone();
    let same_pw = properties
        .get("initial_password_hash")
        .and_then(Value::as_str)
        .is_some_and(|stored| stored == hash);
    let stored_access = properties
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty());
    let stored_refresh = properties
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty());
    let (active_access_token, active_refresh_token, active_valid_until, token_first_use) =
        if same_pw && stored_access.is_some() && stored_refresh.is_some() {
            (
                stored_access.unwrap().to_string(),
                stored_refresh.unwrap().to_string(),
                properties.get("token_valid_until").and_then(value_as_i64),
                properties
                    .get("token_first_use_timestamp")
                    .and_then(value_as_i64)
                    .unwrap_or(now),
            )
        } else {
            (
                auth_access_token.clone(),
                auth_refresh_token.clone(),
                auth_expires_in.parse::<i64>().ok(),
                now,
            )
        };
    properties.insert(
        "access_token".to_string(),
        Value::String(active_access_token.clone()),
    );
    properties.insert(
        "refresh_token".to_string(),
        Value::String(active_refresh_token.clone()),
    );
    if let Some(valid_until) = active_valid_until {
        properties.insert("token_valid_until".to_string(), json!(valid_until));
    }
    properties.insert(
        "token_first_use_timestamp".to_string(),
        json!(token_first_use),
    );
    properties.insert(
        "api_username".to_string(),
        Value::String(auth_username.clone()),
    );
    properties.insert("initial_password_hash".to_string(), Value::String(hash));

    let mut profile = profile_with_cookies(&login.cookies);
    let account_url = api_account_url(&auth_username)?;
    let spec = RequestSpec::get(account_url.clone())
        .header("Authorization", format!("Bearer {active_access_token}"))
        .header("Accept", "*/*");
    let first = api_request(cx, &mut profile, spec).await?;
    if first.status != 429 && account_data_valid(&first) {
        return Ok((
            AccountContext {
                properties,
                cookies: profile.cookies,
            },
            first,
        ));
    }
    if first.status == 429 || json_status(&first.json) == Some(429) {
        let message = api_error_message(&first.json)
            .unwrap_or_else(|| "API user request limit reached".to_string());
        return Err(rate_limit_error(&first.headers, now, &message, true));
    }
    if active_refresh_token.trim().is_empty() {
        return Err(PluginError::account_invalid("imgur: invalid refresh token"));
    }
    let token_url = Url::parse(&format!("{API_BASE}/oauth2/token"))
        .map_err(|_| PluginError::defect("imgur: invalid token url"))?;
    let form = encode_form(&[
        ("refresh_token".to_string(), active_refresh_token),
        ("client_id".to_string(), client_id),
        ("client_secret".to_string(), client_secret),
        ("grant_type".to_string(), "refresh_token".to_string()),
    ]);
    let token_spec = RequestSpec::post(token_url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form);
    let token_reply = api_request(cx, &mut profile, token_spec).await?;
    let token_json_status = json_status(&token_reply.json);
    if token_reply.status == 429 || token_json_status == Some(429) {
        let message = api_error_message(&token_reply.json)
            .unwrap_or_else(|| "API user request limit reached".to_string());
        return Err(rate_limit_error(&token_reply.headers, now, &message, true));
    }
    let client_failure = matches!(token_reply.status, 400 | 401 | 403)
        || (!success_true(&token_reply.json)
            && matches!(token_json_status, Some(400) | Some(401) | Some(403)));
    if client_failure {
        return Err(PluginError::account_invalid("imgur: invalid refresh token"));
    }
    if !(200..=299).contains(&token_reply.status) || !success_true(&token_reply.json) {
        return Err(
            PluginError::temp_unavailable("imgur: token refresh failed").with_wait(RETRY_WAIT)
        );
    }
    let new_access = json_token(&token_reply.json, "access_token")
        .ok_or_else(|| PluginError::account_invalid("imgur: invalid refresh token"))?;
    let new_refresh = json_token(&token_reply.json, "refresh_token")
        .ok_or_else(|| PluginError::account_invalid("imgur: invalid refresh token"))?;
    let new_valid_until = token_reply.json.get("expires_in").and_then(value_as_i64);
    properties.insert(
        "access_token".to_string(),
        Value::String(new_access.clone()),
    );
    properties.insert("refresh_token".to_string(), Value::String(new_refresh));
    if let Some(valid_until) = new_valid_until {
        properties.insert("token_valid_until".to_string(), json!(valid_until));
    }
    properties.insert("token_first_use_timestamp".to_string(), json!(now));
    let second_spec = RequestSpec::get(account_url)
        .header("Authorization", format!("Bearer {new_access}"))
        .header("Accept", "*/*");
    let second = api_request(cx, &mut profile, second_spec).await?;
    if second.status != 429 && account_data_valid(&second) {
        return Ok((
            AccountContext {
                properties,
                cookies: profile.cookies,
            },
            second,
        ));
    }
    if second.status == 429 || json_status(&second.json) == Some(429) {
        let message = api_error_message(&second.json)
            .unwrap_or_else(|| "API user request limit reached".to_string());
        return Err(rate_limit_error(&second.headers, now, &message, true));
    }
    let message = api_error_message(&second.json)
        .unwrap_or_else(|| "imgur: account check failed".to_string());
    Err(PluginError::temp_unavailable(message).with_wait(RETRY_WAIT))
}

#[async_trait]
impl HostPlugin for ImgurComHoster {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::PREMIUM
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
        match resolve_link(cx, link, None).await? {
            ResolveOutcome::Online => {
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            ResolveOutcome::Offline => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
        }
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
        let now = cx.clock.now_ms();
        let (context, reply) = login_api(cx, &login).await?;
        let data = reply
            .json
            .get("data")
            .and_then(Value::as_object)
            .ok_or_else(|| PluginError::defect("imgur: account data missing"))?;
        let (account_type, valid_until) = match data.get("pro_expiration") {
            Some(value) if value.is_number() => match value_as_i64(value) {
                Some(seconds) => (AccountType::Premium, Some(seconds.saturating_mul(1000))),
                None => (AccountType::Free, None),
            },
            _ => (AccountType::Free, None),
        };
        let client_limit = header_i64(&reply.headers, "x-ratelimit-clientlimit");
        let client_remaining = header_i64(&reply.headers, "x-ratelimit-clientremaining");
        let user_limit = header_i64(&reply.headers, "x-ratelimit-userlimit");
        let user_remaining = header_i64(&reply.headers, "x-ratelimit-userremaining");
        if let Some(remaining) = user_remaining {
            if remaining <= 0 {
                return Err(rate_limit_error(
                    &reply.headers,
                    now,
                    "API user request limit reached",
                    true,
                ));
            }
        }
        let mut status = if account_type == AccountType::Premium {
            "Premium".to_string()
        } else {
            "Free".to_string()
        };
        if let (Some(cl), Some(cr), Some(ul), Some(ur)) =
            (client_limit, client_remaining, user_limit, user_remaining)
        {
            status.push_str(&format!(
                " | API req left user: {ur}/{ul} | client: {cr}/{cl}"
            ));
        }
        let mut traffic_left = None;
        let mut traffic_max = None;
        if config_bool(cx, SETTING_DEBUG_TRAFFIC, false) {
            let pair = if config_bool(cx, SETTING_USE_API_ANON, false) {
                (client_limit, client_remaining)
            } else {
                (user_limit, user_remaining)
            };
            if let (Some(total), Some(remaining)) = pair {
                traffic_max = Some(total.saturating_mul(1024));
                traffic_left = Some(remaining.saturating_mul(1024));
            }
        }
        let info = AccountInfo {
            hoster: HOST.to_string(),
            account_type,
            valid: true,
            status_string: Some(status),
            traffic_left,
            traffic_max,
            valid_until,
            concurrent_use_possible: true,
            ..Default::default()
        };
        Ok(AccountLoginResult {
            info,
            cookies: Some(context.cookies),
            properties: context.properties,
        })
    }
}

async fn handle_download(
    link: &mut DownloadLink,
    account: Option<&AccountHandle>,
    cx: &PluginContext,
) -> Result<DownloadableSpec, PluginError> {
    if resolve_link(cx, link, account).await? == ResolveOutcome::Offline {
        return Err(PluginError::offline("imgur: file offline"));
    }
    let now = cx.clock.now_ms();
    let direct_url = get_stored_directurl(cx, link, now)
        .ok_or_else(|| PluginError::defect("imgur: missing direct url"))?;
    Ok(DownloadableSpec {
        url: direct_url,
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use rd_core::{AccountId, AccountType, LinkId, PackageId};
    use rd_http::Method;
    use rd_plugin_api::testkit::{
        assert_manifest_valid, assert_matcher_table, FixtureResponse, MockPluginContext,
        PluginTestHarness, TEST_EPOCH_MS,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    fn new_link(url: &str) -> DownloadLink {
        DownloadLink::new(
            LinkId(1),
            PackageId(1),
            url,
            PluginId::hoster(HOST),
            TEST_EPOCH_MS,
        )
    }

    fn api_mock(env: PluginEnvironment) -> MockPluginContext {
        MockPluginContext::new(PluginId::hoster(HOST))
            .env(env)
            .with_config_value("SETTING_USE_API_2020_10_07", json!(true))
            .with_config_value("CLIENT_ID", json!("cid"))
            .with_config_value("CLIENT_SECRET", json!("csecret"))
    }

    fn page_with(title: &str, extra: &str) -> String {
        format!(
            r#"<html><head><link rel="alternate" type="application/json+oembed" title="{title}"><meta property="og:image" content="https://i.imgur.com/abc1234.jpg?fb"></head><body>oembed.json{extra}</body></html>"#
        )
    }

    fn gifv_page(title: &str, extra: &str) -> String {
        format!(
            r#"<html><head><link rel="alternate" type="application/json+oembed" title="{title}"></head><body>i.imgur.com/abc1234.gifv oembed.json{extra}</body></html>"#
        )
    }

    fn account_login(username: &str, password: &str) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), HOST, username, AccountType::Free),
            password: password.into(),
            cookies: CookieJar::new(),
        }
    }

    fn account_login_with_properties(
        username: &str,
        password: &str,
        properties: BTreeMap<String, Value>,
    ) -> AccountLogin {
        let mut account = AccountHandle::new(AccountId(1), HOST, username, AccountType::Free);
        account.properties = properties;
        AccountLogin {
            account,
            password: password.into(),
            cookies: CookieJar::new(),
        }
    }

    #[test]
    fn manifest_registers_and_matches_legacy_urls() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        assert_eq!(validated.id, PluginId::hoster("imgur.com"));
        assert_eq!(manifest.name, "ImgurComHoster");
        assert_eq!(
            manifest.hosts,
            vec![HOST.to_string(), "www.imgur.com".to_string()]
        );
        assert_eq!(manifest.features, PluginFeatures::PREMIUM);
        let schema = validated.config_schema.as_ref().expect("config schema");
        let defaults = schema.defaults();
        assert_eq!(defaults.get("SETTING_MP4_2021_05"), Some(&json!(true)));
        assert_eq!(
            defaults.get("SETTING_USE_API_2020_10_07"),
            Some(&json!(false))
        );
        assert_eq!(
            defaults.get("SETTING_CUSTOM_FILENAME"),
            Some(&json!("*username* - *title*_*orderid*_*imgid**ext*"))
        );
        let registry = crate::registry();
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("imgur.com"))
            .is_some());
        assert_matcher_table(
            &registry,
            &[
                ("https://imgur.com/download/abc1234", "hoster:imgur.com"),
                ("http://www.imgur.com/download/abc12", "hoster:imgur.com"),
            ],
        );
        for raw in [
            "https://imgur.com/download/abc123",
            "https://i.imgur.com/abc1234.jpg",
            "https://imgur.com/abc1234",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should not match {raw}"
            );
        }
    }

    #[tokio::test]
    async fn check_link_website_parses_og_image_head_and_filename() {
        let plugin = ImgurComHoster::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(&page_with("My Picture - Imgur", "")),
        );
        harness.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.jpg",
            FixtureResponse::ok()
                .header("Content-Type", "image/jpeg")
                .header("Content-Length", "4096")
                .header(
                    "Content-Disposition",
                    r#"attachment; filename="abc1234.jpg""#,
                ),
        );
        let mut link = harness.link("https://imgur.com/download/abc1234");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("link check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.size, Some(4096));
        assert_eq!(link.name, "My Picture_-_abc1234.jpg");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("My Picture_-_abc1234.jpg")
        );
        assert_eq!(
            link.properties.get("directlink").and_then(Value::as_str),
            Some("https://i.imgur.com/abc1234.jpg")
        );
        assert_eq!(
            link.properties.get("directtitle").and_then(Value::as_str),
            Some("My Picture")
        );
        assert_eq!(
            link.properties.get("filetype").and_then(Value::as_str),
            Some("jpg")
        );
        let recorded = harness.recorded();
        let head = recorded
            .iter()
            .find(|request| request.method == Method::Head)
            .expect("head request");
        assert_eq!(head.url.as_str(), "https://i.imgur.com/abc1234.jpg");
        assert_eq!(head.url.query(), None);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_gifv_prefers_mp4_and_config_can_force_gif() {
        let plugin = ImgurComHoster::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(&gifv_page("My GIF - Imgur", "")),
        );
        harness.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.mp4",
            FixtureResponse::ok()
                .header("Content-Type", "video/mp4")
                .header("Content-Length", "1000"),
        );
        let mut link = harness.link("https://imgur.com/download/abc1234");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("link check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            link.properties.get("directlink").and_then(Value::as_str),
            Some("https://i.imgur.com/abc1234.mp4")
        );
        assert_eq!(
            link.properties.get("filetype").and_then(Value::as_str),
            Some("mp4")
        );
        harness.assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST))
            .env(PluginEnvironment::LinkCheck)
            .with_config_value("SETTING_MP4_2021_05", json!(false));
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(&gifv_page("My GIF - Imgur", "")),
        );
        mock.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.gif",
            FixtureResponse::ok()
                .header("Content-Type", "image/gif")
                .header("Content-Length", "1000"),
        );
        let mut gif_link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut gif_link, None, &mock.context())
            .await
            .expect("link check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            gif_link
                .properties
                .get("directlink")
                .and_then(Value::as_str),
            Some("https://i.imgur.com/abc1234.gif")
        );
        assert_eq!(
            gif_link.properties.get("filetype").and_then(Value::as_str),
            Some("gif")
        );
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_post_data_json_overrides_metadata_without_head() {
        let plugin = ImgurComHoster::new();
        let page = r#"<html><head><link rel="alternate" type="application/json+oembed" title="Fallback Title - Imgur"><meta property="og:image" content="https://i.imgur.com/abc1234.jpg?fb"></head><body>oembed.json<script>window.postDataJSON="{\"media\":[{\"url\":\"https://i.imgur.com/abc1234.png\",\"size\":777,\"metadata\":{\"title\":\"Better &amp; Title\",\"description\":\"Desc\"}}]}"</script></body></html>"#;
        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(page),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("link check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            link.properties.get("directlink").and_then(Value::as_str),
            Some("https://i.imgur.com/abc1234.png")
        );
        assert_eq!(
            link.properties.get("directtitle").and_then(Value::as_str),
            Some("Better & Title")
        );
        assert_eq!(link.size, Some(777));
        assert_eq!(link.comment.as_deref(), Some("Desc"));
        assert_eq!(link.name, "Better & Title_-_abc1234.png");
        assert_eq!(mock.mock_http().request_count(), 1);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_offline_and_transient_statuses() {
        let plugin = ImgurComHoster::new();
        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::new(404),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("404 is offline");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text("<html>no embed here</html>"),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("missing oembed is offline");
        assert_eq!(availability, Availability::Offline);
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::new(502).text("bad gateway"),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let err = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect_err("502 is temporary");
        assert_eq!(err.kind, PluginErrorKind::HosterTempUnavailable);
        assert_eq!(err.wait, Some(Duration::from_secs(300)));
        assert!(err.message.contains("502"));
        assert!(err.message.contains("over capacity"));
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::new(429).text(
                r#"{"data":{"error":"Imgur is temporarily over capacity. Please try again later."},"success":false}"#,
            ),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let err = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect_err("429 is temporary");
        assert_eq!(err.kind, PluginErrorKind::HosterTempUnavailable);
        assert_eq!(err.wait, Some(Duration::from_secs(300)));
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::new(403)
                .header("cf-mitigated", "challenge")
                .text("<html>oembed.json</html>"),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let err = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect_err("challenge is temporary");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        assert_eq!(err.wait, Some(Duration::from_secs(300)));
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(&page_with("Offline - Imgur", "")),
        );
        mock.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.jpg",
            FixtureResponse::new(404),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("head 404 is offline");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_spec_and_broken_mp4_falls_back_to_gif() {
        let plugin = ImgurComHoster::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::ok().text(&gifv_page("Clip - Imgur", "")),
        );
        harness.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.mp4",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>broken</html>"),
        );
        harness.expect(
            Method::Head,
            "https://i.imgur.com/abc1234.gif",
            FixtureResponse::ok()
                .header("Content-Type", "image/gif")
                .header("Content-Length", "222"),
        );
        let mut link = harness.link("https://imgur.com/download/abc1234");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle free");
        assert_eq!(spec.url, "https://i.imgur.com/abc1234.gif");
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(spec.size, Some(222));
        assert!(spec
            .filename
            .as_deref()
            .is_some_and(|name| name.ends_with(".gif")));
        assert!(prop_i64(&link, PROP_TS_MP4_FAILED).is_some());
        harness.assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::Download);
        mock.expect(
            Method::Get,
            "https://imgur.com/abc1234",
            FixtureResponse::new(404),
        );
        let mut offline_link = new_link("https://imgur.com/download/abc1234");
        let err = plugin
            .handle_free(&mut offline_link, &mock.context())
            .await
            .expect_err("offline handle");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Offline | PluginErrorKind::FileNotFound
        ));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn api_mode_linkcheck_uses_client_id_and_selects_mp4() {
        let plugin = ImgurComHoster::new();
        let api_json = r#"{"success":true,"status":200,"data":{"title":"Clip &amp; Fun","description":"ApiDesc","size":500,"mp4_size":900,"mp4":"https://i.imgur.com/abc1234.mp4","link":"https://i.imgur.com/abc1234.gifv"}}"#;
        let mock = api_mock(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/image/abc1234",
            FixtureResponse::ok().text(api_json),
        );
        let cx = mock.context();
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &cx)
            .await
            .expect("api link check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            mock.mock_http().recorded()[0].header("authorization"),
            Some("Client-ID cid")
        );
        assert_eq!(link.size, Some(900));
        assert_eq!(
            link.properties.get("directlink").and_then(Value::as_str),
            Some("https://i.imgur.com/abc1234.mp4")
        );
        assert_eq!(
            link.properties.get("directtitle").and_then(Value::as_str),
            Some("Clip & Fun")
        );
        assert_eq!(link.comment.as_deref(), Some("ApiDesc"));
        assert_eq!(
            get_filetype(&cx, &link, TEST_EPOCH_MS).as_deref(),
            Some("mp4")
        );
        assert_eq!(link.name, "Clip & Fun_-_abc1234.mp4");
        assert_eq!(mock.mock_http().request_count(), 1);
        mock.mock_http().assert_all_consumed();

        let mock = api_mock(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/image/abc1234",
            FixtureResponse::new(404).text(
                r#"{"success":false,"status":404,"data":{"error":"Unable to find an image with the id abc1234"}}"#,
            ),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let availability = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect("api 404");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        mock.mock_http().assert_all_consumed();

        let mock = api_mock(PluginEnvironment::LinkCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/image/abc1234",
            FixtureResponse::new(429)
                .header("X-RateLimit-UserReset", "1700000300")
                .text(
                    r#"{"success":false,"status":429,"data":{"error":"User request limit exceeded"}}"#,
                ),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let err = plugin
            .check_link(&mut link, None, &mock.context())
            .await
            .expect_err("api 429");
        assert_eq!(err.kind, PluginErrorKind::HosterTempUnavailable);
        assert_eq!(err.wait, Some(Duration::from_millis(310_000)));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_premium_api_uses_account_bearer_or_anonymous_client_id() {
        let plugin = ImgurComHoster::new();
        let image_json = r#"{"success":true,"status":200,"data":{"title":"","description":"","size":500,"mp4_size":0,"mp4":"","link":"https://i.imgur.com/abc1234.jpg"}}"#;
        let mut account = AccountHandle::new(AccountId(1), HOST, "tester", AccountType::Free);
        account
            .properties
            .insert("access_token".to_string(), json!("tok"));

        let mock = api_mock(PluginEnvironment::Download);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/image/abc1234",
            FixtureResponse::ok().text(image_json),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let spec = plugin
            .handle_premium(&mut link, &account, &mock.context())
            .await
            .expect("premium handle");
        assert_eq!(spec.url, "https://i.imgur.com/abc1234.jpg");
        assert_eq!(
            mock.mock_http().recorded()[0].header("authorization"),
            Some("Bearer tok")
        );
        mock.mock_http().assert_all_consumed();

        let mock = api_mock(PluginEnvironment::Download)
            .with_config_value("SETTING_USE_API_IN_ANONYMOUS_MODE_2020_10_09", json!(true));
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/image/abc1234",
            FixtureResponse::ok().text(image_json),
        );
        let mut link = new_link("https://imgur.com/download/abc1234");
        let spec = plugin
            .handle_premium(&mut link, &account, &mock.context())
            .await
            .expect("anonymous api handle");
        assert_eq!(spec.url, "https://i.imgur.com/abc1234.jpg");
        assert_eq!(
            mock.mock_http().recorded()[0].header("authorization"),
            Some("Client-ID cid")
        );
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn account_login_validates_config_and_authorization_url() {
        let plugin = ImgurComHoster::new();

        let mock =
            MockPluginContext::new(PluginId::hoster(HOST)).env(PluginEnvironment::AccountCheck);
        let err = plugin
            .fetch_account_info(account_login("user", "secret"), &mock.context())
            .await
            .expect_err("api disabled");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert!(err.message.contains("API usage is disabled"));
        assert!(mock.mock_http().recorded().is_empty());
        mock.mock_http().assert_all_consumed();

        let mock = MockPluginContext::new(PluginId::hoster(HOST))
            .env(PluginEnvironment::AccountCheck)
            .with_config_value("SETTING_USE_API_2020_10_07", json!(true));
        let err = plugin
            .fetch_account_info(account_login("user", "secret"), &mock.context())
            .await
            .expect_err("default credentials");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert!(err.message.contains("custom API credentials"));
        assert!(mock.mock_http().recorded().is_empty());
        mock.mock_http().assert_all_consumed();

        let mock = api_mock(PluginEnvironment::AccountCheck);
        let err = plugin
            .fetch_account_info(account_login("user", "secret"), &mock.context())
            .await
            .expect_err("plain password");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert!(err
            .message
            .contains("authorization URL in the password field"));
        assert!(mock.mock_http().recorded().is_empty());
        mock.mock_http().assert_all_consumed();

        let mock = api_mock(PluginEnvironment::AccountCheck);
        let err = plugin
            .fetch_account_info(
                account_login("user", "https://jdownloader.org/#error=access_denied"),
                &mock.context(),
            )
            .await
            .expect_err("authorization error");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert!(mock.mock_http().recorded().is_empty());
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn account_login_full_oauth_returns_premium_and_rate_limit_status() {
        let plugin = ImgurComHoster::new();
        let mock = api_mock(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/account/realuser",
            FixtureResponse::ok()
                .header("X-RateLimit-UserLimit", "100")
                .header("X-RateLimit-UserRemaining", "80")
                .header("X-RateLimit-ClientLimit", "500")
                .header("X-RateLimit-ClientRemaining", "400")
                .text(
                    r#"{"success":true,"status":200,"data":{"id":"realuser","pro_expiration":1893456000}}"#,
                ),
        );
        let password = "https://jdownloader.org/#access_token=tok1&expires_in=3600&refresh_token=ref1&account_username=realuser";
        let result = plugin
            .fetch_account_info(account_login("olduser", password), &mock.context())
            .await
            .expect("login");
        assert_eq!(result.info.hoster, "imgur.com");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.valid_until, Some(1_893_456_000_000));
        assert!(result
            .info
            .status_string
            .as_deref()
            .is_some_and(|status| status.contains("API req left user: 80/100 | client: 400/500")));
        assert_eq!(result.info.traffic_left, None);
        assert_eq!(result.info.traffic_max, None);
        assert_eq!(result.properties.get("access_token"), Some(&json!("tok1")));
        assert_eq!(result.properties.get("refresh_token"), Some(&json!("ref1")));
        assert_eq!(
            result.properties.get("token_valid_until"),
            Some(&json!(3600))
        );
        assert_eq!(
            result.properties.get("token_first_use_timestamp"),
            Some(&json!(TEST_EPOCH_MS))
        );
        assert_eq!(
            result.properties.get("api_username"),
            Some(&json!("realuser"))
        );
        let hash = result
            .properties
            .get("initial_password_hash")
            .and_then(Value::as_str)
            .expect("password hash");
        assert!(!hash.is_empty());
        assert_ne!(hash, password);
        assert!(result.cookies.is_some());
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url.path(), "/3/account/realuser");
        assert_eq!(recorded[0].header("authorization"), Some("Bearer tok1"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn account_login_refreshes_expired_token_and_reevaluates_account() {
        let plugin = ImgurComHoster::new();
        let password = "https://jdownloader.org/#access_token=old&expires_in=3600&refresh_token=ref1&account_username=realuser";
        let mut properties = BTreeMap::new();
        properties.insert(
            "initial_password_hash".to_string(),
            json!(password_hash(password)),
        );
        properties.insert("access_token".to_string(), json!("old"));
        properties.insert("refresh_token".to_string(), json!("ref1"));
        properties.insert("api_username".to_string(), json!("realuser"));
        let mock = api_mock(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/account/realuser",
            FixtureResponse::ok().text(
                r#"{"success":false,"status":401,"data":{"error":"The access token provided is invalid."}}"#,
            ),
        );
        mock.expect(
            Method::Post,
            "https://api.imgur.com/oauth2/token",
            FixtureResponse::ok().text(
                r#"{"success":true,"status":200,"access_token":"newtok","refresh_token":"newref","expires_in":"7200","account_username":"realuser"}"#,
            ),
        );
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/account/realuser",
            FixtureResponse::ok().text(
                r#"{"success":true,"status":200,"data":{"id":"realuser","pro_expiration":null}}"#,
            ),
        );
        let result = plugin
            .fetch_account_info(
                account_login_with_properties("olduser", password, properties),
                &mock.context(),
            )
            .await
            .expect("refresh login");
        assert_eq!(result.info.account_type, AccountType::Free);
        assert_eq!(result.info.valid_until, None);
        assert_eq!(
            result.properties.get("access_token"),
            Some(&json!("newtok"))
        );
        assert_eq!(
            result.properties.get("refresh_token"),
            Some(&json!("newref"))
        );
        assert_eq!(
            result.properties.get("token_valid_until"),
            Some(&json!(7200))
        );
        assert_eq!(
            result.properties.get("token_first_use_timestamp"),
            Some(&json!(TEST_EPOCH_MS))
        );
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[1].method, Method::Post);
        assert_eq!(recorded[2].method, Method::Get);
        let body = recorded[1].body.clone().expect("token form body").to_vec();
        let body = String::from_utf8(body).expect("utf8 form body");
        assert!(body.contains("refresh_token=ref1"), "body: {body}");
        assert!(body.contains("client_id=cid"), "body: {body}");
        assert!(body.contains("client_secret=csecret"), "body: {body}");
        assert!(body.contains("grant_type=refresh_token"), "body: {body}");
        assert_eq!(recorded[2].header("authorization"), Some("Bearer newtok"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn account_login_invalid_refresh_is_account_invalid() {
        let plugin = ImgurComHoster::new();
        let password = "https://jdownloader.org/#access_token=old&expires_in=3600&refresh_token=ref1&account_username=realuser";
        let mut properties = BTreeMap::new();
        properties.insert(
            "initial_password_hash".to_string(),
            json!(password_hash(password)),
        );
        properties.insert("access_token".to_string(), json!("old"));
        properties.insert("refresh_token".to_string(), json!("ref1"));
        properties.insert("api_username".to_string(), json!("realuser"));
        let mock = api_mock(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Get,
            "https://api.imgur.com/3/account/realuser",
            FixtureResponse::ok().text(
                r#"{"success":false,"status":401,"data":{"error":"The access token provided is invalid."}}"#,
            ),
        );
        mock.expect(
            Method::Post,
            "https://api.imgur.com/oauth2/token",
            FixtureResponse::new(400)
                .text(r#"{"success":false,"status":400,"data":{"error":"Invalid refresh token"}}"#),
        );
        let err = plugin
            .fetch_account_info(
                account_login_with_properties("olduser", password, properties),
                &mock.context(),
            )
            .await
            .expect_err("invalid refresh token");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }
}
