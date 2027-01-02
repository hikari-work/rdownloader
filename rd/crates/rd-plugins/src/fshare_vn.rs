//! `FShareVn` hoster port (`jd/plugins/hoster/FShareVn.java`).
//!
//! Anonymous website download plus API login, account info and API downloads.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountInfo, AccountType, Availability, DownloadLink, PluginId};
use rd_http::{BrowserProfile, Cookie, CookieJar, RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::hosters::common::{
    body_text, encode_form, hoster_manifest, login_profile, parse_json, send, value_as_i64,
};
use crate::html;

const HOST: &str = "fshare.vn";
const API_HOST: &str = "api.fshare.vn";
const API_BASE: &str = "https://api.fshare.vn";
const SITE: &str = "https://www.fshare.vn";
const DEFAULT_API_APP_KEY: &str = "dMnqMMZMUnN5YpvKENaEhdQQ5jxDqddt";
const DEFAULT_API_USER_AGENT: &str = "JDownloader-D0OCY1";
const SITE_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";
const URL_PATTERN: &str =
    r"^https?://(?:www\.)?(?:fshare\.vn|mega\.1280\.com)/file/([0-9A-Z]+)(?:[/?#].*)?$";

const PROP_TOKEN: &str = "token";
const PROP_SESSION_ID: &str = "session_id";
const PROP_PASSWORD_PROTECTED: &str = "passwordProtected";

const IPBLOCKED: &str = "<li>Tài khoản của bạn thuộc GUEST nên chỉ tải xuống";
const SERVERERROR: &str = "Tài nguyên bạn yêu cầu không tìm thấy";

const OFFLINE_MARKERS: &[&str] = &[
    "content=\"Error 404\"",
    "Fshare – Dịch vụ chia sẻ số 1",
    "Liên kết bạn chọn không tồn tại trên hệ thống Fshare",
    "Liên kết không chính xác, hãy kiểm tra lại",
    "Liên kết bị xóa bởi người sở hữu",
    "Your requested file does not existed",
    "The file has been deleted by the user",
    "/images/Filenotfound",
    "Thư mục/Tệp tin không tồn tại",
];

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::FAVICON
        | PluginFeatures::USERNAME_IS_EMAIL
}

/// Manifest for `hoster:fshare.vn`.
pub fn manifest() -> PluginManifest {
    let mut manifest = hoster_manifest(
        "hoster:fshare.vn",
        "FShareVn",
        &[
            "fshare.vn",
            "www.fshare.vn",
            "mega.1280.com",
            "www.mega.1280.com",
        ],
        &[URL_PATTERN],
        features(),
    );
    manifest.config_schema = Some(json!({
        "type": "object",
        "properties": {
            "api_app_key": {
                "type": "string",
                "default": "JDDEFAULT",
                "ui": "text",
                "title": "App Key"
            },
            "api_user_agent": {
                "type": "string",
                "default": "JDDEFAULT",
                "ui": "text",
                "title": "API User-Agent"
            }
        }
    }));
    manifest
}

static FILE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(URL_PATTERN).expect("fshare file id regex is valid"));
static FORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex is valid"));
static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
        .expect("attr regex is valid")
});
static TITLE_TEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<title\b[^>]*>(.*?)</title>").expect("title text regex is valid")
});
static TITLE_FILENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<title\b[^>]*>(?:Fshare - )?(.*?)(?: - Fshare)?</title>")
        .expect("title filename regex is valid")
});
static FILE_NAME_R_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)id\s*=\s*["']file-name-r["'][^>]*>([^<]+)</div>"#)
        .expect("file-name-r regex is valid")
});
static FILE_NAME_R_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)id\s*=\s*["']file-name-r["']"#).expect("file-name-r id regex is valid")
});
static SIZE_V4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)class\s*=\s*["'][^"']*dl-v4-card__size[^"']*["'][^>]*>\s*(\d+(?:[.,]\d+)?)\s*([KMGT]i?B)"#,
    )
    .expect("size v4 regex is valid")
});
static LEGACY_HDD_SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<i\s+class\s*=\s*["']fa fa-hdd-o["'][^>]*></i>\s*(.*?)\s*</div>"#)
        .expect("legacy hdd size regex is valid")
});
static LEGACY_PIPE_SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:>|\|)\s*(\d+(?:[.,]\d+)?\s*[KMG]i?B)\s*<")
        .expect("legacy pipe size regex is valid")
});
static SIZE_TEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\d+(?:[.,]\d+)?)\s*(bytes?|[kmgt]i?b)\b").expect("size text regex is valid")
});
static WAIT_COUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"var count\s*=\s*"?(\d+)"?;"#).expect("wait count regex is valid")
});
static WINDOW_LOCATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"window\.location='(.*?)'").expect("window location regex is valid")
});
static ONCLICK_LOCATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)value="Download".*?window\.location='(http://.*?)'"#)
        .expect("onclick location regex is valid")
});
static DOWNLOAD_FORM_ACTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<form action="(http://download[^"]+)""#)
        .expect("download form action regex is valid")
});

fn file_id(link: &DownloadLink) -> Option<String> {
    FILE_ID_RE
        .captures(&link.url)
        .map(|caps| caps[1].to_string())
}

fn canonical_link(id: &str) -> String {
    format!("https://{HOST}/file/{id}")
}

fn site_url(id: &str) -> String {
    format!("{SITE}/file/{id}")
}

fn attr_value(attrs: &str, wanted: &str) -> Option<String> {
    for caps in ATTR_RE.captures_iter(attrs) {
        if !caps[1].eq_ignore_ascii_case(wanted) {
            continue;
        }
        let value = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        return Some(value);
    }
    None
}

fn find_form(
    html: &str,
    predicate: impl Fn(&str) -> bool,
) -> Option<(String, Vec<(String, String)>)> {
    for caps in FORM_RE.captures_iter(html) {
        if !predicate(&caps[1]) {
            continue;
        }
        let action = attr_value(&caps[1], "action").unwrap_or_default();
        return Some((action, html::extract_inputs(&caps[2])));
    }
    None
}

fn upsert_field(fields: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(slot) = fields.iter_mut().find(|(key, _)| key == name) {
        slot.1 = value;
    } else {
        fields.push((name.to_string(), value));
    }
}

fn parse_size_text(raw: &str) -> Option<i64> {
    let caps = SIZE_TEXT_RE.captures(raw)?;
    let value: f64 = caps[1].replace(',', ".").parse().ok()?;
    let unit = caps[2].to_ascii_lowercase();
    let multiplier = match unit.as_str() {
        "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0_f64.powi(4),
        _ => return None,
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    Some(bytes.round() as i64)
}

fn site_profile(cookies: &CookieJar, referer: &str) -> BrowserProfile {
    let mut profile = login_profile(cookies);
    profile.set_header("User-Agent", SITE_USER_AGENT);
    profile.set_header("Accept-Language", "vi-VN,vi;q=0.9,en;q=0.8");
    profile.set_header("Referer", referer);
    profile.read_timeout = Duration::from_secs(120);
    profile
}

fn config_string(cx: &PluginContext, key: &str, fallback: &str) -> String {
    cx.config
        .get(key)
        .and_then(|value| value.as_str().map(str::to_string))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("JDDEFAULT"))
        .unwrap_or_else(|| fallback.to_string())
}

fn api_app_key(cx: &PluginContext) -> String {
    config_string(cx, "api_app_key", DEFAULT_API_APP_KEY)
}

fn api_user_agent(cx: &PluginContext) -> String {
    config_string(cx, "api_user_agent", DEFAULT_API_USER_AGENT)
}

fn api_profile(cx: &PluginContext, cookies: &CookieJar) -> BrowserProfile {
    let mut profile = login_profile(cookies);
    profile.set_header("User-Agent", api_user_agent(cx));
    profile.set_header("Referer", "https://fshare.vn/");
    profile.read_timeout = Duration::from_secs(120);
    profile
}

fn looks_like_downloadable(response: &Response) -> bool {
    if response.status != 200 && response.status != 206 {
        return false;
    }
    let content_type = response.header("content-type").unwrap_or("");
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_html = mime == "text/html" || mime == "application/xhtml+xml";
    if let Some(disposition) = response.header("content-disposition") {
        let inline = disposition
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("inline");
        let html_filename = response.content_disposition_filename().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".html") || lower.ends_with(".htm")
        });
        return !(inline && (is_html || html_filename));
    }
    if is_html || mime == "application/json" || mime.starts_with("text/") {
        return false;
    }
    if mime.is_empty() {
        return response.content_length().is_some_and(|len| len > 0);
    }
    true
}

fn byte_window(input: &str, start: usize, len: usize) -> &str {
    let mut end = (start + len).min(input.len());
    while end > start && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[start..end]
}

fn extract_site_filename(html: &str) -> Option<String> {
    if let Some(caps) = TITLE_FILENAME_RE.captures(html) {
        let name = html::strip_tags(&caps[1]);
        if !name.is_empty() {
            return Some(name);
        }
    }
    if let Some(caps) = FILE_NAME_R_RE.captures(html) {
        let name = html::strip_tags(&caps[1]);
        if !name.is_empty() {
            return Some(name);
        }
    }
    html::parse_filename(html)
}

fn extract_site_size(html: &str) -> Option<i64> {
    if let Some(caps) = SIZE_V4_RE.captures(html) {
        if let Some(size) = parse_size_text(&format!("{} {}", &caps[1], &caps[2])) {
            return Some(size);
        }
    }
    if let Some(matched) = FILE_NAME_R_ID_RE.find(html) {
        let window = byte_window(html, matched.end(), 200);
        if let Some(size) = parse_size_text(window) {
            return Some(size);
        }
    }
    if let Some(caps) = LEGACY_HDD_SIZE_RE.captures(html) {
        let text = html::strip_tags(&caps[1]);
        if let Some(size) = parse_size_text(&text) {
            return Some(size);
        }
    }
    if let Some(caps) = LEGACY_PIPE_SIZE_RE.captures(html) {
        if let Some(size) = parse_size_text(&caps[1]) {
            return Some(size);
        }
    }
    html::parse_file_size(html)
}

fn password_form_attrs(attrs: &str) -> bool {
    attr_value(attrs, "class").is_some_and(|classes| {
        classes
            .split_whitespace()
            .any(|token| token == "password-form")
    })
}

fn find_password_form(html: &str) -> Option<(String, Vec<(String, String)>)> {
    find_form(html, password_form_attrs)
}

fn page_has_password_form(html: &str) -> bool {
    find_password_form(html).is_some() || html.contains("password-form")
}

fn parse_site_page(link: &mut DownloadLink, html: &str) -> Availability {
    let title_text = TITLE_TEXT_RE
        .captures(html)
        .map(|caps| html::strip_tags(&caps[1]))
        .unwrap_or_default();
    let title_lower = title_text.to_lowercase();
    let offline = title_lower.contains("không tìm thấy")
        || title_lower.contains("not found - fshare")
        || OFFLINE_MARKERS.iter().any(|marker| html.contains(marker));
    if offline {
        link.availability = Availability::Offline;
        return Availability::Offline;
    }
    if page_has_password_form(html) {
        link.properties
            .insert(PROP_PASSWORD_PROTECTED.to_string(), Value::Bool(true));
        link.availability = Availability::Online;
        return Availability::Online;
    }
    link.properties.remove(PROP_PASSWORD_PROTECTED);
    if let Some(name) = extract_site_filename(html) {
        link.name = name;
    }
    if let Some(size) = extract_site_size(html) {
        link.size = Some(size);
    }
    link.availability = Availability::Online;
    Availability::Online
}

fn url_filename(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let segment = parsed.path_segments()?.filter(|s| !s.is_empty()).last()?;
    Some(html::sanitize_filename(&html::percent_decode(segment)))
}

fn apply_downloadable_headers(link: &mut DownloadLink, response: &Response) {
    if let Some(name) = response
        .content_disposition_filename()
        .filter(|name| !name.trim().is_empty())
    {
        link.name = html::sanitize_filename(&name);
    } else if link.name.trim().is_empty() {
        if let Some(name) = url_filename(&link.url) {
            link.name = name;
        }
    }
    if let Some(length) = response.content_length() {
        if let Ok(size) = i64::try_from(length) {
            link.size = Some(size);
        }
    }
    link.availability = Availability::Online;
}

fn finish_spec(
    link: &mut DownloadLink,
    direct: String,
    filename: Option<String>,
    size: Option<i64>,
    resumeable: bool,
    max_chunks: u32,
    profile: &BrowserProfile,
    referer: &str,
) -> DownloadableSpec {
    link.availability = Availability::Online;
    let mut headers = vec![("Referer".to_string(), referer.to_string())];
    if let Some(ua) = profile.header("User-Agent") {
        headers.push(("User-Agent".to_string(), ua.to_string()));
    }
    if let Ok(direct_url) = Url::parse(&direct) {
        if let Some(cookie) = profile.cookies.header_for(&direct_url, profile.now_ms()) {
            headers.push(("Cookie".to_string(), cookie));
        }
    }
    DownloadableSpec {
        url: direct,
        headers,
        filename,
        size,
        resumeable,
        max_chunks,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

fn resolve_action(base: &Url, action: &str) -> Result<Url, PluginError> {
    let action = action.trim();
    if action.is_empty() {
        return Ok(base.clone());
    }
    let resolved = html::resolve_url(base, action)
        .ok_or_else(|| PluginError::defect("fshare: invalid form action"))?;
    Url::parse(&resolved).map_err(|_| PluginError::defect("fshare: invalid form action"))
}

fn validate_fshare_url(direct: &str) -> Result<(), PluginError> {
    let parsed =
        Url::parse(direct).map_err(|_| PluginError::defect("fshare: invalid download url"))?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if host == HOST || host.ends_with(&format!(".{HOST}")) {
        Ok(())
    } else {
        Err(PluginError::defect("fshare: invalid download url"))
    }
}

fn extract_direct_from_html(body: &str) -> Option<String> {
    if let Some(caps) = WINDOW_LOCATION_RE.captures(body) {
        return Some(caps[1].to_string());
    }
    if let Some(caps) = ONCLICK_LOCATION_RE.captures(body) {
        return Some(caps[1].to_string());
    }
    DOWNLOAD_FORM_ACTION_RE
        .captures(body)
        .map(|caps| caps[1].to_string())
}

fn property_string(properties: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn api_session(account: &AccountHandle) -> Option<(String, String)> {
    Some((
        property_string(&account.properties, PROP_TOKEN)?,
        property_string(&account.properties, PROP_SESSION_ID)?,
    ))
}

fn json_body_msg(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let msg = match value.get("msg")? {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => return None,
    };
    (!msg.is_empty()).then_some(msg)
}

fn api_status_error(status: u16, body: &str) -> Option<PluginError> {
    let msg = json_body_msg(body);
    match status {
        200 => None,
        201 => Some(
            PluginError::temp_unavailable("fshare: session expired")
                .with_wait(Duration::from_secs(30)),
        ),
        400 => Some(
            PluginError::temp_unavailable("fshare: login token invalid")
                .with_wait(Duration::from_secs(300)),
        ),
        403 | 405 => Some(PluginError::account_invalid(
            msg.unwrap_or_else(|| "Unknown error".to_string()),
        )),
        500 => Some(
            PluginError::temp_unavailable(
                "fshare: API credentials rejected; set api_app_key and api_user_agent",
            )
            .with_wait(Duration::from_secs(3600)),
        ),
        other if !(200..=299).contains(&other) => Some(PluginError::account_invalid(
            msg.unwrap_or_else(|| "fshare: API login failed".to_string()),
        )),
        _ => None,
    }
}

fn api_url(path: &str) -> Result<Url, PluginError> {
    Url::parse(&format!("{API_BASE}{path}"))
        .map_err(|_| PluginError::defect("fshare: invalid api url"))
}

async fn api_post_json(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    path: &str,
    payload: &str,
) -> Result<Response, PluginError> {
    let request = RequestSpec::post(api_url(path)?)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(payload.to_string());
    send(cx, profile, request).await
}

async fn login_api(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    username: &str,
    password: &str,
) -> Result<(String, String), PluginError> {
    let payload = json!({
        "user_email": username,
        "password": password,
        "app_key": api_app_key(cx),
    })
    .to_string();
    let response = api_post_json(cx, profile, "/api/user/login", &payload).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if let Some(err) = api_status_error(status, &body) {
        return Err(err);
    }
    let value = parse_json("fshare: login", &body)?;
    let token = value
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let session_id = value
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    match (token, session_id) {
        (Some(token), Some(session_id)) => Ok((token, session_id)),
        _ => Err(PluginError::defect("fshare: login response missing token")),
    }
}

async fn api_get_user_info(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
) -> Result<Value, PluginError> {
    let request = RequestSpec::get(api_url("/api/user/get")?).header("Accept", "application/json");
    let response = send(cx, profile, request).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if let Some(err) = api_status_error(status, &body) {
        return Err(err);
    }
    parse_json("fshare: user", &body)
}

fn account_info_from_json(value: &Value, now_ms: i64) -> AccountInfo {
    let account_type = value
        .get("account_type")
        .and_then(Value::as_str)
        .map(str::to_string);
    let expire_vip = value.get("expire_vip");
    let forever = expire_vip
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case("Forever"))
        || account_type
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("Forever"));
    let expire_seconds = expire_vip.and_then(value_as_i64).unwrap_or(0);
    let mut info = AccountInfo {
        hoster: HOST.to_string(),
        valid: true,
        concurrent_use_possible: true,
        traffic_left: None,
        traffic_max: None,
        account_balance: None,
        ..Default::default()
    };
    if forever {
        info.account_type = AccountType::Premium;
        info.valid_until = None;
        info.status_string = Some(account_type.unwrap_or_else(|| "Premium".to_string()));
        info.max_simultaneous_downloads = None;
    } else {
        let expire_ms = expire_seconds.saturating_mul(1000);
        if expire_ms > now_ms {
            info.account_type = AccountType::Premium;
            info.valid_until = Some(expire_ms);
            info.status_string = Some(account_type.unwrap_or_else(|| "Premium".to_string()));
            info.max_simultaneous_downloads = None;
        } else {
            info.account_type = AccountType::Free;
            info.valid_until = None;
            info.status_string = Some(if expire_seconds > 0 {
                "Free (expired Premium) Account".to_string()
            } else {
                "Free Account".to_string()
            });
            info.max_simultaneous_downloads = Some(1);
        }
    }
    info
}

async fn api_file_check(
    link: &mut DownloadLink,
    account: &AccountHandle,
    cx: &PluginContext,
) -> Result<Availability, PluginError> {
    let Some((token, session_id)) = api_session(account) else {
        return Err(PluginError::account_required(
            "fshare: account has no api session",
        ));
    };
    let Some(id) = file_id(link) else {
        return Err(PluginError::defect("fshare: invalid url"));
    };
    let mut profile = api_profile(cx, &CookieJar::new());
    profile
        .cookies
        .store(Cookie::new(PROP_SESSION_ID, session_id, API_HOST));
    let payload = json!({
        "token": token,
        "url": canonical_link(&id),
    })
    .to_string();
    let response = api_post_json(cx, &mut profile, "/api/fileops/get", &payload).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if matches!(status, 404 | 410) {
        link.availability = Availability::Offline;
        return Ok(Availability::Offline);
    }
    if let Some(err) = api_status_error(status, &body) {
        return Err(err);
    }
    let file = parse_json("fshare: file check", &body)?;
    if let Some(name) = file
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = name.to_string();
    }
    if let Some(size) = file
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size > 0)
    {
        link.size = Some(size);
    }
    if link.comment.is_none() {
        if let Some(description) = file.get("description").and_then(Value::as_str) {
            link.comment = Some(description.to_string());
        }
    }
    if file.get("pwd").is_some_and(|pwd| !pwd.is_null()) {
        link.properties
            .insert(PROP_PASSWORD_PROTECTED.to_string(), Value::Bool(true));
    } else {
        link.properties.remove(PROP_PASSWORD_PROTECTED);
    }
    let availability = if file.get("deleted").and_then(value_as_i64).unwrap_or(1) == 1 {
        Availability::Offline
    } else {
        Availability::Online
    };
    link.availability = availability;
    Ok(availability)
}

fn is_password_required_or_invalid(msg: &str) -> bool {
    let lower = msg.trim().to_lowercase();
    lower == "please insert your password" || lower == "mật khẩu không đúng, vui lòng nhập lại"
}

/// FShare host plugin (`hoster:fshare.vn`).
pub struct FShareVnPlugin {
    id: PluginId,
}

impl Default for FShareVnPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl FShareVnPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

#[async_trait]
impl HostPlugin for FShareVnPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        features()
    }

    fn timegap_between_connections(&self) -> Duration {
        Duration::from_millis(500)
    }

    fn resumeable(&self, _link: &DownloadLink, account: Option<&AccountHandle>) -> bool {
        account.is_some_and(AccountHandle::is_premium)
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(id) = file_id(link) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        if let Some(account) = account {
            if api_session(account).is_some() {
                match api_file_check(link, account, cx).await {
                    Ok(availability) => return Ok(availability),
                    Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                    Err(_) => {}
                }
            }
        }
        let site = site_url(&id);
        let url = Url::parse(&site).map_err(|_| PluginError::defect("fshare: invalid url"))?;
        let mut profile = site_profile(&CookieJar::new(), &site);
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        if !(200..=299).contains(&status) {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        if looks_like_downloadable(&response) {
            apply_downloadable_headers(link, &response);
            return Ok(Availability::Online);
        }
        let page = body_text(cx, response).await?;
        Ok(parse_site_page(link, &page))
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some(id) = file_id(link) else {
            return Err(PluginError::defect("fshare: invalid url"));
        };
        let site = site_url(&id);
        let page_url = Url::parse(&site).map_err(|_| PluginError::defect("fshare: invalid url"))?;
        let mut profile = site_profile(&CookieJar::new(), &site);
        let response = send(cx, &mut profile, RequestSpec::get(page_url)).await?;
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("fshare: file offline"));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "fshare: file page status {status}"
            )));
        }
        if looks_like_downloadable(&response) {
            apply_downloadable_headers(link, &response);
            let direct = response.url.to_string();
            let filename = Some(link.name.clone());
            let size = link.size;
            return Ok(finish_spec(
                link, direct, filename, size, false, 1, &profile, &site,
            ));
        }
        let mut current_url = response.url.clone();
        let mut page = body_text(cx, response).await?;
        if parse_site_page(link, &page) == Availability::Offline {
            return Err(PluginError::file_not_found("fshare: file not found"));
        }
        if page.contains(IPBLOCKED) {
            return Err(PluginError::ip_blocked("fshare: guest download limit")
                .with_wait(Duration::from_secs(7200)));
        }
        if page_has_password_form(&page) {
            let Some(password) = link.download_password.clone() else {
                return Err(PluginError::fatal(
                    "fshare: download password required; set the link download password",
                ));
            };
            let Some((action, mut fields)) = find_password_form(&page) else {
                return Err(PluginError::defect("fshare: password form not found"));
            };
            upsert_field(&mut fields, "DownloadPasswordForm%5Bpassword%5D", password);
            let post_url = resolve_action(&current_url, &action)?;
            let request = RequestSpec::post(post_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(encode_form(&fields));
            let response = send(cx, &mut profile, request).await?;
            let status = response.status;
            let response_url = response.url.clone();
            let body = body_text(cx, response).await?;
            if status == 201 && body.len() < 100 {
                let retry = send(cx, &mut profile, RequestSpec::get(response_url.clone())).await?;
                current_url = retry.url.clone();
                page = body_text(cx, retry).await?;
            } else {
                current_url = response_url;
                page = body;
            }
            if page_has_password_form(&page) {
                return Err(PluginError::fatal("fshare: wrong download password"));
            }
        }
        let Some((action, fields)) = find_form(&page, |attrs| {
            attr_value(attrs, "action")
                .is_some_and(|action| action.trim().ends_with("/download/get"))
        }) else {
            return Err(PluginError::defect("fshare: download form not found"));
        };
        let download_url = resolve_action(&current_url, &action)?;
        let request = RequestSpec::post(download_url)
            .header("Accept", "application/json, text/javascript, */*; q=0.01")
            .header("X-Requested-With", "XMLHttpRequest")
            .header(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=UTF-8",
            )
            .body(encode_form(&fields));
        let response = send(cx, &mut profile, request).await?;
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("fshare: file offline"));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "fshare: download form status {status}"
            )));
        }
        let body = body_text(cx, response).await?;
        let lowered = body.to_lowercase();
        if lowered.contains("too many download sessions") || lowered.contains("quá nhiều phiên tải")
        {
            return Err(
                PluginError::temp_unavailable("fshare: too many download sessions")
                    .with_wait(Duration::from_secs(180)),
            );
        }
        let parsed: Option<Value> = serde_json::from_str(&body).ok();
        if let Some(value) = parsed.as_ref() {
            if value.get("errors").is_some() {
                return Err(
                    PluginError::temp_unavailable(body.clone()).with_wait(Duration::from_secs(180))
                );
            }
            if value.get("policydowload").and_then(Value::as_bool) == Some(true) {
                return Err(PluginError::account_required(
                    "fshare: account required for this download",
                ));
            }
        }
        if body.contains(SERVERERROR) {
            return Err(PluginError::temp_unavailable("fshare: server error")
                .with_wait(Duration::from_secs(600)));
        }
        if parsed
            .as_ref()
            .and_then(|value| value.get("msg"))
            .and_then(Value::as_str)
            .is_some_and(|msg| {
                let lower = msg.to_lowercase();
                lower.contains("server error") && lower.contains("please try again later")
            })
        {
            return Err(PluginError::temp_unavailable("fshare: server error")
                .with_wait(Duration::from_secs(300)));
        }
        let direct = parsed
            .as_ref()
            .and_then(|value| value.get("url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_string)
            .or_else(|| extract_direct_from_html(&body));
        let wait_secs = parsed
            .as_ref()
            .and_then(|value| value.get("wait_time"))
            .and_then(value_as_i64)
            .or_else(|| {
                WAIT_COUNT_RE
                    .captures(&body)
                    .and_then(|caps| caps[1].parse::<i64>().ok())
            })
            .unwrap_or(35);
        let Some(direct) = direct else {
            if wait_secs == 0 {
                return Err(PluginError::temp_unavailable("fshare: server error"));
            }
            return Err(PluginError::defect("fshare: invalid download url"));
        };
        validate_fshare_url(&direct)?;
        if wait_secs > 0 {
            let wait = Duration::from_secs(wait_secs as u64);
            tokio::select! {
                biased;
                _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                _ = tokio::time::sleep(wait) => {}
            }
        }
        Ok(finish_spec(
            link,
            direct,
            Some(link.name.clone()),
            link.size,
            false,
            1,
            &profile,
            &site,
        ))
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some((token, session_id)) = api_session(account) else {
            return Err(PluginError::account_required(
                "fshare: account has no api session",
            ));
        };
        if link
            .properties
            .get(PROP_PASSWORD_PROTECTED)
            .and_then(Value::as_bool)
            == Some(true)
            && link.download_password.is_none()
        {
            return Err(PluginError::fatal(
                "fshare: download password required; set the link download password",
            ));
        }
        let Some(id) = file_id(link) else {
            return Err(PluginError::defect("fshare: invalid url"));
        };
        let mut profile = api_profile(cx, &CookieJar::new());
        profile
            .cookies
            .store(Cookie::new(PROP_SESSION_ID, session_id, API_HOST));
        let mut payload = serde_json::Map::new();
        payload.insert(PROP_TOKEN.to_string(), Value::String(token));
        payload.insert("url".to_string(), Value::String(canonical_link(&id)));
        if let Some(password) = &link.download_password {
            payload.insert("password".to_string(), Value::String(password.clone()));
        }
        let response = api_post_json(
            cx,
            &mut profile,
            "/api/session/download",
            &Value::Object(payload).to_string(),
        )
        .await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        let parsed: Option<Value> = serde_json::from_str(&body).ok();
        if parsed
            .as_ref()
            .and_then(|value| value.get("msg"))
            .and_then(Value::as_str)
            .is_some_and(is_password_required_or_invalid)
        {
            return Err(PluginError::fatal("fshare: wrong download password"));
        }
        if matches!(status, 404 | 410) {
            return Err(PluginError::file_not_found("fshare: file not found"));
        }
        if let Some(err) = api_status_error(status, &body) {
            return Err(err);
        }
        let Some(value) = parsed else {
            return Err(PluginError::defect(
                "fshare: download response missing location",
            ));
        };
        if value.get("errors").is_some() {
            return Err(
                PluginError::temp_unavailable(body.clone()).with_wait(Duration::from_secs(180))
            );
        }
        let Some(location) = value
            .get("location")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|location| !location.is_empty())
            .map(str::to_string)
        else {
            return Err(PluginError::defect(
                "fshare: download response missing location",
            ));
        };
        let (resumeable, max_chunks) = if account.is_premium() {
            (true, 0)
        } else {
            (false, 1)
        };
        Ok(finish_spec(
            link,
            location,
            Some(link.name.clone()),
            link.size,
            resumeable,
            max_chunks,
            &profile,
            "https://fshare.vn/",
        ))
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        let mut profile = api_profile(cx, &login.cookies);
        if let (Some(token), Some(session_id)) = (
            property_string(&login.account.properties, PROP_TOKEN),
            property_string(&login.account.properties, PROP_SESSION_ID),
        ) {
            if !login.cookies.is_empty() {
                match api_get_user_info(cx, &mut profile).await {
                    Ok(user) => {
                        let mut properties = login.account.properties.clone();
                        properties.insert(PROP_TOKEN.to_string(), Value::String(token));
                        properties.insert(PROP_SESSION_ID.to_string(), Value::String(session_id));
                        let info = account_info_from_json(&user, cx.clock.now_ms());
                        return Ok(AccountLoginResult {
                            info,
                            cookies: Some(profile.cookies),
                            properties,
                        });
                    }
                    Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                    Err(_) => {}
                }
            }
        }
        profile.cookies.clear();
        let (token, session_id) = login_api(
            cx,
            &mut profile,
            &login.account.username,
            login.password.expose_secret(),
        )
        .await?;
        profile
            .cookies
            .store(Cookie::new(PROP_SESSION_ID, session_id.clone(), API_HOST));
        let mut properties = login.account.properties.clone();
        properties.insert(PROP_TOKEN.to_string(), Value::String(token));
        properties.insert(PROP_SESSION_ID.to_string(), Value::String(session_id));
        let user = api_get_user_info(cx, &mut profile).await?;
        let info = account_info_from_json(&user, cx.clock.now_ms());
        Ok(AccountLoginResult {
            info,
            cookies: Some(profile.cookies),
            properties,
        })
    }
}

#[cfg(test)]
mod tests {
    use rd_core::AccountId;
    use rd_http::Method;
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, MockPluginContext, PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind, SecretString};
    use serde_json::json;

    use super::*;

    const FIXTURE_PAGE: &str = r#"<html><head><title>sample.zip - Fshare</title></head><body>
<span class="dl-v4-card__size">1.5 MB</span>
<div id="file-name-r">sample.zip</div>
<form id="form-download" action="/download/get" method="post">
<input type="hidden" name="_csrf-app" value="csrf123">
<input type="hidden" name="linkcode" value="ABC123">
<input type="hidden" name="ushare" value="">
<input type="hidden" name="withFcode5" value="0">
</form></body></html>"#;

    fn login_input(
        username: &str,
        password: &str,
        properties: BTreeMap<String, Value>,
        cookies: CookieJar,
    ) -> AccountLogin {
        let mut account = AccountHandle::new(AccountId(1), HOST, username, AccountType::Free);
        account.properties = properties;
        AccountLogin {
            account,
            password: SecretString::new(password.to_string()),
            cookies,
        }
    }

    fn api_account(harness: &PluginTestHarness, account_type: AccountType) -> AccountHandle {
        let mut account = harness.account(HOST, account_type);
        account
            .properties
            .insert(PROP_TOKEN.to_string(), Value::String("tok123".to_string()));
        account.properties.insert(
            PROP_SESSION_ID.to_string(),
            Value::String("sess123".to_string()),
        );
        account
    }

    #[test]
    fn manifest_and_registry_match_fshare_urls() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        assert_eq!(manifest.id, "hoster:fshare.vn");
        let schema = validated.config_schema.as_ref().expect("config schema");
        let defaults = schema.defaults();
        assert_eq!(defaults.get("api_app_key"), Some(&json!("JDDEFAULT")));
        assert_eq!(defaults.get("api_user_agent"), Some(&json!("JDDEFAULT")));
        assert!(crate::registry()
            .host_plugin_by_id(&PluginId::hoster(HOST))
            .is_some());
        for url in [
            "https://www.fshare.vn/file/ABC123",
            "http://fshare.vn/file/ABC123",
            "https://mega.1280.com/file/ABC123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(url).expect("valid url")),
                "url should match: {url}"
            );
        }
        for url in [
            "https://fshare.vn/folder/ABC123",
            "https://example.com/file/ABC123",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(url).expect("valid url")),
                "url should not match: {url}"
            );
        }
    }

    #[tokio::test]
    async fn check_link_website_reads_current_name_and_size() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(FIXTURE_PAGE),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check ok");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "sample.zip");
        assert_eq!(link.size, Some(1_572_864));
        assert!(!link.properties.contains_key(PROP_PASSWORD_PROTECTED));
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_website_offline_404_and_title_marker() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::new(404).text("not found"),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check 404");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(
                "<html><head><title>Không tìm thấy - Fshare</title></head><body>Thư mục/Tệp tin không tồn tại</body></html>",
            ),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check title marker");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let page = FIXTURE_PAGE.replace(
            "<body>",
            "<body><div style=\"display:none\">Không tìm thấy</div>",
        );
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(&page),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check live-shaped page");
        assert_eq!(availability, Availability::Online);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_password_page_marks_protected() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let page = r#"<html><head><title>sample.zip - Fshare</title></head><body>
<form class="password-form card" action="/download/password" method="post">
<input type="password" name="DownloadPasswordForm%5Bpassword%5D" value="">
</form></body></html>"#;
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(page),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let before_name = link.name.clone();
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check password page");
        assert_eq!(availability, Availability::Online);
        assert_eq!(
            link.properties.get(PROP_PASSWORD_PROTECTED),
            Some(&Value::Bool(true))
        );
        assert_eq!(link.name, before_name);
        assert_eq!(link.size, None);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_posts_download_form_and_returns_direct() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(FIXTURE_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://www.fshare.vn/download/get",
            FixtureResponse::ok().text(
                r#"{"url":"https://download01.fshare.vn/download/ABC123/sample.zip","wait_time":0}"#,
            ),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("free spec");
        assert_eq!(
            spec.url,
            "https://download01.fshare.vn/download/ABC123/sample.zip"
        );
        assert_eq!(spec.filename.as_deref(), Some("sample.zip"));
        assert_eq!(spec.size, Some(1_572_864));
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        let recorded = harness.recorded();
        let body = recorded[1].body.clone().expect("form body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(body.contains("_csrf-app=csrf123"), "body: {body}");
        assert!(body.contains("linkcode=ABC123"), "body: {body}");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_maps_offline_and_ip_block() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(
                "<html><head><title>Không tìm thấy - Fshare</title></head><body>Thư mục/Tệp tin không tồn tại</body></html>",
            ),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline page");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://www.fshare.vn/file/ABC123",
            FixtureResponse::ok().text(
                "<html><body><ul><li>Tài khoản của bạn thuộc GUEST nên chỉ tải xuống</li></ul></body></html>",
            ),
        );
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("ip blocked page");
        assert_eq!(err.kind, PluginErrorKind::IpBlocked);
        assert_eq!(err.wait, Some(Duration::from_secs(7200)));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn api_login_reads_account_info_and_stores_session() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/user/login",
            FixtureResponse::ok()
                .set_cookie("session_id=sess123; Path=/; Domain=api.fshare.vn; HttpOnly")
                .text(r#"{"token":"tok123","session_id":"sess123"}"#),
        );
        harness.expect(
            Method::Get,
            "https://api.fshare.vn/api/user/get",
            FixtureResponse::ok().text(
                r#"{"webspace_used":"100","joindate":"1600000000","expire_vip":"1893456000","account_type":"Vip"}"#,
            ),
        );
        let login = login_input(
            "user@example.com",
            "secret",
            BTreeMap::new(),
            CookieJar::new(),
        );
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("login ok");
        assert_eq!(result.info.hoster, HOST);
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.valid_until, Some(1_893_456_000_000));
        assert_eq!(result.info.status_string.as_deref(), Some("Vip"));
        assert_eq!(result.info.max_simultaneous_downloads, None);
        assert_eq!(
            result.properties.get(PROP_TOKEN),
            Some(&Value::String("tok123".to_string()))
        );
        assert_eq!(
            result.properties.get(PROP_SESSION_ID),
            Some(&Value::String("sess123".to_string()))
        );
        let cookies = result.cookies.expect("cookies");
        assert!(cookies
            .cookies()
            .iter()
            .any(|cookie| cookie.key == PROP_SESSION_ID && cookie.value == "sess123"));
        let recorded = harness.recorded();
        let body = recorded[0].body.clone().expect("login body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(
            body.contains(r#""user_email":"user@example.com""#),
            "body: {body}"
        );
        assert!(body.contains(r#""password":"secret""#), "body: {body}");
        assert!(
            body.contains(r#""app_key":"dMnqMMZMUnN5YpvKENaEhdQQ5jxDqddt""#),
            "body: {body}"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn api_login_reuses_session_and_handles_expired_and_errors() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            "https://api.fshare.vn/api/user/get",
            FixtureResponse::ok().text(r#"{"expire_vip":"1893456000","account_type":"Vip"}"#),
        );
        let mut properties = BTreeMap::new();
        properties.insert(PROP_TOKEN.to_string(), Value::String("tok123".to_string()));
        properties.insert(
            PROP_SESSION_ID.to_string(),
            Value::String("sess123".to_string()),
        );
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new(PROP_SESSION_ID, "sess123", API_HOST));
        let login = login_input("user@example.com", "unused", properties, cookies);
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("reuse session");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(harness.recorded().len(), 1);
        assert_eq!(harness.recorded()[0].method, Method::Get);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/user/login",
            FixtureResponse::new(405).text(r#"{"code":405,"msg":"Authenticate fail!"}"#),
        );
        let login = login_input(
            "user@example.com",
            "wrong",
            BTreeMap::new(),
            CookieJar::new(),
        );
        let err = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect_err("405 invalid");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(err.message, "Authenticate fail!");
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/user/login",
            FixtureResponse::ok().text(r#"{"token":"tok123","session_id":"sess123"}"#),
        );
        harness.expect(
            Method::Get,
            "https://api.fshare.vn/api/user/get",
            FixtureResponse::ok().text(r#"{"expire_vip":"1","account_type":"Free"}"#),
        );
        let login = login_input(
            "user@example.com",
            "secret",
            BTreeMap::new(),
            CookieJar::new(),
        );
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("free account");
        assert_eq!(result.info.account_type, AccountType::Free);
        assert_eq!(result.info.max_simultaneous_downloads, Some(1));
        assert_eq!(
            result.info.status_string.as_deref(),
            Some("Free (expired Premium) Account")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn api_check_link_and_premium_download() {
        let plugin = FShareVnPlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/fileops/get",
            FixtureResponse::ok()
                .text(r#"{"name":"sample.zip","size":1234,"pwd":null,"deleted":0}"#),
        );
        let account = api_account(&harness, AccountType::Premium);
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let availability = harness
            .check_link(&plugin, &mut link, Some(&account))
            .await
            .expect("api check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "sample.zip");
        assert_eq!(link.size, Some(1234));
        assert!(!link.properties.contains_key(PROP_PASSWORD_PROTECTED));
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/session/download",
            FixtureResponse::ok()
                .text(r#"{"location":"https://download01.fshare.vn/vip/abc/sample.zip"}"#),
        );
        let account = api_account(&harness, AccountType::Premium);
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        link.name = "sample.zip".to_string();
        let spec = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium download");
        assert_eq!(spec.url, "https://download01.fshare.vn/vip/abc/sample.zip");
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        let recorded = harness.recorded();
        let body = recorded[0].body.clone().expect("api body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(body.contains(r#""token":"tok123""#), "body: {body}");
        assert!(
            body.contains(r#""url":"https://fshare.vn/file/ABC123""#),
            "body: {body}"
        );
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            "https://api.fshare.vn/api/session/download",
            FixtureResponse::new(403)
                .text(r#"{"code":403,"msg":"Application for vip accounts only"}"#),
        );
        let account = api_account(&harness, AccountType::Premium);
        let mut link = harness.link("https://www.fshare.vn/file/ABC123");
        let err = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect_err("403 invalid account");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(err.message, "Application for vip accounts only");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn config_override_changes_app_key_and_user_agent() {
        let plugin = FShareVnPlugin::new();
        let manifest = manifest();
        let schema = assert_manifest_valid(&manifest)
            .config_schema
            .expect("config schema");
        let mock = MockPluginContext::new(plugin.id().clone())
            .env(PluginEnvironment::AccountCheck)
            .with_schema(schema)
            .with_config_value("api_app_key", json!("custom-key"))
            .with_config_value("api_user_agent", json!("CustomUA"));
        mock.expect(
            Method::Post,
            "https://api.fshare.vn/api/user/login",
            FixtureResponse::ok().text(r#"{"token":"tok123","session_id":"sess123"}"#),
        );
        mock.expect(
            Method::Get,
            "https://api.fshare.vn/api/user/get",
            FixtureResponse::ok().text(r#"{"expire_vip":"Forever","account_type":"Vip"}"#),
        );
        let login = login_input(
            "user@example.com",
            "secret",
            BTreeMap::new(),
            CookieJar::new(),
        );
        plugin
            .fetch_account_info(login, &mock.context())
            .await
            .expect("login ok");
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded[0].header("user-agent"), Some("CustomUA"));
        let body = recorded[0].body.clone().expect("login body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(body.contains(r#""app_key":"custom-key""#), "body: {body}");
        mock.mock_http().assert_all_consumed();
    }
}
