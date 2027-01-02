//! `MediafireCom` hoster port (`jd/plugins/hoster/MediafireCom.java`).
//!
//! Cookie/session-token account login, public API link checking, premium direct
//! links via `file/get_links.php`, and the simple anonymous free-page path.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use async_trait::async_trait;
use base64::Engine as _;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{BrowserProfile, CookieJar, RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

use crate::hosters::common::hoster_manifest;
use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

const HOST: &str = "mediafire.com";
const API_BASE: &str = "https://www.mediafire.com/api/1.5/";
const LOGIN_URL: &str = "https://www.mediafire.com/login/";
const MYACCOUNT_URL: &str = "https://www.mediafire.com/myaccount/";
const DEFAULT_LOGIN_ACTION: &str = "/dynamic/client_login/mediafire.php";

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::USERNAME_IS_EMAIL
}

/// Manifest for `hoster:mediafire.com`.
pub fn mediafire_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:mediafire.com",
        "MediafireCom",
        &["mediafire.com", "*.mediafire.com"],
        &[r"^https?://(?:(?:www|app)\.)?mediafire\.com/file/([a-z0-9]+)(?:/([^/]+))?$"],
        features(),
    )
}

static FILE_ID_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)/(?:download|file|file_premium|listen|watch|view)/([a-z0-9]+)",
        r"(?i)/download\.php\?([a-z0-9]+)",
        r"(?i)/i\?([a-z0-9]+)",
        r"(?i)https?://[^/]+/\?([a-z0-9]+)",
        r#"(?i)https?://download\d+\.mediafire(?:cdn)?\.com/[^/]+/([a-z0-9]+)/([^/"']+)"#,
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("mediafire file id regex is valid"))
    .collect()
});
static FORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex is valid"));
static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
        .expect("attr regex is valid")
});
static POSTURL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"mSendDataByPostJSON\('([^']+)'"#).expect("post url regex is valid")
});
static SECURITY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"security\s*:\s*"([^"]+)""#).expect("security regex is valid"));
static BQX_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"parent\.bqx\("([a-f0-9]+)"\)"#).expect("bqx token regex is valid")
});
static IFRAME_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"LoadIframeLightbox\('/templates/tos\.php\?token=([a-f0-9]+)")
        .expect("iframe token regex is valid")
});
static DELETE_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}").expect("delete date regex is valid"));
static KNO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"kNO\s*=\s*"(https?://[^"]+)""#).expect("kNO regex is valid"));
static DIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"https?://download\d+\.mediafire(?:cdn)?\.com/[^"'\s<>]+"#)
        .expect("direct link regex is valid")
});
static SCRAMBLED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"data-scrambled-url\s*=\s*"([^"]*)""#).expect("scrambled url regex is valid")
});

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

type LoginForm = (Option<String>, Vec<(String, String)>);

fn find_login_form(html: &str) -> Option<LoginForm> {
    for caps in FORM_RE.captures_iter(html) {
        if attr_value(&caps[1], "id").as_deref() != Some("form_login1") {
            continue;
        }
        let action = attr_value(&caps[1], "action")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        return Some((action, html::extract_inputs(&caps[2])));
    }
    None
}

fn extract_session_token(page: &str) -> Option<String> {
    BQX_TOKEN_RE
        .captures(page)
        .or_else(|| IFRAME_TOKEN_RE.captures(page))
        .map(|caps| caps[1].to_string())
        .filter(|token| !token.is_empty())
}

fn upsert_field(fields: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(slot) = fields.iter_mut().find(|(key, _)| key == name) {
        slot.1 = value;
    } else {
        fields.push((name.to_string(), value));
    }
}

fn encode_form(fields: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            number
                .as_f64()
                .filter(|v| v.is_finite() && v.fract() == 0.0)
                .map(|v| v as i64)
        }),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn property_string(properties: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

enum ApiCall {
    Ok(Map<String, Value>),
    Error { code: Option<i64>, message: String },
}

fn api_url(path: &str, params: &[(&str, &str)]) -> Result<Url, PluginError> {
    let raw = format!("{API_BASE}{path}");
    let mut url =
        Url::parse(&raw).map_err(|_| PluginError::defect("mediafire: invalid api url"))?;
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    Ok(url)
}

async fn send(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    spec: RequestSpec,
) -> Result<Response, PluginError> {
    let result = tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = cx.http.request(profile, spec) => result,
    };
    result.map_err(map_http_error)
}

async fn body_text(cx: &PluginContext, response: Response) -> Result<String, PluginError> {
    tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => Err(PluginError::stopped()),
        result = response.body.text() => result.map_err(map_http_error),
    }
}

async fn api_get(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    path: &str,
    params: &[(&str, &str)],
) -> Result<ApiCall, PluginError> {
    let url = api_url(path, params)?;
    let spec = RequestSpec::get(url)
        .header("Accept", "*/*")
        .header("X-Requested-With", "XMLHttpRequest");
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "mediafire: api status {status}"
        )));
    }
    let parsed: Value = serde_json::from_str(&body)
        .map_err(|_| PluginError::defect("mediafire: invalid api json"))?;
    let response_obj = parsed
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("mediafire: missing api response"))?;
    let result = response_obj
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if result.eq_ignore_ascii_case("error") {
        let code = response_obj.get("error").and_then(value_as_i64);
        let message = response_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("mediafire api error")
            .to_string();
        return Ok(ApiCall::Error { code, message });
    }
    Ok(ApiCall::Ok(response_obj.clone()))
}

fn is_premium_flag(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(text)) => text.eq_ignore_ascii_case("yes"),
        Some(Value::Bool(flag)) => *flag,
        _ => false,
    }
}

fn build_account_result(
    response: &Map<String, Value>,
    properties: BTreeMap<String, Value>,
    cookies: CookieJar,
) -> Result<AccountLoginResult, PluginError> {
    let user_info = response
        .get("user_info")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("mediafire: missing user_info"))?;
    let premium = is_premium_flag(user_info.get("premium"));
    let (account_type, traffic_left, max_simultaneous_downloads) = if premium {
        (
            AccountType::Premium,
            user_info.get("bandwidth").and_then(value_as_i64),
            None,
        )
    } else {
        (AccountType::Free, None, Some(10))
    };
    let info = rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type,
        valid: true,
        traffic_left,
        max_simultaneous_downloads,
        concurrent_use_possible: true,
        ..Default::default()
    };
    Ok(AccountLoginResult {
        info,
        cookies: Some(cookies),
        properties,
    })
}

fn user_cookie_present(profile: &BrowserProfile) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == "user"
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("x")
            && (cookie.matches_host("www.mediafire.com") || cookie.matches_host(HOST))
    })
}

fn file_id(link: &DownloadLink) -> Option<String> {
    if let Some(id) = link
        .properties
        .get("fileid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        return Some(id.to_string());
    }
    if let Ok(url) = Url::parse(&link.url) {
        if let Some((_, quickkey)) = url
            .query_pairs()
            .find(|(key, _)| key.eq_ignore_ascii_case("quickkey"))
        {
            if !quickkey.is_empty() {
                return Some(quickkey.into_owned());
            }
        }
    }
    FILE_ID_RES
        .iter()
        .find_map(|regex| regex.captures(&link.url).map(|caps| caps[1].to_string()))
}

fn apply_file_info(link: &mut DownloadLink, file: &Map<String, Value>) -> Availability {
    if let Some(filename) = file
        .get("filename")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = filename.to_string();
    }
    if let Some(size) = file
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size >= 0)
    {
        link.size = Some(size);
    }
    let privacy_public = file
        .get("privacy")
        .and_then(Value::as_str)
        .is_some_and(|privacy| privacy.eq_ignore_ascii_case("public"));
    if !privacy_public {
        link.properties
            .insert("privatefile".to_string(), Value::Bool(true));
    }
    let deleted = file
        .get("delete_date")
        .and_then(Value::as_str)
        .is_some_and(|date| DELETE_DATE_RE.is_match(date));
    let availability = if deleted {
        Availability::Offline
    } else {
        Availability::Online
    };
    link.availability = availability;
    availability
}

fn page_offline_errno(url: &Url) -> bool {
    url.query_pairs().any(|(key, value)| {
        key.eq_ignore_ascii_case("errno")
            && matches!(
                value.as_ref(),
                "320" | "323" | "326" | "378" | "380" | "382" | "386" | "388"
            )
    })
}

fn parse_file_page(link: &mut DownloadLink, html: &str) -> Availability {
    if let Some(name) = html::parse_filename(html) {
        link.name = name;
    }
    if let Some(size) = html::parse_file_size(html) {
        link.size = Some(size);
    }
    link.availability = Availability::Online;
    Availability::Online
}

fn extract_premium_direct(response: &Map<String, Value>) -> Result<String, PluginError> {
    let links = response
        .get("links")
        .and_then(Value::as_array)
        .ok_or_else(|| PluginError::defect("mediafire: missing links"))?;
    let first = links
        .first()
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("mediafire: missing links entry"))?;
    if let Some(direct) = first
        .get("direct_download")
        .and_then(Value::as_str)
        .filter(|link| !link.is_empty())
    {
        return Ok(direct.to_string());
    }
    if first
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|error| error.eq_ignore_ascii_case("User lacks permissions"))
    {
        return Err(PluginError::account_required(
            "mediafire: incorrect account used to download this file",
        ));
    }
    Err(PluginError::defect("mediafire: missing direct download"))
}

fn map_download_api_error(code: Option<i64>, message: String) -> PluginError {
    match code {
        Some(104 | 110 | 111 | 114) => PluginError::file_not_found(message),
        Some(105) => PluginError::account_invalid(message),
        Some(173) => PluginError::account_required(message),
        _ => PluginError::fatal(message),
    }
}

fn map_check_api_error(code: Option<i64>) -> Availability {
    match code {
        Some(104 | 110 | 111 | 114) => Availability::Offline,
        _ => Availability::Uncheckable,
    }
}

fn finish_spec(
    link: &mut DownloadLink,
    url: String,
    resumeable: bool,
    max_chunks: u32,
) -> DownloadableSpec {
    link.availability = Availability::Online;
    DownloadableSpec {
        url,
        headers: Vec::new(),
        filename: Some(link.name.clone()),
        size: link.size,
        resumeable,
        max_chunks,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

fn extract_free_direct(page: &str, final_url: &Url) -> Option<String> {
    if DIRECT_RE.is_match(final_url.as_str()) {
        return Some(final_url.to_string());
    }
    if let Some(caps) = KNO_RE.captures(page) {
        return Some(caps[1].to_string());
    }
    for anchor in html::extract_anchors(page) {
        if anchor.id.eq_ignore_ascii_case("downloadButton") && anchor.href.starts_with("http") {
            return Some(anchor.href);
        }
    }
    if let Some(caps) = DIRECT_RE.captures(page) {
        return Some(caps[0].to_string());
    }
    let scrambled = SCRAMBLED_RE.captures(page)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(scrambled[1].trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let trimmed = text.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Mediafire host plugin (`hoster:mediafire.com`).
pub struct MediafirePlugin {
    id: PluginId,
}

impl Default for MediafirePlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl MediafirePlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }

    async fn page_fallback_check(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let url =
            Url::parse(&link.url).map_err(|_| PluginError::defect("mediafire: invalid url"))?;
        if page_offline_errno(&url) {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        let mut profile = plugin_profile();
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
        let page = body_text(cx, response).await?;
        Ok(parse_file_page(link, &page))
    }
}

#[async_trait]
impl HostPlugin for MediafirePlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        features()
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(fid) = file_id(link) else {
            return self.page_fallback_check(link, cx).await;
        };
        let mut profile = plugin_profile();
        let api = match api_get(
            cx,
            &mut profile,
            "file/get_info.php",
            &[("quick_key", &fid), ("response_format", "json")],
        )
        .await
        {
            Ok(api) => api,
            Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
            Err(_) => return self.page_fallback_check(link, cx).await,
        };
        match api {
            ApiCall::Ok(response) => {
                let file = response
                    .get("file_info")
                    .and_then(Value::as_object)
                    .or_else(|| {
                        response
                            .get("file_infos")
                            .and_then(Value::as_array)
                            .and_then(|infos| infos.first())
                            .and_then(Value::as_object)
                    });
                match file {
                    Some(file) => Ok(apply_file_info(link, file)),
                    None => {
                        link.availability = Availability::Offline;
                        Ok(Availability::Offline)
                    }
                }
            }
            ApiCall::Error { code, .. } => {
                let availability = map_check_api_error(code);
                link.availability = availability;
                Ok(availability)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if link
            .properties
            .get("privatefile")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(PluginError::account_required(
                "mediafire: private file requires the owning account",
            ));
        }
        let requested_url =
            Url::parse(&link.url).map_err(|_| PluginError::defect("mediafire: invalid url"))?;
        if page_offline_errno(&requested_url) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("mediafire: file offline"));
        }
        let mut profile = plugin_profile();
        let response = send(cx, &mut profile, RequestSpec::get(requested_url.clone())).await?;
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("mediafire: file offline"));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "mediafire: file page status {status}"
            )));
        }
        let final_url = response.url.clone();
        let page = body_text(cx, response).await?;
        let _ = parse_file_page(link, &page);
        if page.contains("form_captcha") || page.contains("g-recaptcha-response") {
            return Err(PluginError::captcha_required(
                "mediafire: captcha required for free download",
            ));
        }
        if page.contains("MalwareAdvisory") {
            return Err(PluginError::fatal(
                "mediafire: file flagged as containing malicious software",
            ));
        }
        let Some(direct) = extract_free_direct(&page, &final_url) else {
            return Err(PluginError::account_required(
                "mediafire: free download requires an account",
            ));
        };
        Ok(finish_spec(link, direct, true, 1))
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some(token) = property_string(&account.properties, "session_token") else {
            return Err(PluginError::account_required(
                "mediafire: account has no session token",
            ));
        };
        let Some(fid) = file_id(link) else {
            return Err(PluginError::defect("mediafire: missing file id"));
        };
        let mut profile = plugin_profile();
        let api = api_get(
            cx,
            &mut profile,
            "file/get_links.php",
            &[
                ("link_type", "direct_download"),
                ("quick_key", &fid),
                ("response_format", "json"),
                ("session_token", &token),
            ],
        )
        .await?;
        match api {
            ApiCall::Ok(response) => {
                let direct = extract_premium_direct(&response)?;
                Ok(finish_spec(link, direct, true, 0))
            }
            ApiCall::Error { code, message } => Err(map_download_api_error(code, message)),
        }
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        let mut profile = plugin_profile();
        profile.cookies = login.cookies.clone();

        if !login.cookies.is_empty() {
            if let Some(token) = property_string(&login.account.properties, "session_token") {
                let validation = api_get(
                    cx,
                    &mut profile,
                    "user/get_info.php",
                    &[("response_format", "json"), ("session_token", &token)],
                )
                .await;
                match validation {
                    Ok(ApiCall::Ok(response)) => {
                        let email_matches = response
                            .get("user_info")
                            .and_then(Value::as_object)
                            .and_then(|info| info.get("email"))
                            .and_then(Value::as_str)
                            .is_some_and(|email| {
                                email.eq_ignore_ascii_case(&login.account.username)
                            });
                        if email_matches {
                            let mut properties = login.account.properties.clone();
                            properties.insert("session_token".to_string(), Value::String(token));
                            return build_account_result(&response, properties, profile.cookies);
                        }
                    }
                    Ok(ApiCall::Error { .. }) => {}
                    Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                    Err(_) => {}
                }
            }
        }

        profile.cookies.clear();
        let login_url = Url::parse(LOGIN_URL)
            .map_err(|_| PluginError::defect("mediafire: invalid login url"))?;
        let response = send(cx, &mut profile, RequestSpec::get(login_url.clone())).await?;
        if !(200..=299).contains(&response.status) {
            return Err(PluginError::temp_unavailable(format!(
                "mediafire: login page status {}",
                response.status
            )));
        }
        let page_url = response.url.clone();
        let page = body_text(cx, response).await?;
        let (form_action, mut fields) = find_login_form(&page)
            .ok_or_else(|| PluginError::defect("mediafire: login form not found"))?;
        let action = match form_action {
            Some(action) => action,
            None => {
                let post_urls: Vec<String> = POSTURL_RE
                    .captures_iter(&page)
                    .map(|caps| caps[1].to_string())
                    .collect();
                if post_urls.len() == 1 {
                    post_urls[0].clone()
                } else {
                    DEFAULT_LOGIN_ACTION.to_string()
                }
            }
        };
        let action_url = page_url
            .join(&action)
            .map_err(|_| PluginError::defect("mediafire: invalid login action"))?;
        if let Some(security) = SECURITY_RE.captures(&page).map(|caps| caps[1].to_string()) {
            upsert_field(&mut fields, "security", security);
        }
        upsert_field(&mut fields, "login_remember", "true".to_string());
        upsert_field(&mut fields, "login_email", login.account.username.clone());
        upsert_field(
            &mut fields,
            "login_pass",
            login.password.expose_secret().to_string(),
        );
        let body = encode_form(&fields);
        let post = RequestSpec::post(action_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body);
        let _ = send(cx, &mut profile, post).await?;
        if !user_cookie_present(&profile) {
            return Err(PluginError::account_invalid("mediafire: login failed"));
        }

        let myaccount_url = Url::parse(MYACCOUNT_URL)
            .map_err(|_| PluginError::defect("mediafire: invalid myaccount url"))?;
        let response = send(cx, &mut profile, RequestSpec::get(myaccount_url)).await?;
        if !(200..=299).contains(&response.status) {
            return Err(PluginError::temp_unavailable(format!(
                "mediafire: myaccount status {}",
                response.status
            )));
        }
        let account_page = body_text(cx, response).await?;
        let token = extract_session_token(&account_page)
            .ok_or_else(|| PluginError::defect("mediafire: session token not found"))?;
        let mut properties = login.account.properties.clone();
        properties.insert("session_token".to_string(), Value::String(token.clone()));

        let info = api_get(
            cx,
            &mut profile,
            "user/get_info.php",
            &[("response_format", "json"), ("session_token", &token)],
        )
        .await?;
        match info {
            ApiCall::Ok(response) => build_account_result(&response, properties, profile.cookies),
            ApiCall::Error { message, .. } => Err(PluginError::account_invalid(message)),
        }
    }
}

#[cfg(test)]
mod tests {
    use rd_http::{Cookie, Method};
    use rd_plugin_api::testkit::{FixtureResponse, PluginTestHarness, TEST_EPOCH_MS};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};
    use serde_json::json;

    use super::*;

    const LOGIN_PAGE: &str = r#"<html><body>
<form id="form_login1" action="" method="post">
  <input type="hidden" name="foo" value="bar">
  <input type="text" name="login_email" value="">
  <input type="password" name="login_pass" value="">
</form>
<script>
var cfg = { security : "sec123", url: mSendDataByPostJSON('/dynamic/client_login/mediafire.php') };
</script>
</body></html>"#;

    fn login_input(
        username: &str,
        password: &str,
        properties: BTreeMap<String, Value>,
        cookies: CookieJar,
    ) -> AccountLogin {
        let mut account =
            AccountHandle::new(rd_core::AccountId(1), HOST, username, AccountType::Free);
        account.properties = properties;
        AccountLogin {
            account,
            password: password.into(),
            cookies,
        }
    }

    fn premium_info_json(email: &str) -> String {
        json!({
            "response": {
                "action": "user/get_info",
                "result": "Success",
                "current_api_version": "1.5",
                "user_info": {
                    "email": email,
                    "premium": "yes",
                    "bandwidth": "123456789",
                    "used_storage_size": "42",
                    "created_utc": "2020-01-02T03:04:05Z",
                    "created": "2020-01-02"
                }
            }
        })
        .to_string()
    }

    fn free_info_json(email: &str) -> String {
        json!({
            "response": {
                "action": "user/get_info",
                "result": "Success",
                "user_info": {
                    "email": email,
                    "premium": "no",
                    "bandwidth": "0",
                    "used_storage_size": "0"
                }
            }
        })
        .to_string()
    }

    #[test]
    fn manifest_declares_login_features() {
        let manifest = mediafire_manifest();
        assert_eq!(manifest.id, "hoster:mediafire.com");
        assert_eq!(manifest.name, "MediafireCom");
        assert!(manifest.hosts.contains(&"mediafire.com".to_string()));
        assert!(manifest.hosts.contains(&"*.mediafire.com".to_string()));
        assert_eq!(manifest.features, features());
        rd_plugin_api::testkit::assert_manifest_valid(&manifest);
    }

    #[tokio::test]
    async fn full_login_posts_form_extracts_token_and_returns_premium() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            LOGIN_URL,
            FixtureResponse::ok().text(LOGIN_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://www.mediafire.com/dynamic/client_login/mediafire.php",
            FixtureResponse::ok()
                .set_cookie("user=abc123; domain=.mediafire.com; path=/")
                .text("{\"error\":\"ignored\"}"),
        );
        harness.expect(
            Method::Get,
            MYACCOUNT_URL,
            FixtureResponse::ok().text(r#"<script>parent.bqx("0123abcd");</script>"#),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/user/get_info.php*",
            FixtureResponse::ok().body(premium_info_json("user@example.com")),
        );
        let login = login_input(
            "user@example.com",
            "s3cret!",
            BTreeMap::new(),
            CookieJar::new(),
        );
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("login succeeds");
        assert_eq!(result.info.hoster, "mediafire.com");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert!(result.info.valid);
        assert_eq!(result.info.traffic_left, Some(123_456_789));
        assert_eq!(result.info.max_simultaneous_downloads, None);
        assert!(result.info.concurrent_use_possible);
        assert_eq!(
            result.properties.get("session_token"),
            Some(&Value::String("0123abcd".to_string()))
        );
        let cookies = result.cookies.expect("session cookies");
        assert!(cookies
            .cookies()
            .iter()
            .any(|cookie| cookie.key == "user" && cookie.value == "abc123"));
        harness.assert_all_consumed();

        let recorded = harness.recorded();
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[0].url.as_str(), LOGIN_URL);
        assert_eq!(recorded[1].method, Method::Post);
        assert_eq!(
            recorded[1].url.as_str(),
            "https://www.mediafire.com/dynamic/client_login/mediafire.php"
        );
        assert_eq!(
            recorded[1].header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        let body = recorded[1].body.clone().expect("form body").to_vec();
        let body = String::from_utf8(body).expect("utf8 form body");
        assert!(body.contains("foo=bar"), "body: {body}");
        assert!(body.contains("login_remember=true"), "body: {body}");
        assert!(
            body.contains("login_email=user%40example.com"),
            "body: {body}"
        );
        assert!(body.contains("login_pass=s3cret%21"), "body: {body}");
        assert!(body.contains("security=sec123"), "body: {body}");
        assert_eq!(
            recorded[3].url.as_str(),
            "https://www.mediafire.com/api/1.5/user/get_info.php?response_format=json&session_token=0123abcd"
        );
    }

    #[tokio::test]
    async fn login_without_user_cookie_is_account_invalid() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            LOGIN_URL,
            FixtureResponse::ok().text(LOGIN_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://www.mediafire.com/dynamic/client_login/mediafire.php",
            FixtureResponse::ok()
                .set_cookie("user=x; domain=.mediafire.com; path=/")
                .text("{}"),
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
            .expect_err("login must fail");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn stored_cookies_validate_against_get_info() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/user/get_info.php?response_format=json&session_token=validtoken",
            FixtureResponse::ok().body(free_info_json("User@Example.com")),
        );
        let mut properties = BTreeMap::new();
        properties.insert(
            "session_token".to_string(),
            Value::String("validtoken".to_string()),
        );
        let mut cookies = CookieJar::new();
        let mut cookie = Cookie::new("user", "abc123", "www.mediafire.com");
        cookie.created_ms = TEST_EPOCH_MS;
        cookies.store(cookie);
        let login = login_input("user@example.com", "unused", properties, cookies);
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("cookie login");
        assert_eq!(result.info.account_type, AccountType::Free);
        assert_eq!(result.info.traffic_left, None);
        assert_eq!(result.info.max_simultaneous_downloads, Some(10));
        assert!(result.info.concurrent_use_possible);
        assert_eq!(
            result.properties.get("session_token"),
            Some(&Value::String("validtoken".to_string()))
        );
        assert!(result
            .cookies
            .expect("cookies")
            .cookies()
            .iter()
            .any(|cookie| cookie.key == "user" && cookie.value == "abc123"));
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn expired_cookie_token_falls_back_to_full_login() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/user/get_info.php?response_format=json&session_token=stale",
            FixtureResponse::ok().body(
                json!({
                    "response": {
                        "action": "user/get_info",
                        "message": "The supplied Session Token is expired or invalid",
                        "error": 105,
                        "result": "Error",
                        "current_api_version": "1.5"
                    }
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            LOGIN_URL,
            FixtureResponse::ok().text(LOGIN_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://www.mediafire.com/dynamic/client_login/mediafire.php",
            FixtureResponse::ok().set_cookie("user=abc123; domain=.mediafire.com; path=/"),
        );
        harness.expect(
            Method::Get,
            MYACCOUNT_URL,
            FixtureResponse::ok().text(
                r#"<script>LoadIframeLightbox('/templates/tos.php?token=fedcba98');</script>"#,
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/user/get_info.php*",
            FixtureResponse::ok().body(premium_info_json("user@example.com")),
        );
        let mut properties = BTreeMap::new();
        properties.insert(
            "session_token".to_string(),
            Value::String("stale".to_string()),
        );
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("user", "abc123", "www.mediafire.com"));
        let login = login_input("user@example.com", "pass", properties, cookies);
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("relogin succeeds");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(
            result.properties.get("session_token"),
            Some(&Value::String("fedcba98".to_string()))
        );
        assert_eq!(harness.recorded().len(), 5);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn api_error_105_after_login_is_account_invalid() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            LOGIN_URL,
            FixtureResponse::ok().text(LOGIN_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://www.mediafire.com/dynamic/client_login/mediafire.php",
            FixtureResponse::ok().set_cookie("user=abc123; domain=.mediafire.com; path=/"),
        );
        harness.expect(
            Method::Get,
            MYACCOUNT_URL,
            FixtureResponse::ok().text(r#"<script>parent.bqx("0123abcd");</script>"#),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/user/get_info.php*",
            FixtureResponse::ok().body(
                json!({
                    "response": {
                        "action": "user/get_info",
                        "message": "The supplied Session Token is expired or invalid",
                        "error": 105,
                        "result": "Error"
                    }
                })
                .to_string(),
            ),
        );
        let login = login_input(
            "user@example.com",
            "pass",
            BTreeMap::new(),
            CookieJar::new(),
        );
        let err = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect_err("error 105 fails");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(
            err.message,
            "The supplied Session Token is expired or invalid"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_parses_public_api_file_info_and_offline() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/file/get_info.php?quick_key=abc123&response_format=json",
            FixtureResponse::ok().body(
                json!({
                    "response": {
                        "action": "file/get_info",
                        "result": "Success",
                        "file_info": {
                            "quickkey": "abc123",
                            "filename": "report.pdf",
                            "size": "2048",
                            "privacy": "public"
                        }
                    }
                })
                .to_string(),
            ),
        );
        let mut link = harness.link("https://www.mediafire.com/file/abc123/report.pdf");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "report.pdf");
        assert_eq!(link.size, Some(2048));
        assert_eq!(link.availability, Availability::Online);

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/file/get_info.php?quick_key=gone999&response_format=json",
            FixtureResponse::ok().body(
                json!({
                    "response": {
                        "action": "file/get_info",
                        "result": "Error",
                        "error": 110,
                        "message": "File not found"
                    }
                })
                .to_string(),
            ),
        );
        let mut link = harness.link("https://www.mediafire.com/file/gone999/missing.zip");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check offline");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_premium_requires_token_and_returns_direct_link() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let mut link = harness.link("https://www.mediafire.com/file/abc123/report.pdf");
        let account = harness.account(HOST, AccountType::Premium);
        let err = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect_err("missing token");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert_eq!(harness.recorded().len(), 0);

        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/file/get_links.php?link_type=direct_download&quick_key=abc123&response_format=json&session_token=tok123",
            FixtureResponse::ok().body(
                json!({
                    "response": {
                        "action": "file/get_links",
                        "result": "Success",
                        "links": [{
                            "quickkey": "abc123",
                            "direct_download": "https://download123.mediafire.com/file/abc123/report.pdf"
                        }]
                    }
                })
                .to_string(),
            ),
        );
        link.name = "report.pdf".to_string();
        link.size = Some(2048);
        link.availability = Availability::Online;
        let mut account = harness.account(HOST, AccountType::Premium);
        account.properties.insert(
            "session_token".to_string(),
            Value::String("tok123".to_string()),
        );
        let spec = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium spec");
        assert_eq!(
            spec.url,
            "https://download123.mediafire.com/file/abc123/report.pdf"
        );
        assert_eq!(spec.filename.as_deref(), Some("report.pdf"));
        assert_eq!(spec.size, Some(2048));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_extracts_direct_link_or_requires_captcha() {
        let plugin = MediafirePlugin::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let page = r#"<html><head><title>report.pdf - MediaFire</title></head><body>
<h1>report.pdf</h1><div class="file_size">File Size: 2 KB</div>
<script>var kNO = "https://download123.mediafire.com/file/abc123/report.pdf";</script>
</body></html>"#;
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/file/abc123/report.pdf",
            FixtureResponse::ok().text(page),
        );
        let mut link = harness.link("https://www.mediafire.com/file/abc123/report.pdf");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("free spec");
        assert_eq!(
            spec.url,
            "https://download123.mediafire.com/file/abc123/report.pdf"
        );
        assert_eq!(link.name, "report.pdf");
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/file/abc123/report.pdf",
            FixtureResponse::ok().text(
                r#"<form name="form_captcha"><div class="g-recaptcha-response"></div></form>"#,
            ),
        );
        let mut link = harness.link("https://www.mediafire.com/file/abc123/report.pdf");
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("captcha required");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        harness.assert_all_consumed();
    }
}
