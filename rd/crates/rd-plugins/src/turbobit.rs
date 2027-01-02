//! `TurboBitNet` hoster port (`jd/plugins/hoster/TurboBitNet.java` + `TurbobitCore.java`).
//!
//! Website V2 only: legacy V1 HTML handling throws `ERROR_PLUGIN_DEFECT`.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountInfo, AccountType, Availability, DownloadLink, HashInfo, HashKind, PluginId};
use rd_http::{BrowserProfile, CookieJar, Method, RequestSpec};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginEnvironment, PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::hosters::common::{
    body_text, hoster_manifest, login_profile, parse_datetime_ms, send, value_as_i64,
};

pub const HOST: &str = "turbobit.net";
pub const API_BASE: &str = "https://app.turbobit.net";
const CAPTCHA_INDEX_PROP: &str = "turbobit_captcha_index";
const CAPTCHA_RESPONSE_PROP: &str = "turbobit_captcha_response";
const API_ACCEPT: &str = "application/json, text/plain, */*";
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S";
const GB_BYTES: f64 = 1_073_741_824.0;

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:turbobit.net",
        "TurboBitNet",
        &[
            "turbobit.net",
            "*.turbobit.net",
            "turbobit.ru",
            "*.turbobit.ru",
        ],
        &[
            r#"(?i)^https?://(?:www\.|new\.|m\.)?(?:turbobit\.net|turbobit\.ru)/(?:[A-Za-z0-9]+(?:/[^<>"/]*?)?\.html|download/free/[A-Za-z0-9]+|/?download/redirect/[A-Za-z0-9]+/[a-z0-9]+)(?:[?#].*)?$"#,
        ],
        features(),
    )
}

static PREMIUM_REDIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:https?://[^/]+/)?/?download/redirect/[A-Za-z0-9]+/[a-z0-9]+$")
        .expect("premium redirect regex valid")
});
static REDIRECT_FUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:https?://[^/]+/)?/?download/redirect/[A-Za-z0-9]+/([a-z0-9]+)")
        .expect("redirect fuid regex valid")
});
static STANDARD_FUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9]+)(?:/[^/]+)?(?:\.html)?$")
        .expect("standard fuid regex valid")
});
static FREE_FUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)download/free/([A-Za-z0-9]+)").expect("free fuid regex valid")
});
static MD5_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)md5=([a-f0-9]{32})").expect("md5 regex valid"));

pub struct TurboBitNet {
    id: PluginId,
}

impl TurboBitNet {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for TurboBitNet {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum ErrorContext {
    Link,
    Account,
}

#[derive(Default)]
struct DownloadInfo {
    name: Option<String>,
    size: Option<i64>,
    premium_only: bool,
    free_download_size: Option<i64>,
    premium: Option<bool>,
    download_urls: Vec<String>,
}

fn extract_fuid(url: &str) -> Result<String, PluginError> {
    for regex in [&*REDIRECT_FUID_RE, &*STANDARD_FUID_RE, &*FREE_FUID_RE] {
        if let Some(caps) = regex.captures(url) {
            if let Some(matched) = caps.get(1) {
                return Ok(matched.as_str().to_string());
            }
        }
    }
    Err(PluginError::defect("turbobit: file id missing"))
}

fn api_profile(cookies: &CookieJar) -> BrowserProfile {
    let mut profile = login_profile(cookies);
    profile.allow_status(401);
    profile
}

async fn api_call(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    method: Method,
    path: &str,
    body: Option<Value>,
    referer: Option<&str>,
) -> Result<(u16, String), PluginError> {
    let url = Url::parse(&format!("{API_BASE}{path}"))
        .map_err(|_| PluginError::defect("turbobit: invalid api url"))?;
    let mut spec = RequestSpec::new(method, url).header("Accept", API_ACCEPT);
    if let Some(payload) = body {
        spec = spec
            .header("Content-Type", "application/json")
            .body(payload.to_string());
    }
    if let Some(referer) = referer {
        spec = spec.header("Referer", referer);
    }
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let text = body_text(cx, response).await?;
    Ok((status, text))
}

fn parse_api_json(_status: u16, body: &str) -> Result<Value, PluginError> {
    serde_json::from_str(body).map_err(|_| {
        PluginError::temp_unavailable("Turbobit API response is not valid JSON")
            .with_wait(Duration::from_secs(60))
    })
}

fn localized_error_message(root: &Value) -> Option<String> {
    let data = root.get("data")?.as_object()?;
    for messages in data.values() {
        if let Some(first) = messages
            .as_array()
            .and_then(|list| list.first())
            .and_then(Value::as_str)
        {
            if !first.is_empty() {
                return Some(first.to_string());
            }
        }
    }
    None
}

fn resolved_error_message(root: &Value, error_key: Option<&str>, message: Option<&str>) -> String {
    if let Some(localized) = localized_error_message(root) {
        return localized;
    }
    if let Some(key) = error_key {
        match key {
            "password_incorrect" => return "Password incorrect".to_string(),
            "invalid_captcha" => return "Invalid captcha".to_string(),
            _ => {}
        }
    }
    error_key.or(message).unwrap_or_default().to_string()
}

fn map_api_error(root: &Value, context: ErrorContext) -> Result<(), PluginError> {
    let error_key = root.get("error_name").and_then(Value::as_str);
    let message = root.get("message").and_then(Value::as_str);
    if error_key.is_none() && message.is_none() {
        return Ok(());
    }
    let resolved = resolved_error_message(root, error_key, message);
    match context {
        ErrorContext::Account => Err(PluginError::account_invalid(resolved)),
        ErrorContext::Link => {
            if error_key == Some("file_is_not_available_for_download") {
                return Err(PluginError::file_not_found("Turbobit file not found"));
            }
            if error_key == Some("invalid_captcha") {
                return Err(PluginError::captcha_required("Invalid captcha"));
            }
            if message
                .is_some_and(|msg| msg.eq_ignore_ascii_case("File size is greater than allowed"))
            {
                return Err(PluginError::account_required(message.unwrap_or_default()));
            }
            Err(PluginError::fatal(resolved))
        }
    }
}

fn parse_download_info(root: &Value) -> DownloadInfo {
    let file = root.get("file");
    let name = file
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    let size = file
        .and_then(|value| value.get("size"))
        .and_then(value_as_i64);
    let premium_only = root
        .get("premiumOnlyDownload")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let free_download_size = root.get("freeDownloadSize").and_then(value_as_i64);
    let premium = root.get("premium").and_then(Value::as_bool);
    let download_urls = root
        .get("downloadUrls")
        .and_then(Value::as_array)
        .map(|urls| {
            urls.iter()
                .filter_map(Value::as_str)
                .filter(|url| !url.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    DownloadInfo {
        name,
        size,
        premium_only,
        free_download_size,
        premium,
        download_urls,
    }
}

fn apply_info_to_link(link: &mut DownloadLink, info: &DownloadInfo) {
    if let Some(name) = &info.name {
        link.name = name.clone();
    }
    if let Some(size) = info.size {
        link.size = Some(size);
    }
}

fn md5_hash(url: &str) -> Option<HashInfo> {
    MD5_RE.captures(url).map(|caps| HashInfo {
        kind: HashKind::Md5,
        hex: caps[1].to_string(),
        trustworthy: true,
        forced: false,
    })
}

fn direct_spec(url: &str) -> DownloadableSpec {
    let mut spec =
        DownloadableSpec::new(url).with_headers(vec![("Referer".to_string(), String::new())]);
    spec.resumeable = true;
    spec
}

async fn post_download_info(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    fid: &str,
) -> Result<DownloadInfo, PluginError> {
    let (status, body) = api_call(
        cx,
        profile,
        Method::Post,
        "/api/download/info",
        Some(json!({
            "fileId": fid,
            "referrer": null,
            "site": null,
            "shortDomain": ""
        })),
        None,
    )
    .await?;
    let root = parse_api_json(status, &body)?;
    map_api_error(&root, ErrorContext::Link)?;
    Ok(parse_download_info(&root))
}

fn parse_gb(value: &Value) -> Option<i64> {
    let gb = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().replace(',', ".").parse::<f64>().ok()?,
        _ => return None,
    };
    if !gb.is_finite() {
        return None;
    }
    Some((gb * GB_BYTES) as i64)
}

fn has_premium_object(root: &Value) -> bool {
    root.get("premium").is_some_and(Value::is_object)
}

async fn get_user_info(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
) -> Result<(u16, Value), PluginError> {
    let (status, body) = api_call(cx, profile, Method::Get, "/api/user/info", None, None).await?;
    let root = parse_api_json(status, &body)?;
    Ok((status, root))
}

async fn account_result_from_root(
    root: &Value,
    profile: &mut BrowserProfile,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let premium = root
        .get("premium")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::account_invalid("Turbobit login failed"))?;
    let status = premium
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if status.eq_ignore_ascii_case("banned") {
        return Err(
            PluginError::temp_unavailable("You have reached limit of premium downloads")
                .with_wait(Duration::from_secs(1800)),
        );
    }
    let mut account_type = AccountType::Free;
    let mut valid_until = None;
    let mut traffic_left = None;
    let mut traffic_max = None;
    if status.eq_ignore_ascii_case("active") {
        account_type = AccountType::Premium;
        valid_until = premium
            .get("expiredAt")
            .and_then(Value::as_str)
            .and_then(|raw| parse_datetime_ms(raw, TIME_FORMAT));
        if cx.env == PluginEnvironment::AccountCheck {
            let (premium_status, premium_body) =
                api_call(cx, profile, Method::Get, "/api/premium/info", None, None).await?;
            let premium_json = parse_api_json(premium_status, &premium_body)?;
            map_api_error(&premium_json, ErrorContext::Account)?;
            if !(200..300).contains(&premium_status) {
                return Err(PluginError::account_invalid(format!(
                    "Turbobit login failed: status {premium_status}"
                )));
            }
            if premium_json
                .get("banInfo")
                .is_some_and(|value| !value.is_null())
            {
                return Err(PluginError::defect("turbobit: account has banInfo"));
            }
            if let (Some(left), Some(limit)) = (
                premium_json.get("dayTrafficLeft").and_then(parse_gb),
                premium_json.get("dayTrafficLimit").and_then(parse_gb),
            ) {
                traffic_left = Some(left);
                traffic_max = Some(limit);
            }
            if let Some(expired) = premium_json
                .get("expiredAt")
                .and_then(Value::as_str)
                .and_then(|raw| parse_datetime_ms(raw, TIME_FORMAT))
            {
                valid_until = Some(expired);
            }
        }
    }
    Ok(AccountLoginResult {
        info: AccountInfo {
            hoster: HOST.to_string(),
            account_type,
            valid: true,
            concurrent_use_possible: true,
            valid_until,
            traffic_left,
            traffic_max,
            ..Default::default()
        },
        cookies: Some(profile.cookies.clone()),
        properties: BTreeMap::new(),
    })
}

fn captcha_driver_supported(driver: &str) -> bool {
    let lower = driver.to_ascii_lowercase();
    lower.starts_with("recaptcha") || lower.starts_with("turnstile")
}

#[async_trait]
impl HostPlugin for TurboBitNet {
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
        let fid = extract_fuid(&link.url)?;
        let mut profile = api_profile(&CookieJar::new());
        let (status, body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/download/info",
            Some(json!({
                "fileId": fid,
                "referrer": null,
                "site": null,
                "shortDomain": ""
            })),
            None,
        )
        .await?;
        if status == 404 {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        let root = parse_api_json(status, &body)?;
        if let Err(err) = map_api_error(&root, ErrorContext::Link) {
            if err.kind == PluginErrorKind::FileNotFound {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            return Err(err);
        }
        let info = parse_download_info(&root);
        apply_info_to_link(link, &info);
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        let mut profile = api_profile(&login.cookies);
        if !login.cookies.is_empty() {
            let cookie_root = match get_user_info(cx, &mut profile).await {
                Ok((status, root)) if (200..300).contains(&status) && has_premium_object(&root) => {
                    Some(root)
                }
                Ok(_) => None,
                Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                Err(_) => None,
            };
            if let Some(root) = cookie_root {
                return account_result_from_root(&root, &mut profile, cx).await;
            }
            profile.cookies.clear();
        }

        let username = login.account.username.trim().to_string();
        let password: String = login.password.expose_secret().chars().take(24).collect();
        let payload = json!({
            "email": username,
            "password": password,
            "captcha": true,
            "captchaResponse": "",
            "captchaIndex": 0
        });
        let (status, body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/auth/login",
            Some(payload),
            None,
        )
        .await?;
        let login_json = parse_api_json(status, &body)?;
        let needs_captcha = login_json.get("needCaptcha").and_then(Value::as_bool) == Some(true)
            || login_json.get("error_name").and_then(Value::as_str) == Some("invalid_captcha");
        if needs_captcha {
            let (captcha_status, captcha_body) =
                api_call(cx, &mut profile, Method::Get, "/api/captcha", None, None).await?;
            let captcha_json = parse_api_json(captcha_status, &captcha_body)?;
            map_api_error(&captcha_json, ErrorContext::Account)?;
            let driver = captcha_json
                .get("driver")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let public_key = captcha_json
                .get("publicKey")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !captcha_driver_supported(&driver) {
                return Err(PluginError::defect(format!(
                    "Unsupported captcha: {driver}"
                )));
            }
            return Err(PluginError::captcha_required(format!(
                "Turbobit login captcha required: driver={driver} siteKey={public_key} siteUrl=https://turbobit.net/login"
            )));
        }
        map_api_error(&login_json, ErrorContext::Account)?;
        if !(200..300).contains(&status) {
            return Err(PluginError::account_invalid(format!(
                "Turbobit login failed: status {status}"
            )));
        }
        let (user_status, user_body) =
            api_call(cx, &mut profile, Method::Get, "/api/user/info", None, None).await?;
        if user_status == 401 {
            return Err(PluginError::account_invalid("Turbobit login failed"));
        }
        let user_json = parse_api_json(user_status, &user_body)?;
        account_result_from_root(&user_json, &mut profile, cx).await
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if PREMIUM_REDIRECT_RE.is_match(&link.url) {
            return Ok(direct_spec(&link.url));
        }
        let fid = extract_fuid(&link.url)?;
        let mut profile = api_profile(&CookieJar::new());
        let info = post_download_info(cx, &mut profile, &fid).await?;
        if info.premium_only {
            return Err(PluginError::account_required(
                "Only downloadable for premium users",
            ));
        }
        if let (Some(size), Some(free_size)) = (info.size, info.free_download_size) {
            if size > free_size {
                return Err(PluginError::account_required(format!(
                    "Limit reached for free download of this file (only {free_size} bytes free traffic left for this file). You can download this file using a premium account."
                )));
            }
        }
        apply_info_to_link(link, &info);

        let (init_status, init_body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/download/free/init",
            Some(json!({ "fileId": fid })),
            None,
        )
        .await?;
        let init_json = parse_api_json(init_status, &init_body)?;
        map_api_error(&init_json, ErrorContext::Link)?;
        if let Some(delay) = init_json
            .get("ipBan")
            .and_then(|ban| ban.get("delay"))
            .and_then(value_as_i64)
        {
            return Err(PluginError::ip_blocked("Turbobit free download IP ban")
                .with_wait(Duration::from_secs(delay.max(0) as u64)));
        }

        let (captcha_status, captcha_body) =
            api_call(cx, &mut profile, Method::Get, "/api/captcha", None, None).await?;
        let captcha_json = parse_api_json(captcha_status, &captcha_body)?;
        map_api_error(&captcha_json, ErrorContext::Link)?;
        let driver = captcha_json
            .get("driver")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let index = captcha_json
            .get("index")
            .and_then(value_as_i64)
            .unwrap_or(0);
        let public_key = captcha_json
            .get("publicKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !captcha_driver_supported(&driver) {
            return Err(PluginError::defect(format!(
                "Unsupported captcha: {driver}"
            )));
        }
        link.properties
            .insert(CAPTCHA_INDEX_PROP.to_string(), json!(index));
        let Some(captcha_response) = link
            .properties
            .get(CAPTCHA_RESPONSE_PROP)
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string)
        else {
            return Err(PluginError::captcha_required(format!(
                "Turbobit captcha required: driver={driver} siteKey={public_key} siteUrl=https://turbobit.net/{fid}.html"
            )));
        };
        link.properties.remove(CAPTCHA_RESPONSE_PROP);
        link.properties.remove(CAPTCHA_INDEX_PROP);
        let (captcha_post_status, captcha_post_body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/download/free/captcha",
            Some(json!({
                "fileId": fid,
                "captchaResponse": captcha_response,
                "captchaIndex": index
            })),
            None,
        )
        .await?;
        let delay_json = parse_api_json(captcha_post_status, &captcha_post_body)?;
        map_api_error(&delay_json, ErrorContext::Link)?;
        let delay_secs = delay_json.get("delay").and_then(value_as_i64).unwrap_or(0);
        if delay_secs > 0 {
            tokio::select! {
                biased;
                _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                _ = tokio::time::sleep(Duration::from_secs(delay_secs as u64)) => {}
            }
        }

        let (prepare_status, prepare_body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/download/free/prepare",
            Some(json!({ "fileId": fid })),
            None,
        )
        .await?;
        let prepare_json = parse_api_json(prepare_status, &prepare_body)?;
        map_api_error(&prepare_json, ErrorContext::Link)?;

        let referer = format!("https://new.turbobit.net/download/started/{fid}");
        let (start_status, start_body) = api_call(
            cx,
            &mut profile,
            Method::Post,
            "/api/download/free/start",
            Some(json!({ "fileId": fid })),
            Some(&referer),
        )
        .await?;
        let start_json = parse_api_json(start_status, &start_body)?;
        map_api_error(&start_json, ErrorContext::Link)?;
        let download_url = start_json
            .get("downloadUrl")
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
            .ok_or_else(|| PluginError::defect("turbobit: start response missing downloadUrl"))?;
        let final_url = download_url.replace('%', "%25");
        let hash = md5_hash(&final_url);
        if let Some(hash) = &hash {
            link.hash_info = Some(hash.clone());
        }
        let mut spec = DownloadableSpec::new(final_url)
            .with_headers(vec![("Referer".to_string(), String::new())]);
        spec.filename = info.name;
        spec.size = info.size;
        spec.resumeable = true;
        spec.max_chunks = 1;
        spec.hash_info = hash;
        Ok(spec)
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if !account.is_premium() {
            return self.handle_free(link, cx).await;
        }
        if PREMIUM_REDIRECT_RE.is_match(&link.url) {
            return Ok(direct_spec(&link.url));
        }
        let fid = extract_fuid(&link.url)?;
        let mut profile = api_profile(&CookieJar::new());
        let info = post_download_info(cx, &mut profile, &fid).await?;
        if let Some(raw_url) = info.download_urls.first() {
            let final_url = raw_url.replace('%', "%25");
            apply_info_to_link(link, &info);
            let hash = md5_hash(&final_url);
            if let Some(hash) = &hash {
                link.hash_info = Some(hash.clone());
            }
            let mut spec = DownloadableSpec::new(final_url)
                .with_headers(vec![("Referer".to_string(), String::new())]);
            spec.filename = info.name;
            spec.size = info.size;
            spec.resumeable = true;
            spec.max_chunks = 1;
            spec.hash_info = hash;
            return Ok(spec);
        }
        if info.premium == Some(true) {
            Err(PluginError::defect(
                "turbobit: premium download info missing downloadUrls",
            ))
        } else {
            Err(PluginError::account_required(
                "Turbobit premium download requires account session cookies not exposed on AccountHandle",
            ))
        }
    }

    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        true
    }

    fn timegap_between_connections(&self) -> Duration {
        Duration::from_millis(500)
    }
}

#[cfg(test)]
mod tests {
    use rd_core::AccountId;
    use rd_http::{Cookie, Method};
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, MockPluginContext, PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind, SecretString};
    use serde_json::json;

    use super::*;

    const FILE_URL: &str = "https://turbobit.net/d1ytuwnmidpz.html";
    const INFO_URL: &str = "https://app.turbobit.net/api/download/info";
    const LOGIN_URL: &str = "https://app.turbobit.net/api/auth/login";
    const USER_INFO_URL: &str = "https://app.turbobit.net/api/user/info";
    const PREMIUM_INFO_URL: &str = "https://app.turbobit.net/api/premium/info";
    const CAPTCHA_URL: &str = "https://app.turbobit.net/api/captcha";
    const FREE_INIT_URL: &str = "https://app.turbobit.net/api/download/free/init";
    const FREE_CAPTCHA_URL: &str = "https://app.turbobit.net/api/download/free/captcha";
    const FREE_PREPARE_URL: &str = "https://app.turbobit.net/api/download/free/prepare";
    const FREE_START_URL: &str = "https://app.turbobit.net/api/download/free/start";
    const INFO_JSON: &str = r#"{"file":{"id":"d1ytuwnmidpz","name":"x.bin","size":8156183},"premium":false,"freeDownloadSize":null,"premiumOnlyDownload":false}"#;
    const CAPTCHA_JSON: &str = r#"{"driver":"turnstile","index":0,"publicKey":"0xKEY"}"#;

    fn plugin() -> TurboBitNet {
        TurboBitNet::new()
    }

    fn harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(HOST), env)
    }

    fn login(user: &str, pass: &str) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), HOST, user, AccountType::Unknown),
            password: SecretString::new(pass.to_string()),
            cookies: CookieJar::new(),
        }
    }

    fn recorded_body(request: &rd_http::RecordedRequest) -> Value {
        serde_json::from_slice(request.body.as_deref().expect("request body"))
            .expect("json request body")
    }

    #[test]
    fn manifest_validates_and_matches_configured_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster(HOST));
        for raw in [
            "https://turbobit.net/d1ytuwnmidpz.html",
            "https://www.turbobit.ru/abc123/name.zip.html",
            "https://new.turbobit.net/download/free/ge4q0s9yu2ky",
            "https://turbobit.net/download/redirect/ABC/abc123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://turbobit.com/abc.html",
            "https://turbobit.net/",
            "https://example.test/abc.html",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should reject {raw}"
            );
        }
    }

    #[test]
    fn extract_fuid_preserves_legacy_order_and_case() {
        assert_eq!(
            extract_fuid("https://turbobit.net/d1ytuwnmidpz.html").expect("standard"),
            "d1ytuwnmidpz"
        );
        assert_eq!(
            extract_fuid("https://www.turbobit.ru/abc123/name.zip.html").expect("filename path"),
            "abc123"
        );
        assert_eq!(
            extract_fuid("https://new.turbobit.net/download/free/ge4q0s9yu2ky").expect("free"),
            "ge4q0s9yu2ky"
        );
        assert_eq!(
            extract_fuid("https://turbobit.net/download/redirect/ABC/abc123").expect("redirect"),
            "abc123"
        );
        for url in ["https://turbobit.net/", "https://turbobit.net/!!!"] {
            let err = extract_fuid(url).expect_err("missing id");
            assert_eq!(err.kind, PluginErrorKind::PluginDefect);
            assert_eq!(err.message, "turbobit: file id missing");
        }
    }

    #[tokio::test]
    async fn check_link_online_reads_file_info_and_request_body() {
        let harness = harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(
                r#"{"file":{"id":"d1ytuwnmidpz","name":"makko - Deine Schuld 2026.zip","size":8156183},"premium":false,"freeDownloadSize":null,"premiumOnlyDownload":false}"#,
            ),
        );
        let mut link = harness.link(FILE_URL);
        let availability = harness
            .check_link(&plugin(), &mut link, None)
            .await
            .expect("online");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "makko - Deine Schuld 2026.zip");
        assert_eq!(link.size, Some(8156183));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Post);
        assert_eq!(recorded[0].url.as_str(), INFO_URL);
        assert_eq!(
            recorded_body(&recorded[0]),
            json!({
                "fileId": "d1ytuwnmidpz",
                "referrer": null,
                "site": null,
                "shortDomain": ""
            })
        );
        assert_eq!(recorded[0].header("accept"), Some(API_ACCEPT));
        assert_eq!(recorded[0].header("content-type"), Some("application/json"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_offline_maps_404_to_offline() {
        let harness = harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::new(404)
                .text(r#"{"error_name":"file_is_not_available_for_download","data":[]}"#),
        );
        let mut link = harness.link(FILE_URL);
        let availability = harness
            .check_link(&plugin(), &mut link, None)
            .await
            .expect("offline without error");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn free_download_returns_captcha_requirement_and_keeps_index() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(INFO_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_INIT_URL,
            FixtureResponse::ok().text("{}"),
        );
        harness.expect(
            Method::Get,
            CAPTCHA_URL,
            FixtureResponse::ok().text(CAPTCHA_JSON),
        );
        let mut link = harness.link(FILE_URL);
        let err = harness
            .handle(&plugin(), &mut link, None)
            .await
            .expect_err("captcha required");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        assert!(err.message.contains("turnstile"));
        assert!(err.message.contains("0xKEY"));
        assert!(err
            .message
            .contains("https://turbobit.net/d1ytuwnmidpz.html"));
        assert_eq!(link.properties.get(CAPTCHA_INDEX_PROP), Some(&json!(0)));
        assert!(!link.properties.contains_key(CAPTCHA_RESPONSE_PROP));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn free_download_resumes_after_captcha_token() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(INFO_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_INIT_URL,
            FixtureResponse::ok().text("{}"),
        );
        harness.expect(
            Method::Get,
            CAPTCHA_URL,
            FixtureResponse::ok().text(CAPTCHA_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_CAPTCHA_URL,
            FixtureResponse::ok().text(r#"{"delay":0}"#),
        );
        harness.expect(
            Method::Post,
            FREE_PREPARE_URL,
            FixtureResponse::ok().text(r#"{"success":true}"#),
        );
        harness.expect(
            Method::Post,
            FREE_START_URL,
            FixtureResponse::ok().text(
                r#"{"downloadUrl":"https://dl.turbobit.net/file?md5=d41d8cd98f00b204e9800998ecf8427e&x=1","file":{"name":"x.bin","size":8156183}}"#,
            ),
        );
        let mut link = harness.link(FILE_URL);
        link.properties
            .insert(CAPTCHA_RESPONSE_PROP.to_string(), json!("TOKEN"));
        let spec = harness
            .handle(&plugin(), &mut link, None)
            .await
            .expect("free download spec");
        let expected_url = "https://dl.turbobit.net/file?md5=d41d8cd98f00b204e9800998ecf8427e&x=1";
        assert_eq!(spec.url, expected_url);
        assert_eq!(spec.filename, Some("x.bin".to_string()));
        assert_eq!(spec.size, Some(8156183));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(spec.headers, vec![("Referer".to_string(), String::new())]);
        let expected_hash = HashInfo {
            kind: HashKind::Md5,
            hex: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            trustworthy: true,
            forced: false,
        };
        assert_eq!(spec.hash_info, Some(expected_hash.clone()));
        assert_eq!(link.hash_info, Some(expected_hash));
        assert!(!link.properties.contains_key(CAPTCHA_RESPONSE_PROP));
        assert!(!link.properties.contains_key(CAPTCHA_INDEX_PROP));

        let recorded = harness.recorded();
        let captcha_post = recorded
            .iter()
            .find(|req| req.url.as_str() == FREE_CAPTCHA_URL)
            .expect("captcha post recorded");
        assert_eq!(
            recorded_body(captcha_post),
            json!({
                "fileId": "d1ytuwnmidpz",
                "captchaResponse": "TOKEN",
                "captchaIndex": 0
            })
        );
        let start_req = recorded
            .iter()
            .find(|req| req.url.as_str() == FREE_START_URL)
            .expect("start recorded");
        assert_eq!(
            start_req.header("referer"),
            Some("https://new.turbobit.net/download/started/d1ytuwnmidpz")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn free_download_rejects_premium_only_and_size_limit() {
        let premium_only = harness(PluginEnvironment::Download);
        premium_only.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok()
                .text(r#"{"file":{"name":"x","size":10},"premiumOnlyDownload":true}"#),
        );
        let mut link = premium_only.link(FILE_URL);
        let err = premium_only
            .handle(&plugin(), &mut link, None)
            .await
            .expect_err("premium only");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert_eq!(err.message, "Only downloadable for premium users");
        premium_only.assert_all_consumed();

        let size_limit = harness(PluginEnvironment::Download);
        size_limit.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(r#"{"file":{"name":"x","size":100},"freeDownloadSize":50}"#),
        );
        let mut link = size_limit.link(FILE_URL);
        let err = size_limit
            .handle(&plugin(), &mut link, None)
            .await
            .expect_err("size limit");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert!(err.message.contains(
            "Limit reached for free download of this file (only 50 bytes free traffic left for this file). You can download this file using a premium account."
        ));
        size_limit.assert_all_consumed();
    }

    #[tokio::test]
    async fn free_download_maps_ip_ban_delay() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(INFO_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_INIT_URL,
            FixtureResponse::ok().text(r#"{"ipBan":{"delay":120}}"#),
        );
        let mut link = harness.link(FILE_URL);
        let err = harness
            .handle(&plugin(), &mut link, None)
            .await
            .expect_err("ip ban");
        assert_eq!(err.kind, PluginErrorKind::IpBlocked);
        assert_eq!(err.message, "Turbobit free download IP ban");
        assert_eq!(err.wait, Some(Duration::from_secs(120)));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn free_download_invalid_captcha_error_removes_response_prop() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(INFO_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_INIT_URL,
            FixtureResponse::ok().text("{}"),
        );
        harness.expect(
            Method::Get,
            CAPTCHA_URL,
            FixtureResponse::ok().text(CAPTCHA_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_CAPTCHA_URL,
            FixtureResponse::new(422).text(r#"{"error_name":"invalid_captcha","data":[]}"#),
        );
        let mut link = harness.link(FILE_URL);
        link.properties
            .insert(CAPTCHA_RESPONSE_PROP.to_string(), json!("TOKEN"));
        let err = harness
            .handle(&plugin(), &mut link, None)
            .await
            .expect_err("invalid captcha");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        assert_eq!(err.message, "Invalid captcha");
        assert!(!link.properties.contains_key(CAPTCHA_RESPONSE_PROP));
        assert!(!link.properties.contains_key(CAPTCHA_INDEX_PROP));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn login_parses_premium_traffic_and_returns_cookies() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Post,
            LOGIN_URL,
            FixtureResponse::ok()
                .set_cookie("session=abc; Path=/; HttpOnly")
                .text("{}"),
        );
        mock.expect(
            Method::Get,
            USER_INFO_URL,
            FixtureResponse::ok()
                .text(r#"{"premium":{"status":"active","expiredAt":"2030-01-02 03:04:05"}}"#),
        );
        mock.expect(
            Method::Get,
            PREMIUM_INFO_URL,
            FixtureResponse::ok().text(
                r#"{"dayTrafficLeft":"1.5","dayTrafficLimit":"10","expiredAt":"2030-01-02 03:04:05"}"#,
            ),
        );
        let password = "123456789012345678901234567890";
        let result = plugin()
            .fetch_account_info(login(" user@example.com ", password), &mock.context())
            .await
            .expect("login success");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.traffic_left, Some(1_610_612_736));
        assert_eq!(result.info.traffic_max, Some(10_737_418_240));
        assert_eq!(
            result.info.valid_until,
            parse_datetime_ms("2030-01-02 03:04:05", "%Y-%m-%d %H:%M:%S")
        );
        assert!(result.info.valid);
        assert!(result.info.concurrent_use_possible);
        let cookies = result.cookies.expect("cookies returned");
        assert!(cookies
            .cookies()
            .iter()
            .any(|cookie| cookie.key == "session" && cookie.value == "abc"));
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 3);
        let login_body = recorded_body(&recorded[0]);
        assert_eq!(
            login_body.get("email").and_then(Value::as_str),
            Some("user@example.com")
        );
        assert_eq!(
            login_body.get("password").and_then(Value::as_str),
            Some("123456789012345678901234")
        );
        assert_eq!(
            login_body.get("captcha").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            login_body.get("captchaResponse").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            login_body.get("captchaIndex").and_then(value_as_i64),
            Some(0)
        );
        assert!(recorded[1]
            .header("cookie")
            .is_some_and(|cookie| cookie.contains("session=abc")));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn login_maps_password_incorrect_to_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Post,
            LOGIN_URL,
            FixtureResponse::new(422).text(r#"{"error_name":"password_incorrect","data":[]}"#),
        );
        let err = plugin()
            .fetch_account_info(login("user@example.com", "secret"), &mock.context())
            .await
            .expect_err("password incorrect");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(err.message, "Password incorrect");
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn login_captcha_reports_driver_and_site_key() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Post,
            LOGIN_URL,
            FixtureResponse::ok().text(r#"{"needCaptcha":true}"#),
        );
        mock.expect(
            Method::Get,
            CAPTCHA_URL,
            FixtureResponse::ok()
                .text(r#"{"driver":"turnstile","index":0,"publicKey":"0xLOGINKEY"}"#),
        );
        let err = plugin()
            .fetch_account_info(login("user@example.com", "secret"), &mock.context())
            .await
            .expect_err("login captcha");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        assert!(err.message.contains("turnstile"));
        assert!(err.message.contains("0xLOGINKEY"));
        assert!(err.message.contains("https://turbobit.net/login"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn login_accepts_stored_cookie_without_post() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            Method::Get,
            USER_INFO_URL,
            FixtureResponse::ok().text(r#"{"premium":{"status":"free"}}"#),
        );
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("session", "abc", "app.turbobit.net"));
        let login = AccountLogin {
            account: AccountHandle::new(
                AccountId(1),
                HOST,
                "user@example.com",
                AccountType::Unknown,
            ),
            password: SecretString::new("secret".to_string()),
            cookies,
        };
        let result = plugin()
            .fetch_account_info(login, &mock.context())
            .await
            .expect("cookie login");
        assert_eq!(result.info.account_type, AccountType::Free);
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[0].url.as_str(), USER_INFO_URL);
        assert!(recorded[0]
            .header("cookie")
            .is_some_and(|cookie| cookie.contains("session=abc")));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn premium_download_uses_first_download_url() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok()
                .text(r#"{"premium":true,"downloadUrls":["https://a.test/1","https://b.test/2"]}"#),
        );
        let account = harness.account(HOST, AccountType::Premium);
        let mut link = harness.link(FILE_URL);
        let spec = harness
            .handle(&plugin(), &mut link, Some(&account))
            .await
            .expect("premium spec");
        assert_eq!(spec.url, "https://a.test/1");
        assert_eq!(spec.headers, vec![("Referer".to_string(), String::new())]);
        assert!(spec.resumeable);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn premium_download_without_urls_reports_account_handle_limit() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(r#"{"premium":false}"#),
        );
        let account = harness.account(HOST, AccountType::Premium);
        let mut link = harness.link(FILE_URL);
        let err = harness
            .handle(&plugin(), &mut link, Some(&account))
            .await
            .expect_err("missing download urls");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert!(err.message.contains("AccountHandle"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn premium_download_missing_urls_with_premium_true_is_defect() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(r#"{"premium":true}"#),
        );
        let account = harness.account(HOST, AccountType::Premium);
        let mut link = harness.link(FILE_URL);
        let err = harness
            .handle(&plugin(), &mut link, Some(&account))
            .await
            .expect_err("defect");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(
            err.message,
            "turbobit: premium download info missing downloadUrls"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn premium_redirect_url_returns_direct_spec() {
        let harness = harness(PluginEnvironment::Download);
        let mut link = harness.link("https://turbobit.net/download/redirect/ABC/abc123");
        let spec = harness
            .handle(&plugin(), &mut link, None)
            .await
            .expect("direct spec");
        assert_eq!(spec.url, link.url);
        assert_eq!(spec.headers, vec![("Referer".to_string(), String::new())]);
        assert!(spec.resumeable);
        assert_eq!(harness.recorded().len(), 0);
    }

    #[tokio::test]
    async fn free_account_dispatch_reaches_free_captcha_flow() {
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            INFO_URL,
            FixtureResponse::ok().text(INFO_JSON),
        );
        harness.expect(
            Method::Post,
            FREE_INIT_URL,
            FixtureResponse::ok().text("{}"),
        );
        harness.expect(
            Method::Get,
            CAPTCHA_URL,
            FixtureResponse::ok().text(CAPTCHA_JSON),
        );
        let account = harness.account(HOST, AccountType::Free);
        let mut link = harness.link(FILE_URL);
        let err = harness
            .handle(&plugin(), &mut link, Some(&account))
            .await
            .expect_err("free flow captcha");
        assert_eq!(err.kind, PluginErrorKind::CaptchaRequired);
        assert!(err.message.contains("turnstile"));
        assert!(harness
            .recorded()
            .iter()
            .any(|req| req.url.as_str() == FREE_INIT_URL));
        harness.assert_all_consumed();
    }
}
