//! `RapidGatorNet` hoster port (`jd/plugins/hoster/RapidGatorNet.java`).

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::hosters::common::{
    body_text, encode_form, hoster_manifest, login_profile, parse_json, send, value_as_i64,
};
use crate::html;

const HOST: &str = "rapidgator.net";
const API_BASE: &str = "https://rapidgator.net/api/v2";
const API_SESSION_MAX_AGE_MS: i64 = 45 * 60 * 1000;

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn rapidgator_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:rapidgator.net",
        "RapidGatorNet",
        &[
            "rapidgator.net",
            "*.rapidgator.net",
            "rapidgator.asia",
            "*.rapidgator.asia",
            "rg.to",
            "*.rg.to",
        ],
        &[
            r"(?i)^https?://(?:www\.)?(?:rapidgator\.net|rapidgator\.asia|rg\.to)/file/([a-z0-9]{32}(?:/[^/<>]+\.html)?|\d+(?:/[^/<>]+\.html)?)$",
        ],
        features(),
    )
}

static FILE_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/file/([a-z0-9]{32}|\d+)").expect("rapidgator fid regex valid")
});
static PREMIUM_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Premium till\s*(\d{4}-\d{2}-\d{2})|Premium services will end on\s*(\d{4}-\d{2}-\d{2})",
    )
    .expect("rapidgator date regex valid")
});
static TRAFFIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#">Bandwith available</td><td>([^<>"]*?) of\s*([^<>"]*?)<"#)
        .expect("rapidgator traffic regex valid")
});

pub struct RapidgatorPlugin {
    id: PluginId,
}

impl RapidgatorPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for RapidgatorPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn file_id(link: &DownloadLink) -> Option<String> {
    FILE_ID_RE
        .captures(&link.url)
        .map(|caps| caps[1].to_string())
}

fn has_cookie(profile: &BrowserProfile, name: &str) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == name
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("deleted")
            && (cookie.matches_host(HOST) || cookie.matches_host(&format!("www.{HOST}")))
    })
}

fn prop_i64(properties: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    properties.get(key).and_then(value_as_i64)
}

struct ApiResponse {
    response: serde_json::Map<String, Value>,
    session: Option<String>,
}

fn api_error_from(entries: &serde_json::Map<String, Value>) -> Option<PluginError> {
    let status = entries
        .get("status")
        .or_else(|| entries.get("response_status"))
        .and_then(value_as_i64)
        .unwrap_or(200);
    let error_message = entries
        .get("response_details")
        .or_else(|| entries.get("details"))
        .or_else(|| entries.get("error"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let response_null = entries.get("response").is_some_and(Value::is_null);
    let success = entries.get("success").and_then(Value::as_bool);
    let has_error = !error_message.is_empty() || status != 200 || success == Some(false);
    if !has_error && (response_null || entries.get("response").is_some()) {
        return None;
    }
    if error_message.is_empty() && status == 200 && success == Some(true) {
        return None;
    }
    let text = error_message.to_string();
    let err = if status == 423 || text.contains("Exceeded traffic") {
        PluginError::temp_unavailable("RapidGator reached daily download limit")
            .with_wait(Duration::from_secs(300))
    } else if text.contains("Denied by IP") {
        PluginError::temp_unavailable("RapidGator denied by IP")
            .with_wait(Duration::from_secs(7200))
    } else if text.contains("Please wait") {
        PluginError::temp_unavailable("RapidGator frequent logins, please wait")
            .with_wait(Duration::from_secs(300))
    } else if text.contains("User is not PREMIUM")
        || text.contains("This file can be downloaded by premium only")
        || text.contains("You can download files up to")
    {
        PluginError::account_required(text)
    } else if status == 401
        || text.contains("Login or password is wrong")
        || text.contains("Error e-mail or password")
        || text.contains("Wrong e-mail or password")
        || text.contains("Password cannot be blank")
        || text.contains("User is FROZEN")
        || text.contains("ACCOUNT LOCKED FOR VIOLATION")
        || text.contains("Parameter login or password is missing")
        || text.contains("Session not exist")
        || text.contains("Session doesn't exist")
        || text.contains("Session not found")
    {
        PluginError::account_invalid(if text.is_empty() {
            "RapidGator invalid credentials".to_string()
        } else {
            text
        })
    } else if text.contains("unusual Ip address") {
        PluginError::temp_unavailable("RapidGator login from unusual IP: confirm via email link")
            .with_wait(Duration::from_secs(60))
    } else if status == 404 {
        PluginError::file_not_found("RapidGator file not found")
    } else if status == 500 {
        PluginError::temp_unavailable("RapidGator server error 500")
            .with_wait(Duration::from_secs(300))
    } else if status == 503 {
        PluginError::temp_unavailable("RapidGator service unavailable 503")
            .with_wait(Duration::from_secs(1800))
    } else {
        PluginError::temp_unavailable(if text.is_empty() {
            "RapidGator API error".to_string()
        } else {
            text
        })
        .with_wait(Duration::from_secs(60))
    };
    Some(err)
}

async fn call_api(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<ApiResponse, PluginError> {
    let response = send(cx, profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if status == 401 {
        return Err(PluginError::account_invalid("RapidGator API returned 401"));
    }
    let parsed = parse_json("rapidgator", &body)?;
    let Some(entries) = parsed.as_object() else {
        return Err(PluginError::defect("rapidgator: unexpected API response"));
    };
    let session = entries
        .get("response")
        .and_then(Value::as_object)
        .and_then(|response| {
            response
                .get("session_id")
                .or_else(|| response.get("token"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    if let Some(err) = api_error_from(entries) {
        return Err(err);
    }
    let response_map = entries
        .get("response")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| entries.clone());
    Ok(ApiResponse {
        response: response_map,
        session: session.or_else(|| {
            entries
                .get("session_id")
                .or_else(|| entries.get("token"))
                .and_then(Value::as_str)
                .map(str::to_string)
        }),
    })
}

async fn fetch_user_info(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    token: &str,
) -> Result<serde_json::Map<String, Value>, PluginError> {
    let mut url = Url::parse(&format!("{API_BASE}/user/info"))
        .map_err(|_| PluginError::defect("rapidgator: invalid api url"))?;
    url.query_pairs_mut().append_pair("token", token);
    Ok(call_api(cx, profile, url).await?.response)
}

fn parse_user_info(
    user_map: &serde_json::Map<String, Value>,
    session: &str,
    now_ms: i64,
) -> rd_core::AccountInfo {
    let premium = user_map
        .get("is_premium")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut traffic_left = None;
    let mut traffic_max = None;
    let mut valid_until = None;
    if premium {
        if let Some(traffic) = user_map.get("traffic").and_then(Value::as_object) {
            traffic_left = traffic.get("left").and_then(value_as_i64);
            traffic_max = traffic.get("total").and_then(value_as_i64);
        }
        if let Some(end_secs) = user_map.get("premium_end_time").and_then(value_as_i64) {
            valid_until = Some(
                end_secs
                    .saturating_mul(1000)
                    .saturating_add(24 * 60 * 60 * 1000),
            );
        }
    }
    let _ = (session, now_ms);
    rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type: if premium {
            AccountType::Premium
        } else {
            AccountType::Free
        },
        valid: true,
        traffic_left: if premium { traffic_left } else { None },
        traffic_max: if premium { traffic_max } else { None },
        valid_until,
        max_simultaneous_downloads: if premium { None } else { Some(1) },
        concurrent_use_possible: true,
        ..Default::default()
    }
}

async fn fetch_api(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let now_ms = cx.clock.now_ms();
    let properties = &login.account.properties;
    if let Some(last) = prop_i64(properties, "lastPleaseWait") {
        let remaining = 5 * 60 * 1000 - (now_ms - last);
        if remaining > 5000 {
            return Err(
                PluginError::temp_unavailable("RapidGator frequent logins, please wait")
                    .with_wait(Duration::from_millis(remaining as u64)),
            );
        }
    }
    let mut profile = login_profile(&Default::default());
    let mut new_props = BTreeMap::new();
    let existing_session = properties
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    if let Some(session_id) = existing_session {
        let created = prop_i64(properties, "session_create").unwrap_or(0);
        if created > 0 && now_ms - created < API_SESSION_MAX_AGE_MS {
            match fetch_user_info(cx, &mut profile, session_id).await {
                Ok(response) => {
                    if response.contains_key("user") || response.contains_key("storage") {
                        new_props.insert(
                            "session_id".to_string(),
                            Value::String(session_id.to_string()),
                        );
                        if created > 0 {
                            new_props.insert("session_create".to_string(), Value::from(created));
                        }
                        let user = response
                            .get("user")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                        return Ok(AccountLoginResult {
                            info: parse_user_info(&user, session_id, now_ms),
                            cookies: None,
                            properties: new_props,
                        });
                    }
                }
                Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                Err(_) => {}
            }
        }
    }
    let mut url = Url::parse(&format!("{API_BASE}/user/login"))
        .map_err(|_| PluginError::defect("rapidgator: invalid api url"))?;
    url.query_pairs_mut()
        .append_pair("login", login.account.username.trim())
        .append_pair("password", login.password.expose_secret());
    let login_resp = call_api(cx, &mut profile, url).await.inspect_err(|err| {
        if err.message.contains("frequent logins") {
            new_props.insert("lastPleaseWait".to_string(), Value::from(now_ms));
        }
    })?;
    let session_id = login_resp
        .session
        .or_else(|| {
            login_resp
                .response
                .get("session_id")
                .or_else(|| login_resp.response.get("token"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| PluginError::temp_unavailable("RapidGator failed to find sessionID"))?;
    new_props.insert("session_id".to_string(), Value::String(session_id.clone()));
    new_props.insert("session_create".to_string(), Value::from(now_ms));
    let response = if login_resp.response.contains_key("user") {
        login_resp.response
    } else {
        fetch_user_info(cx, &mut profile, &session_id).await?
    };
    let user = response
        .get("user")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("rapidgator: missing user info"))?;
    Ok(AccountLoginResult {
        info: parse_user_info(user, &session_id, now_ms),
        cookies: None,
        properties: new_props,
    })
}

async fn website_account_page(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
) -> Result<String, PluginError> {
    let url = Url::parse("https://rapidgator.net/profile/index").unwrap();
    let response = send(cx, profile, RequestSpec::get(url)).await?;
    body_text(cx, response).await
}

async fn fetch_website(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let mut profile = login_profile(&login.cookies);
    let mut logged_in = false;
    if !profile.cookies.is_empty() {
        if let Ok(page) = website_account_page(cx, &mut profile).await {
            if has_cookie(&profile, "user__") || page.contains("auth/logout\"") {
                logged_in = true;
                let info = parse_website_info(&page);
                if info.account_type != AccountType::Unknown {
                    return Ok(AccountLoginResult {
                        info,
                        cookies: Some(profile.cookies),
                        properties: BTreeMap::new(),
                    });
                }
            }
        }
        profile.cookies.clear();
    }
    if !logged_in {
        let login_url = Url::parse("https://rapidgator.net/auth/login").unwrap();
        let response = send(cx, &mut profile, RequestSpec::get(login_url.clone())).await?;
        let page = body_text(cx, response).await?;
        let Some(form) = html::extract_form(&page) else {
            return Err(PluginError::defect(
                "rapidgator: website login form missing",
            ));
        };
        if page.contains("cf-turnstile") || page.contains("LoginForm[verifyCode]") {
            return Err(PluginError::captcha_required(
                "RapidGator website login requires captcha",
            ));
        }
        let mut fields = form.inputs;
        let mut set = |name: &str, value: String| {
            if let Some(slot) = fields.iter_mut().find(|(key, _)| key == name) {
                slot.1 = value;
            } else {
                fields.push((name.to_string(), value));
            }
        };
        set(
            "LoginForm[email]",
            login.account.username.trim().to_string(),
        );
        set(
            "LoginForm[password]",
            login.password.expose_secret().to_string(),
        );
        let action = html::resolve_url(&login_url, &form.action)
            .unwrap_or_else(|| "https://rapidgator.net/auth/login".to_string());
        let action_url = Url::parse(&action)
            .map_err(|_| PluginError::defect("rapidgator: invalid login action"))?;
        let spec = RequestSpec::post(action_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(encode_form(&fields));
        let response = send(cx, &mut profile, spec).await?;
        let body = body_text(cx, response).await?;
        if body.contains("Wrong e-mail or password") {
            return Err(PluginError::account_invalid(
                "RapidGator wrong e-mail or password",
            ));
        }
        if body.contains("twoStepAuthCode") || body.contains("Invalid auth code") {
            return Err(PluginError::account_required(
                "RapidGator website login requires 2FA code",
            ));
        }
        if !(has_cookie(&profile, "user__") || body.contains("auth/logout\"")) {
            return Err(PluginError::account_invalid(
                "RapidGator website login failed",
            ));
        }
    }
    let page = website_account_page(cx, &mut profile).await?;
    Ok(AccountLoginResult {
        info: parse_website_info(&page),
        cookies: Some(profile.cookies),
        properties: BTreeMap::new(),
    })
}

fn parse_size(raw: &str) -> Option<i64> {
    let lower = raw.trim().to_ascii_lowercase();
    let (number, multiplier) = if let Some(n) = lower.strip_suffix("tb") {
        (n, 1024_i64 * 1024 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1024_i64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024_i64 * 1024)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024_i64)
    } else {
        (lower.as_str(), 1)
    };
    let value = number.trim().replace(',', ".").parse::<f64>().ok()?;
    Some((value * multiplier as f64).round() as i64)
}

fn parse_website_info(page: &str) -> rd_core::AccountInfo {
    let mut valid_until = None;
    if let Some(caps) = PREMIUM_DATE_RE.captures(page) {
        let date = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str());
        if let Some(ms) =
            date.and_then(|d| crate::hosters::common::parse_date_end_of_day_ms(d, "%Y-%m-%d"))
        {
            valid_until = Some(ms);
        }
    }
    let premium = valid_until.is_some();
    let mut traffic_left = None;
    let mut traffic_max = None;
    if let Some(caps) = TRAFFIC_RE.captures(page) {
        let left = parse_size(&caps[1]);
        let max = parse_size(&caps[2]);
        if let (Some(left), Some(max)) = (left, max) {
            traffic_left = Some(left);
            traffic_max = Some(max);
        }
    }
    rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type: if premium {
            AccountType::Premium
        } else {
            AccountType::Free
        },
        valid: true,
        traffic_left: if premium { traffic_left } else { None },
        traffic_max: if premium { traffic_max } else { None },
        valid_until,
        max_simultaneous_downloads: if premium { None } else { Some(1) },
        concurrent_use_possible: true,
        ..Default::default()
    }
}

#[async_trait]
impl HostPlugin for RapidgatorPlugin {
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
        let Ok(url) = Url::parse(&link.url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut profile = login_profile(&Default::default());
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        let offline = body.contains("File not found")
            || body.contains("This file has been removed")
            || body.contains("deleted");
        match status {
            200..=299 if !offline => {
                link.availability = Availability::Online;
                if let Some(name) = html::parse_filename(&body) {
                    link.name = name;
                }
                if let Some(size) = html::parse_file_size(&body) {
                    link.size = Some(size);
                }
                Ok(Availability::Online)
            }
            404 | 410 => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            200..=299 => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            _ => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        match fetch_api(&login, cx).await {
            Ok(result) => Ok(result),
            Err(err)
                if matches!(
                    err.kind,
                    PluginErrorKind::Stopped
                        | PluginErrorKind::AccountInvalid
                        | PluginErrorKind::AccountRequired
                ) =>
            {
                Err(err)
            }
            Err(api_err) => match fetch_website(&login, cx).await {
                Ok(result) => Ok(result),
                Err(web_err) if web_err.kind == PluginErrorKind::Stopped => Err(web_err),
                Err(_) => Err(api_err),
            },
        }
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::captcha_required(
            "RapidGator free download requires captcha flow not ported",
        ))
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some(fid) = file_id(link) else {
            return Err(PluginError::defect("rapidgator: missing file id"));
        };
        let Some(token) = account
            .properties
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Err(PluginError::account_required(
                "RapidGator premium download needs an active API session",
            ));
        };
        let mut url = Url::parse(&format!("{API_BASE}/file/download"))
            .map_err(|_| PluginError::defect("rapidgator: invalid api url"))?;
        url.query_pairs_mut()
            .append_pair("token", token)
            .append_pair("file_id", &fid);
        let mut profile = login_profile(&Default::default());
        let response = call_api(cx, &mut profile, url).await?;
        let direct = response
            .response
            .get("download_url")
            .or_else(|| response.response.get("url"))
            .and_then(Value::as_str)
            .filter(|value| value.starts_with("http"))
            .ok_or_else(|| PluginError::defect("rapidgator: missing download_url"))?;
        Ok(DownloadableSpec::new(direct.to_string()).with_filename(link.name.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_plugin_api::testkit::{FixtureResponse, MockPluginContext};
    use rd_plugin_api::{PluginEnvironment, SecretString};

    const FID: &str = "0123456789abcdef0123456789abcdef";

    fn plugin() -> RapidgatorPlugin {
        RapidgatorPlugin::new()
    }

    fn login(pass: &str, properties: BTreeMap<String, Value>) -> AccountLogin {
        let mut handle =
            AccountHandle::new(AccountId(1), HOST, "user@example.com", AccountType::Unknown);
        handle.properties = properties;
        AccountLogin {
            account: handle,
            password: SecretString::new(pass.to_string()),
            cookies: Default::default(),
        }
    }

    #[tokio::test]
    async fn api_login_stores_session_and_parses_premium_info() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://rapidgator.net/api/v2/user/login*",
            FixtureResponse::ok().text(
                r#"{"response":{"session_id":"sess123","user":{"is_premium":true,"traffic":{"left":500,"total":1000},"premium_end_time":1800000000},"storage":{"total":100,"left":40}},"success":true,"status":200}"#,
            ),
        );
        let result = plugin()
            .fetch_account_info(login("secret", BTreeMap::new()), &mock.context())
            .await
            .expect("rapidgator login ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.traffic_left, Some(500));
        assert_eq!(result.info.traffic_max, Some(1000));
        assert_eq!(
            result.info.valid_until,
            Some(1_800_000_000_000 + 24 * 60 * 60 * 1000)
        );
        assert_eq!(
            result.properties.get("session_id"),
            Some(&Value::String("sess123".to_string()))
        );
        assert!(result.properties.contains_key("session_create"));
        let recorded = mock.mock_http().recorded();
        let query = recorded[0].url.query().unwrap_or_default();
        assert!(query.contains("login=user%40example.com"));
        assert!(query.contains("password=secret"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn api_invalid_credentials_are_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://rapidgator.net/api/v2/user/login*",
            FixtureResponse::ok().text(
                r#"{"response":null,"status":401,"details":"Error: Wrong e-mail or password."}"#,
            ),
        );
        let err = plugin()
            .fetch_account_info(login("bad", BTreeMap::new()), &mock.context())
            .await
            .expect_err("invalid creds");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn api_reuses_valid_stored_session() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://rapidgator.net/api/v2/user/info*",
            FixtureResponse::ok().text(
                r#"{"response":{"user":{"is_premium":true,"traffic":{"left":10,"total":20},"premium_end_time":1800000000}},"success":true,"status":200}"#,
            ),
        );
        let mut props = BTreeMap::new();
        props.insert(
            "session_id".to_string(),
            Value::String("cached".to_string()),
        );
        props.insert(
            "session_create".to_string(),
            Value::from(1_700_000_000_000_i64),
        );
        let result = plugin()
            .fetch_account_info(login("secret", props), &mock.context())
            .await
            .expect("session reuse ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0]
            .url
            .query()
            .unwrap_or_default()
            .contains("token=cached"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn premium_download_uses_session_token() {
        let harness = rd_plugin_api::testkit::PluginTestHarness::new(
            plugin().id().clone(),
            PluginEnvironment::Download,
        );
        harness.expect(
            rd_http::Method::Get,
            "https://rapidgator.net/api/v2/file/download*",
            FixtureResponse::ok().text(
                r#"{"response":{"download_url":"https://rg.to/download/abc"},"success":true,"status":200}"#,
            ),
        );
        let mut link = harness.link(&format!("https://rapidgator.net/file/{FID}/name.bin.html"));
        let mut account = harness.account(HOST, AccountType::Premium);
        account.properties.insert(
            "session_id".to_string(),
            Value::String("sess123".to_string()),
        );
        let spec = harness
            .handle(&plugin(), &mut link, Some(&account))
            .await
            .expect("premium handle");
        assert_eq!(spec.url, "https://rg.to/download/abc");
        harness.assert_all_consumed();
    }
}
