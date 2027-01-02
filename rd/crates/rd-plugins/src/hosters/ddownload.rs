//! `DdownloadCom` hoster port (`jd/plugins/hoster/DdownloadCom.java`,
//! `XFileSharingProBasic` API/website login subset).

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
    body_text, encode_form, hoster_manifest, login_profile, parse_date_end_of_day_ms,
    parse_datetime_ms, parse_json, send, value_as_i64,
};
use crate::html;

const HOST: &str = "ddownload.com";
const API_BASE: &str = "https://api-v2.ddownload.com/api";
const SITE: &str = "https://ddownload.com";

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM | PluginFeatures::COOKIE_LOGIN_OPTIONAL | PluginFeatures::API_KEY_LOGIN
}

pub fn ddownload_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:ddownload.com",
        "DdownloadCom",
        &[
            "ddownload.com",
            "*.ddownload.com",
            "ddl.to",
            "*.ddl.to",
            "ucdn.to",
            "*.ucdn.to",
        ],
        &[
            r"^https?://(?:www\.)?(?:ddownload\.com|ddl\.to|ucdn\.to)/(?:[a-z0-9]+/)?(?:file/)?([a-z0-9]{6,})",
        ],
        features(),
    )
}

static API_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]{16,}$").expect("ddownload api key regex valid"));
static DATA_TRAFFIC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"data-traffic="(-?\d+)""#).expect("data-traffic regex valid"));
static TOTAL_TRAFFIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"var\s+totalTrafficMB\s*=\s*(\d+)").expect("totalTrafficMB regex valid")
});
static PREMIUM_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)(?:premium|expire).*?(\d{4}-\d{2}-\d{2})")
        .expect("ddownload premium date regex valid")
});
static PREMIUM_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\bPremium\b").expect("premium word regex valid"));

pub struct DdownloadPlugin {
    id: PluginId,
}

impl DdownloadPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for DdownloadPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn looks_like_api_key(raw: &str) -> bool {
    API_KEY_RE.is_match(raw.trim())
}

fn has_cookie(profile: &BrowserProfile, name: &str) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == name
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("deleted")
            && (cookie.matches_host(HOST) || cookie.matches_host(&format!("www.{HOST}")))
    })
}

fn parse_traffic(page: &str) -> (Option<i64>, Option<i64>) {
    let left = DATA_TRAFFIC_RE
        .captures(page)
        .and_then(|caps| caps[1].parse::<i64>().ok())
        .map(|mb| mb.saturating_mul(1_000_000));
    let max = TOTAL_TRAFFIC_RE
        .captures(page)
        .and_then(|caps| caps[1].parse::<i64>().ok())
        .map(|mb| mb.saturating_mul(1_000_000));
    (left, max)
}

fn parse_website_account(
    page: &str,
    properties: &mut BTreeMap<String, Value>,
) -> rd_core::AccountInfo {
    let mut valid_until = None;
    let mut premium = false;
    if let Some(caps) = PREMIUM_DATE_RE.captures(page) {
        premium = true;
        valid_until = parse_date_end_of_day_ms(&caps[1], "%Y-%m-%d");
    } else if PREMIUM_WORD_RE.is_match(page) {
        premium = true;
    }
    let (traffic_left, traffic_max) = parse_traffic(page);
    if properties
        .get("account_has_email_set")
        .and_then(Value::as_bool)
        .is_none()
    {
        properties.insert("account_has_email_set".to_string(), Value::Bool(true));
    }
    rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type: if premium {
            AccountType::Premium
        } else {
            AccountType::Free
        },
        valid: true,
        traffic_left,
        traffic_max,
        valid_until,
        max_simultaneous_downloads: if premium { None } else { Some(1) },
        concurrent_use_possible: true,
        ..Default::default()
    }
}

async fn get_page(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<(u16, String), PluginError> {
    let response = send(cx, profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    Ok((status, body))
}

fn upsert_field(fields: &mut Vec<(String, String)>, names: &[&str], value: String) {
    if let Some(slot) = fields
        .iter_mut()
        .find(|(key, _)| names.iter().any(|name| key.eq_ignore_ascii_case(name)))
    {
        slot.1 = value;
    } else if let Some(first) = names.first() {
        fields.push(((*first).to_string(), value));
    }
}

async fn website_login(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    login: &AccountLogin,
) -> Result<(), PluginError> {
    let login_page_url = Url::parse(&format!("{SITE}/login.html")).unwrap();
    let (status, page) = get_page(cx, profile, login_page_url.clone()).await?;
    if status == 429 {
        return Err(PluginError::temp_unavailable("Ddownload rate limited")
            .with_wait(Duration::from_secs(60)));
    }
    if (page.contains("cf-turnstile") || page.contains("g-recaptcha"))
        && page.contains("row hideme")
    {
        return Err(PluginError::captcha_required(
            "Ddownload website login requires captcha",
        ));
    }
    let Some(form) = html::extract_form(&page) else {
        return Err(PluginError::defect("Ddownload login form missing"));
    };
    let action = html::resolve_url(&login_page_url, &form.action)
        .unwrap_or_else(|| format!("{SITE}/login.html"));
    let action_url =
        Url::parse(&action).map_err(|_| PluginError::defect("Ddownload invalid login action"))?;
    let mut fields = form.inputs;
    upsert_field(
        &mut fields,
        &["login", "email"],
        login.account.username.trim().to_string(),
    );
    upsert_field(
        &mut fields,
        &["password", "pass"],
        login.password.expose_secret().to_string(),
    );
    let spec = RequestSpec::post(action_url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(encode_form(&fields));
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if body.to_ascii_lowercase().contains("twofactor")
        || body.contains("2fa")
        || body.contains("email-verify")
    {
        return Err(PluginError::account_required(
            "Ddownload login requires 2FA code",
        ));
    }
    if body.to_ascii_lowercase().contains("incorrect")
        && (body.contains("Login") || body.contains("Password") || body.contains("Username"))
    {
        return Err(PluginError::account_invalid(
            "Ddownload incorrect login or password",
        ));
    }
    if !(200..300).contains(&status) && status != 302 {
        return Err(PluginError::temp_unavailable(format!(
            "Ddownload login status {status}"
        )));
    }
    if !has_cookie(profile, "xfss") {
        return Err(PluginError::account_invalid(
            "Ddownload login failed: missing xfss cookie",
        ));
    }
    Ok(())
}

async fn fetch_website(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let mut profile = login_profile(&login.cookies);
    let account_url = Url::parse(&format!("{SITE}/?op=my_account")).unwrap();
    let mut page = String::new();
    let mut logged_in = false;
    if !profile.cookies.is_empty() {
        let (status, body) = get_page(cx, &mut profile, account_url.clone()).await?;
        if (200..300).contains(&status) && has_cookie(&profile, "xfss") {
            page = body;
            logged_in = true;
        } else {
            profile.cookies.clear();
        }
    }
    if !logged_in {
        website_login(cx, &mut profile, login).await?;
        let (status, body) = get_page(cx, &mut profile, account_url).await?;
        if !(200..300).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "Ddownload account page status {status}"
            )));
        }
        page = body;
    }
    let mut properties = BTreeMap::new();
    let reports_url = Url::parse(&format!("{SITE}/?op=my_reports")).unwrap();
    let (_, reports) = get_page(cx, &mut profile, reports_url).await?;
    if reports
        .to_ascii_lowercase()
        .contains("please enter your e-mail")
    {
        return Err(PluginError::temp_unavailable(
            "Ddownload account has no e-mail set; add it under /?op=my_account",
        )
        .with_wait(Duration::from_secs(600)));
    }
    let info = parse_website_account(&page, &mut properties);
    Ok(AccountLoginResult {
        info,
        cookies: Some(profile.cookies),
        properties,
    })
}

async fn fetch_api(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let key = login.password.expose_secret().trim();
    if !looks_like_api_key(key) {
        return Err(PluginError::account_invalid(
            "Ddownload API key must be at least 16 lowercase alphanumeric characters",
        ));
    }
    let mut url = Url::parse(&format!("{API_BASE}/account/info"))
        .map_err(|_| PluginError::defect("ddownload: invalid api url"))?;
    url.query_pairs_mut().append_pair("key", key);
    let mut profile = login_profile(&Default::default());
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    let body = body_text(cx, response).await?;
    let parsed = parse_json("ddownload", &body)?;
    let entries = parsed
        .as_object()
        .ok_or_else(|| PluginError::defect("ddownload: unexpected api response"))?;
    let status = entries.get("status").and_then(value_as_i64).unwrap_or(0);
    if status != 200 {
        let msg = entries
            .get("msg")
            .and_then(Value::as_str)
            .unwrap_or("ddownload api error")
            .to_string();
        return Err(PluginError::account_invalid(msg));
    }
    let now_ms = cx.clock.now_ms();
    let server_ms = entries
        .get("server_time")
        .and_then(Value::as_str)
        .and_then(|value| parse_datetime_ms(value, "%Y-%m-%d %H:%M:%S"))
        .unwrap_or(now_ms);
    let result = entries
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("ddownload: missing api result"))?;
    let expire_raw = result
        .get("premium_expire")
        .or_else(|| result.get("premim_expire"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let expire_ms = parse_datetime_ms(expire_raw, "%Y-%m-%d %H:%M:%S").unwrap_or(0);
    let duration = expire_ms.saturating_sub(server_ms);
    let account_type = if duration <= 0 {
        AccountType::Free
    } else if duration > 6 * 365 * 24 * 60 * 60 * 1000 {
        AccountType::Lifetime
    } else {
        AccountType::Premium
    };
    let premium = matches!(account_type, AccountType::Premium | AccountType::Lifetime);
    Ok(AccountLoginResult {
        info: rd_core::AccountInfo {
            hoster: HOST.to_string(),
            account_type,
            valid: true,
            traffic_left: None,
            valid_until: premium.then(|| now_ms.saturating_add(duration)),
            max_simultaneous_downloads: if premium { None } else { Some(1) },
            concurrent_use_possible: true,
            ..Default::default()
        },
        cookies: None,
        properties: BTreeMap::new(),
    })
}

#[async_trait]
impl HostPlugin for DdownloadPlugin {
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
        match status {
            200..=299 => {
                if body.contains("This file was banned by copyright") {
                    link.availability = Availability::Offline;
                    return Ok(Availability::Offline);
                }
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
            429 => Err(PluginError::temp_unavailable("Ddownload rate limited")
                .with_wait(Duration::from_secs(60))),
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
        if looks_like_api_key(login.password.expose_secret()) {
            match fetch_api(&login, cx).await {
                Ok(result) => Ok(result),
                Err(err)
                    if matches!(
                        err.kind,
                        PluginErrorKind::Stopped | PluginErrorKind::AccountInvalid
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
        } else {
            fetch_website(&login, cx).await
        }
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::captcha_required(
            "Ddownload free download requires XFS captcha/form flow not ported",
        ))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::account_required(
            "Ddownload premium download requires account session cookies not exposed on AccountHandle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_plugin_api::testkit::{FixtureResponse, MockPluginContext, TEST_EPOCH_MS};
    use rd_plugin_api::{PluginEnvironment, SecretString};

    const API_KEY: &str = "abcdefghijklmnopqrstuvwx";
    const LOGIN_FORM: &str = r#"<html><body><form name="FL" action="/login.html" method="post">
<input name="login"><input name="password" type="password"></form></body></html>"#;

    fn plugin() -> DdownloadPlugin {
        DdownloadPlugin::new()
    }

    fn login(pass: &str) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(
                AccountId(1),
                HOST,
                "user@example.com",
                AccountType::Unknown,
            ),
            password: SecretString::new(pass.to_string()),
            cookies: Default::default(),
        }
    }

    #[tokio::test]
    async fn api_login_reads_account_info_and_ignores_traffic() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://api-v2.ddownload.com/api/account/info*",
            FixtureResponse::ok().text(
                r#"{"status":200,"server_time":"2027-01-01 12:00:00","result":{"premium_expire":"2027-06-30 12:00:00","email":"user@example.com","traffic_left":"1000"}}"#,
            ),
        );
        let result = plugin()
            .fetch_account_info(login(API_KEY), &mock.context())
            .await
            .expect("ddownload api login");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert!(result.info.traffic_left.is_none());
        let duration = parse_datetime_ms("2027-06-30 12:00:00", "%Y-%m-%d %H:%M:%S").unwrap()
            - parse_datetime_ms("2027-01-01 12:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(result.info.valid_until, Some(TEST_EPOCH_MS + duration));
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].url.query().unwrap_or_default().contains("key="));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn api_wrong_auth_is_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://api-v2.ddownload.com/api/account/info*",
            FixtureResponse::ok().text(r#"{"status":403,"msg":"Wrong auth"}"#),
        );
        let err = plugin()
            .fetch_account_info(login(API_KEY), &mock.context())
            .await
            .expect_err("wrong auth");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn website_login_stores_xfss_and_reads_account_page() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://ddownload.com/login.html",
            FixtureResponse::ok().text(LOGIN_FORM),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://ddownload.com/login.html",
            FixtureResponse::ok().set_cookie("xfss=abc; Path=/; Domain=ddownload.com"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://ddownload.com/?op=my_account",
            FixtureResponse::ok().text(
                r#"<html><span>Premium until 2027-09-30</span><div data-traffic="120"></div><script>var totalTrafficMB = 2000;</script></html>"#,
            ),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://ddownload.com/?op=my_reports",
            FixtureResponse::ok().text("<html>reports</html>"),
        );
        let result = plugin()
            .fetch_account_info(login("password"), &mock.context())
            .await
            .expect("website login");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.traffic_left, Some(120_000_000));
        assert_eq!(result.info.traffic_max, Some(2_000_000_000));
        assert_eq!(
            result.info.valid_until,
            parse_date_end_of_day_ms("2027-09-30", "%Y-%m-%d")
        );
        let recorded = mock.mock_http().recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == rd_http::Method::Post)
            .expect("login post");
        let body = String::from_utf8_lossy(post.body.as_deref().unwrap_or_default()).to_string();
        assert!(body.contains("login=user%40example.com"));
        assert!(body.contains("password=password"));
        mock.mock_http().assert_all_consumed();
    }
}
