//! `OneFichierCom` hoster port (`jd/plugins/hoster/OneFichierCom.java`).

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
    body_text, encode_form, hoster_manifest, login_profile, parse_date_end_of_day_ms, parse_json,
    send, value_as_i64,
};
use crate::html;

const HOST: &str = "1fichier.com";
const SITE: &str = "https://1fichier.com";
const API_BASE: &str = "https://api.1fichier.com/v1";
const LOGIN_TYPE_API: &str = "api";
const LOGIN_TYPE_WEBSITE: &str = "website";

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::API_KEY_LOGIN
        | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn onefichier_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:1fichier.com",
        "OneFichierCom",
        &["1fichier.com", "*.1fichier.com"],
        &[r"^https?://(?:www\.)?1fichier\.com/(?:\?|file/|u/|d/)?([A-Za-z0-9]+)"],
        features(),
    )
}

static API_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9_\-=]{32}|[A-Za-z0-9_\-=]{40})$").expect("api key regex valid")
});
static PREMIUM_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Your (Premium|Premium GOLD) subscription is valid until\s*<[^>]*>(\d{4}-\d{2}-\d{2})",
    )
    .expect("premium date regex valid")
});
static ANY_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d{4}-\d{2}-\d{2})").expect("date regex valid"));
static OWN_CREDIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"id="own_credit"[^>]*checked="([^"]+)"|<input\s+type="checkbox"\s+checked="([^"]+)"[^>]*name="own_credit""#)
        .expect("own_credit regex valid")
});
static CDN_CREDITS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Your account has\s*<b>([0-9.]+) GB</b>\s*of CDN credits|Votre compte dispose de\s*<b>([0-9.]+) Go</b>\s*de crédits CDN|Your account have ([0-9.]+) GB of|compte a ([0-9.]+) Go de crédits")
        .expect("cdn credits regex valid")
});
static FILE_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"1fichier\.com/(?:\?|file/|u/|d/)?([A-Za-z0-9]+)").expect("file id regex valid")
});

pub struct OnefichierPlugin {
    id: PluginId,
}

impl OnefichierPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for OnefichierPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn looks_like_api_key(password: &str) -> bool {
    API_KEY_RE.is_match(password.trim())
}

fn has_cookie(profile: &BrowserProfile, name: &str) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == name
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("deleted")
            && (cookie.matches_host(HOST) || cookie.matches_host(&format!("www.{HOST}")))
    })
}

fn api_error(message: &str) -> PluginError {
    let msg = message.to_string();
    if msg.contains("Not authenticated")
        || msg.contains("No such user")
        || msg.contains("Owner locked")
    {
        return PluginError::account_invalid(msg);
    }
    if msg.contains("IP Locked") {
        return PluginError::temp_unavailable(msg).with_wait(Duration::from_secs(3600));
    }
    if msg.contains("Flood detected")
        || msg.contains("Only ")
        || msg.contains("locations")
        || msg.contains("professional equipment")
    {
        return PluginError::temp_unavailable(msg).with_wait(Duration::from_secs(300));
    }
    PluginError::temp_unavailable(msg).with_wait(Duration::from_secs(300))
}

fn offer_account_type(offer: i64) -> AccountType {
    match offer {
        0 => AccountType::Free,
        1..=3 => AccountType::Premium,
        _ => AccountType::Unknown,
    }
}

async fn fetch_api(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let key = login.password.expose_secret().trim();
    if !looks_like_api_key(key) {
        return Err(PluginError::account_invalid(
            "invalid 1fichier API key format",
        ));
    }
    let url = Url::parse(&format!("{API_BASE}/user/info.cgi"))
        .map_err(|_| PluginError::defect("1fichier: invalid api url"))?;
    let spec = RequestSpec::post(url)
        .header("Authorization", format!("Bearer {key}"))
        .header("User-Agent", "JDownloader")
        .header("Content-Type", "application/json")
        .body(String::new());
    let mut profile = login_profile(&Default::default());
    let response = send(cx, &mut profile, spec).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if !(200..300).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "1fichier api status {status}"
        )));
    }
    let parsed = parse_json("1fichier", &body)?;
    let Some(obj) = parsed.as_object() else {
        return Err(PluginError::temp_unavailable(
            "invalid 1fichier API response",
        ));
    };
    if obj
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| status.eq_ignore_ascii_case("KO"))
    {
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("1fichier API error");
        return Err(api_error(message));
    }
    let offer = obj.get("offer").and_then(value_as_i64).unwrap_or(0);
    let account_type = offer_account_type(offer);
    let valid_until = obj
        .get("subscription_end")
        .and_then(Value::as_str)
        .and_then(|value| parse_date_end_of_day_ms(value.get(..10).unwrap_or(value), "%Y-%m-%d"));
    let mut properties = BTreeMap::new();
    properties.insert(
        "login_type".to_string(),
        Value::String(LOGIN_TYPE_API.to_string()),
    );
    if offer == 3 {
        properties.insert("is_gold_account".to_string(), Value::Bool(true));
    }
    if let Some(use_cdn) = obj.get("use_cdn").and_then(value_as_i64) {
        properties.insert("use_cdn_credits".to_string(), Value::Bool(use_cdn != 0));
    }
    let premium = account_type == AccountType::Premium;
    Ok(AccountLoginResult {
        info: rd_core::AccountInfo {
            hoster: HOST.to_string(),
            account_type,
            valid: true,
            traffic_left: None,
            valid_until: if premium { valid_until } else { None },
            max_simultaneous_downloads: if premium { Some(10) } else { Some(1) },
            concurrent_use_possible: true,
            ..Default::default()
        },
        cookies: None,
        properties,
    })
}

fn website_logged_in(profile: &BrowserProfile, page: &str) -> bool {
    has_cookie(profile, "SID") && page.contains("/logout.pl")
}

fn website_error(page: &str) -> PluginError {
    if page.contains("More than") && page.contains("login try") {
        PluginError::temp_unavailable("1fichier login rate limited")
            .with_wait(Duration::from_secs(60))
    } else if page.contains("Your account will be unlock") {
        PluginError::temp_unavailable("1fichier account temporarily locked")
            .with_wait(Duration::from_secs(600))
    } else if page.contains("your IP address") && page.contains("is temporarily locked") {
        PluginError::temp_unavailable("1fichier IP temporarily locked")
            .with_wait(Duration::from_secs(900))
    } else {
        PluginError::account_invalid("1fichier login failed")
    }
}

fn parse_website_account(
    page: &str,
    params_page: Option<&str>,
) -> (rd_core::AccountInfo, BTreeMap<String, Value>) {
    let mut properties = BTreeMap::new();
    properties.insert(
        "login_type".to_string(),
        Value::String(LOGIN_TYPE_WEBSITE.to_string()),
    );
    let mut account_type = AccountType::Free;
    let mut valid_until = None;
    if let Some(caps) = PREMIUM_DATE_RE.captures(page) {
        account_type = AccountType::Premium;
        if caps[1].contains("GOLD") {
            properties.insert("is_gold_account".to_string(), Value::Bool(true));
        }
        valid_until = parse_date_end_of_day_ms(&caps[2], "%Y-%m-%d");
    } else if let Some(caps) = ANY_DATE_RE.captures(page) {
        account_type = AccountType::Premium;
        valid_until = parse_date_end_of_day_ms(&caps[1], "%Y-%m-%d");
    }
    let mut traffic_left = None;
    if let Some(params) = params_page {
        if let Some(caps) = OWN_CREDIT_RE.captures(params) {
            let checked = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str())
                .unwrap_or_default();
            properties.insert(
                "use_cdn_credits".to_string(),
                Value::Bool(!checked.is_empty() && checked != "0"),
            );
        }
        if let Some(caps) = CDN_CREDITS_RE.captures(params) {
            let raw = (1..=4).find_map(|i| caps.get(i)).map(|m| m.as_str());
            if let Some(gb) = raw.and_then(|value| value.parse::<f64>().ok()) {
                traffic_left = Some((gb * 1024.0 * 1024.0 * 1024.0).round() as i64);
            }
        }
    }
    let premium = account_type == AccountType::Premium;
    (
        rd_core::AccountInfo {
            hoster: HOST.to_string(),
            account_type,
            valid: true,
            traffic_left,
            valid_until: if premium { valid_until } else { None },
            max_simultaneous_downloads: if premium { Some(10) } else { Some(1) },
            concurrent_use_possible: premium,
            ..Default::default()
        },
        properties,
    )
}

async fn fetch_website(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let mut profile = login_profile(&login.cookies);
    let abo_url = Url::parse(&format!("{SITE}/console/abo.pl")).unwrap();
    let mut page = String::new();
    let mut logged_in = false;
    if !profile.cookies.is_empty() {
        let response = send(cx, &mut profile, RequestSpec::get(abo_url.clone())).await?;
        let body = body_text(cx, response).await?;
        if website_logged_in(&profile, &body) {
            page = body;
            logged_in = true;
        } else {
            profile.cookies.clear();
        }
    }
    if !logged_in {
        let login_url = Url::parse(&format!("{SITE}/login.pl")).unwrap();
        let response = send(cx, &mut profile, RequestSpec::get(login_url.clone())).await?;
        let _ = body_text(cx, response).await?;
        let fields = vec![
            (
                "mail".to_string(),
                login.account.username.trim().to_string(),
            ),
            (
                "pass".to_string(),
                login.password.expose_secret().to_string(),
            ),
            ("lt".to_string(), "on".to_string()),
            ("other".to_string(), "on".to_string()),
            ("valider".to_string(), "OK".to_string()),
        ];
        let spec = RequestSpec::post(login_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(encode_form(&fields));
        let response = send(cx, &mut profile, spec).await?;
        let body = body_text(cx, response).await?;
        if body.to_ascii_lowercase().contains("name=\"tfa\"") || body.contains("name=\"tfa\"") {
            return Err(PluginError::account_required(
                "1fichier website login requires a 2FA code",
            ));
        }
        if !has_cookie(&profile, "SID") {
            return Err(website_error(&body));
        }
        let response = send(cx, &mut profile, RequestSpec::get(abo_url)).await?;
        let body = body_text(cx, response).await?;
        if !website_logged_in(&profile, &body) {
            return Err(website_error(&body));
        }
        page = body;
    }
    let params_url = Url::parse(&format!("{SITE}/console/params.pl")).unwrap();
    let params_page = match send(cx, &mut profile, RequestSpec::get(params_url)).await {
        Ok(response) => body_text(cx, response).await.ok(),
        Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
        Err(_) => None,
    };
    let (info, properties) = parse_website_account(&page, params_page.as_deref());
    Ok(AccountLoginResult {
        info,
        cookies: Some(profile.cookies),
        properties,
    })
}

#[async_trait]
impl HostPlugin for OnefichierPlugin {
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
        let Some(fid) = FILE_ID_RE
            .captures(&link.url)
            .map(|caps| caps[1].to_string())
        else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let url = Url::parse(&format!("{SITE}/?{fid}"))
            .map_err(|_| PluginError::defect("1fichier: invalid url"))?;
        let mut profile = login_profile(&Default::default());
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        let offline = body.contains("File not found")
            || body.contains("file has been deleted")
            || body.contains("The file has been deleted");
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
        let login_type = login
            .account
            .properties
            .get("login_type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if login_type == LOGIN_TYPE_API {
            return fetch_api(&login, cx).await;
        }
        if login_type == LOGIN_TYPE_WEBSITE {
            return fetch_website(&login, cx).await;
        }
        if looks_like_api_key(login.password.expose_secret()) {
            match fetch_api(&login, cx).await {
                Ok(result) => Ok(result),
                Err(err) if err.kind == PluginErrorKind::Stopped => Err(err),
                Err(_) => fetch_website(&login, cx).await,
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
            "1fichier free download flow not ported",
        ))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::account_required(
            "1fichier premium download requires the account password, not exposed on AccountHandle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_plugin_api::testkit::{FixtureResponse, MockPluginContext};
    use rd_plugin_api::{PluginEnvironment, SecretString};

    const API_KEY: &str = "abcdefghijklmnopqrstuvwxyz012345";

    fn plugin() -> OnefichierPlugin {
        OnefichierPlugin::new()
    }

    fn login(user: &str, pass: &str, properties: BTreeMap<String, Value>) -> AccountLogin {
        let mut handle = AccountHandle::new(AccountId(1), HOST, user, AccountType::Unknown);
        handle.properties = properties;
        AccountLogin {
            account: handle,
            password: SecretString::new(pass.to_string()),
            cookies: Default::default(),
        }
    }

    #[tokio::test]
    async fn api_login_uses_bearer_and_parses_offer() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Post,
            "https://api.1fichier.com/v1/user/info.cgi",
            FixtureResponse::ok().text(
                r#"{"email":"user@example.com","offer":1,"subscription_end":"2027-06-30 12:00:00","cold_storage":1,"hot_storage":2,"cdn":10,"use_cdn":1}"#,
            ),
        );
        let result = plugin()
            .fetch_account_info(
                login("user@example.com", API_KEY, BTreeMap::new()),
                &mock.context(),
            )
            .await
            .expect("api login ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(
            result.info.valid_until,
            parse_date_end_of_day_ms("2027-06-30", "%Y-%m-%d")
        );
        assert!(result.info.traffic_left.is_none());
        assert_eq!(result.info.max_simultaneous_downloads, Some(10));
        assert_eq!(
            result.properties.get("login_type"),
            Some(&Value::String("api".to_string()))
        );
        assert_eq!(
            result.properties.get("use_cdn_credits"),
            Some(&Value::Bool(true))
        );
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        let expected = format!("Bearer {API_KEY}");
        assert_eq!(recorded[0].header("authorization"), Some(expected.as_str()));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn api_error_not_authenticated_is_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Post,
            "https://api.1fichier.com/v1/user/info.cgi",
            FixtureResponse::ok().text(r#"{"status":"KO","message":"Not authenticated #101"}"#),
        );
        let mut props = BTreeMap::new();
        props.insert("login_type".to_string(), Value::String("api".to_string()));
        let err = plugin()
            .fetch_account_info(login("user@example.com", API_KEY, props), &mock.context())
            .await
            .expect_err("api invalid");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn website_login_posts_form_and_reads_premium_page() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://1fichier.com/login.pl",
            FixtureResponse::ok().text("<form method=\"post\"></form>"),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://1fichier.com/login.pl",
            FixtureResponse::ok().set_cookie("SID=xyz; Path=/; Domain=1fichier.com"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://1fichier.com/console/abo.pl",
            FixtureResponse::ok().text(
                "<html><a href=\"/logout.pl\">logout</a>Your Premium subscription is valid until <b>2027-09-30</b></html>",
            ),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://1fichier.com/console/params.pl",
            FixtureResponse::ok().text("<html></html>"),
        );
        let result = plugin()
            .fetch_account_info(
                login("user@example.com", "password", BTreeMap::new()),
                &mock.context(),
            )
            .await
            .expect("website login ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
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
        assert!(body.contains("mail=user%40example.com"));
        assert!(body.contains("pass=password"));
        assert!(body.contains("lt=on"));
        assert!(body.contains("other=on"));
        assert!(body.contains("valider=OK"));
        assert!(result
            .cookies
            .as_ref()
            .is_some_and(|jar| jar.cookies().iter().any(|c| c.key == "SID")));
        mock.mock_http().assert_all_consumed();
    }
}
