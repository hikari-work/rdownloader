//! `UploadgigCom` hoster port (`jd/plugins/hoster/UploadgigCom.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use chrono::{NaiveDate, TimeZone, Utc};
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginFeatures, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::hosters::common::{body_text, encode_form, hoster_manifest, login_profile, send};
use crate::html;

const HOST: &str = "uploadgig.com";
const HOST_URL: &str = "https://uploadgig.com";
const ACCOUNT_PATH: &str = "/user/my_account";
const LOGIN_FORM_PATH: &str = "/login/form";
const LOGIN_POST_PATH: &str = "/login/submit";

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM | PluginFeatures::COOKIE_LOGIN_ONLY | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn uploadgig_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:uploadgig.com",
        "UploadgigCom",
        &["uploadgig.com", "*.uploadgig.com"],
        &[r"^https?://(?:www\.)?uploadgig\.com/file/download/([A-Za-z0-9]+)(/[A-Za-z0-9%._\-]+)?$"],
        features(),
    )
}

static TRAFFIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<dt>Daily traffic usage:?</dt>\s*<dd>\s*([0-9.,]+)\s*/\s*([0-9.,]+)\s*MB")
        .expect("traffic regex valid")
});
static TIME_LEFT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r">\s*\(([a-z0-9\s]*?)left\s*\)\s*</").expect("time left regex valid")
});
static EXPIRE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Package expire date:</dt>\s*<dd>\s*(\d{4}/\d{2}/\d{2})")
        .expect("expire regex valid")
});
static EXPIRE_FALLBACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r">\s*(\d{4}/\d{2}/\d{2})<").expect("fallback regex valid"));
static TIME_UNIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\d+)\s*(month|day|hour|minute)s?").expect("time unit regex valid")
});

pub struct UploadgigPlugin {
    id: PluginId,
}

impl UploadgigPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for UploadgigPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn has_cookie(profile: &BrowserProfile, name: &str) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == name
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("deleted")
            && (cookie.matches_host(HOST) || cookie.matches_host(&format!("www.{HOST}")))
    })
}

fn parse_mb(raw: &str) -> Option<i64> {
    let value = raw.trim().replace(',', ".").parse::<f64>().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    Some((value * 1024.0 * 1024.0).round() as i64)
}

fn add_time_left(base: i64, text: &str) -> i64 {
    let mut delta_ms: i64 = 0;
    for caps in TIME_UNIT_RE.captures_iter(&text.to_ascii_lowercase()) {
        let Ok(amount) = caps[1].parse::<i64>() else {
            continue;
        };
        let ms = match &caps[2] {
            "month" => amount.saturating_mul(30 * 24 * 60 * 60 * 1000),
            "day" => amount.saturating_mul(24 * 60 * 60 * 1000),
            "hour" => amount.saturating_mul(60 * 60 * 1000),
            "minute" => amount.saturating_mul(60 * 1000),
            _ => 0,
        };
        delta_ms = delta_ms.saturating_add(ms);
    }
    base.saturating_add(delta_ms)
}

fn date_end_of_day_ms(raw: &str) -> Option<i64> {
    let date = NaiveDate::parse_from_str(raw.trim(), "%Y/%m/%d").ok()?;
    let end = date.and_hms_opt(23, 59, 59)?;
    Some(Utc.from_utc_datetime(&end).timestamp_millis())
}

fn parse_account_info(page: &str, now_ms: i64) -> rd_core::AccountInfo {
    let mut valid_until = None;
    let mut account_type = AccountType::Free;
    if let Some(raw) = EXPIRE_RE
        .captures(page)
        .or_else(|| EXPIRE_FALLBACK_RE.captures(page))
        .map(|caps| caps[1].to_string())
    {
        if let Some(base) = date_end_of_day_ms(&raw) {
            account_type = AccountType::Premium;
            valid_until = Some(base);
        }
    }
    if let Some(time_left) = TIME_LEFT_RE.captures(page).map(|caps| caps[1].to_string()) {
        if valid_until.is_none() && !time_left.trim().is_empty() {
            account_type = AccountType::Premium;
            valid_until = Some(add_time_left(now_ms, &time_left));
        } else if let Some(base) = valid_until {
            valid_until = Some(add_time_left(base, &time_left));
        }
    }
    let traffic = TRAFFIC_RE.captures(page).and_then(|caps| {
        let used = parse_mb(&caps[1])?;
        let max = parse_mb(&caps[2])?;
        Some(((max - used).max(0), max))
    });
    let premium = account_type == AccountType::Premium;
    rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type,
        valid: true,
        traffic_left: traffic.map(|(left, _)| left),
        traffic_max: traffic.map(|(_, max)| max),
        valid_until,
        max_simultaneous_downloads: if premium { None } else { Some(1) },
        concurrent_use_possible: premium,
        ..Default::default()
    }
}

async fn fetch_page(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<(u16, String), PluginError> {
    let response = send(cx, profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    Ok((status, body))
}

fn upsert_field(fields: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(slot) = fields.iter_mut().find(|(key, _)| key == name) {
        slot.1 = value;
    } else {
        fields.push((name.to_string(), value));
    }
}

async fn login_form(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    login: &AccountLogin,
) -> Result<(), PluginError> {
    let _ = fetch_page(cx, profile, Url::parse(&format!("{HOST_URL}/")).unwrap()).await?;
    let (status, page) = fetch_page(
        cx,
        profile,
        Url::parse(&format!("{HOST_URL}{LOGIN_FORM_PATH}")).unwrap(),
    )
    .await?;
    if status == 406 {
        return Err(
            PluginError::temp_unavailable("Uploadgig 406 too many tries")
                .with_wait(std::time::Duration::from_secs(600)),
        );
    }
    if !(200..300).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "Uploadgig login form status {status}"
        )));
    }
    if page.contains("g-recaptcha") && page.contains("row hideme") {
        return Err(PluginError::captcha_required(
            "Uploadgig login requires reCAPTCHA",
        ));
    }
    let Some(form) = html::extract_form(&page) else {
        return Err(PluginError::defect("Uploadgig login form missing"));
    };
    let base = Url::parse(&format!("{HOST_URL}{LOGIN_FORM_PATH}")).unwrap();
    let action = html::resolve_url(&base, &form.action)
        .unwrap_or_else(|| format!("{HOST_URL}{LOGIN_POST_PATH}"));
    let action_url =
        Url::parse(&action).map_err(|_| PluginError::defect("Uploadgig invalid login action"))?;
    let mut fields = form.inputs;
    upsert_field(
        &mut fields,
        "email",
        login.account.username.trim().to_string(),
    );
    upsert_field(
        &mut fields,
        "pass",
        login.password.expose_secret().to_string(),
    );
    upsert_field(&mut fields, "rememberme", "1".to_string());
    let spec = RequestSpec::post(action_url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .body(encode_form(&fields));
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if status == 406 {
        return Err(
            PluginError::temp_unavailable("Uploadgig 406 too many tries")
                .with_wait(std::time::Duration::from_secs(600)),
        );
    }
    if !(200..300).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "Uploadgig login status {status}"
        )));
    }
    if !has_cookie(profile, "fs_secure") {
        let message = if body.contains("recaptcha") {
            return Err(PluginError::captcha_required(
                "Uploadgig login requires reCAPTCHA",
            ));
        } else {
            "Uploadgig login failed: missing fs_secure cookie"
        };
        return Err(PluginError::account_invalid(message));
    }
    Ok(())
}

#[async_trait]
impl HostPlugin for UploadgigPlugin {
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
        let mut profile = login_profile(&login.cookies);
        let account_url = Url::parse(&format!("{HOST_URL}{ACCOUNT_PATH}")).unwrap();
        let (status, mut page) = fetch_page(cx, &mut profile, account_url.clone()).await?;
        let logged_in = (200..300).contains(&status)
            && has_cookie(&profile, "fs_secure")
            && (page.contains("Package expire") || page.contains("Daily traffic usage"));
        if !logged_in {
            profile.cookies.clear();
            login_form(cx, &mut profile, &login).await?;
            let (status, body) = fetch_page(cx, &mut profile, account_url).await?;
            if !(200..300).contains(&status) {
                return Err(PluginError::temp_unavailable(format!(
                    "Uploadgig account page status {status}"
                )));
            }
            page = body;
        }
        let info = parse_account_info(&page, cx.clock.now_ms());
        Ok(AccountLoginResult {
            info,
            cookies: Some(profile.cookies),
            properties: Default::default(),
        })
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::captcha_required(
            "Uploadgig free download requires reCAPTCHA flow not ported",
        ))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::account_required(
            "Uploadgig premium download requires account session cookies not exposed on AccountHandle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_plugin_api::testkit::{FixtureResponse, MockPluginContext};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind, SecretString};

    const LOGIN_FORM: &str = r#"<html><body><form action="/login/submit" method="post">
<input type="hidden" name="csrf" value="tok"><input name="email"><input name="pass" type="password">
</form></body></html>"#;
    const ACCOUNT_PAGE: &str = r#"<html><body>
<dt>Daily traffic usage:</dt><dd>100 / 500 MB</dd>
<dt>Package expire date:</dt><dd>2027/06/30</dd>
</body></html>"#;

    fn plugin() -> UploadgigPlugin {
        UploadgigPlugin::new()
    }

    fn login(user: &str, pass: &str) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), HOST, user, AccountType::Unknown),
            password: SecretString::new(pass.to_string()),
            cookies: Default::default(),
        }
    }

    #[tokio::test]
    async fn cookie_login_fetches_account_info_and_saves_cookies() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/user/my_account",
            FixtureResponse::ok().text("<html>login required</html>"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/",
            FixtureResponse::ok().text("<html></html>"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/login/form",
            FixtureResponse::ok().text(LOGIN_FORM),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://uploadgig.com/login/submit",
            FixtureResponse::ok()
                .set_cookie("fs_secure=abc; Path=/; Domain=uploadgig.com")
                .text("ok"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/user/my_account",
            FixtureResponse::ok().text(ACCOUNT_PAGE),
        );
        let result = plugin()
            .fetch_account_info(login("user@example.com", "pw"), &mock.context())
            .await
            .expect("login ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.valid_until, date_end_of_day_ms("2027/06/30"));
        assert_eq!(result.info.traffic_left, Some(400 * 1024 * 1024));
        assert_eq!(result.info.traffic_max, Some(500 * 1024 * 1024));
        assert!(result
            .cookies
            .as_ref()
            .is_some_and(|jar| jar.cookies().iter().any(|c| c.key == "fs_secure")));
        let recorded = mock.mock_http().recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == rd_http::Method::Post)
            .expect("login post recorded");
        let body = String::from_utf8_lossy(post.body.as_deref().unwrap_or_default()).to_string();
        assert!(body.contains("email=user%40example.com"));
        assert!(body.contains("pass=pw"));
        assert!(body.contains("rememberme=1"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_fs_secure_cookie_is_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/user/my_account",
            FixtureResponse::ok().text("<html>login required</html>"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/",
            FixtureResponse::ok().text("<html></html>"),
        );
        mock.expect(
            rd_http::Method::Get,
            "https://uploadgig.com/login/form",
            FixtureResponse::ok().text(LOGIN_FORM),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://uploadgig.com/login/submit",
            FixtureResponse::ok().text("invalid"),
        );
        let err = plugin()
            .fetch_account_info(login("user@example.com", "bad"), &mock.context())
            .await
            .expect_err("invalid login");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }
}
