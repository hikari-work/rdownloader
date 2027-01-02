//! `NitroFlareCom` hoster port (`jd/plugins/hoster/NitroFlareCom.java`).

use std::collections::BTreeMap;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{CookieJar, RequestSpec};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::hosters::common::{
    body_text, hoster_manifest, login_profile, parse_datetime_ms, parse_json, send, value_as_i64,
};

const HOST: &str = "nitroflare.com";
const API_BASE: &str = "https://nitroflare.com/api/v2";
const API_PREMIUM_ONLY: i64 = 1;
const API_FILE_NOT_FOUND: i64 = 4;
const API_CAPTCHA: i64 = 6;
const API_WRONG_LOGIN: i64 = 8;
const API_CAPTCHA_REQUIRED: i64 = 12;

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
        | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        | PluginFeatures::API_KEY_LOGIN
        | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn nitroflare_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:nitroflare.com",
        "NitroFlareCom",
        &[
            "nitroflare.com",
            "*.nitroflare.com",
            "nitroflare.net",
            "*.nitroflare.net",
            "nitro.download",
            "*.nitro.download",
        ],
        &[
            r"^https?://(?:www\.)?(?:nitroflare\.com|nitroflare\.net|nitro\.download)/(?:view|watch)/([A-Za-z0-9]+)",
        ],
        features(),
    )
}

static FILE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(?:view|watch)/([A-Za-z0-9]+)").expect("fid regex valid"));

pub struct NitroflarePlugin {
    id: PluginId,
}

impl NitroflarePlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for NitroflarePlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn file_id(link: &DownloadLink) -> Option<String> {
    FILE_ID_RE
        .captures(&link.url)
        .map(|caps| caps[1].to_string())
}

fn api_error(err: &serde_json::Map<String, Value>) -> Result<(), PluginError> {
    let Some(code) = err.get("code").and_then(value_as_i64) else {
        return Ok(());
    };
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("nitroflare api error")
        .to_string();
    match code {
        -1 => Ok(()),
        API_PREMIUM_ONLY => Err(PluginError::account_required(message)),
        API_FILE_NOT_FOUND => Err(PluginError::file_not_found(message)),
        API_CAPTCHA | API_CAPTCHA_REQUIRED => Err(PluginError::captcha_required(message)),
        API_WRONG_LOGIN => Err(PluginError::account_invalid(message)),
        _ => Err(PluginError::temp_unavailable(message)),
    }
}

fn account_info_from_result(result: &serde_json::Map<String, Value>) -> rd_core::AccountInfo {
    let status = result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let expiry = result
        .get("expiryDate")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "0")
        .and_then(|value| parse_datetime_ms(value, "%Y-%m-%d %H:%M:%S"));
    let premium = status.eq_ignore_ascii_case("active") && expiry.is_some();
    let traffic_left = result.get("trafficLeft").and_then(value_as_i64);
    let traffic_max = result.get("trafficMax").and_then(value_as_i64);
    rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type: if premium {
            AccountType::Premium
        } else {
            AccountType::Free
        },
        valid: true,
        traffic_left: (traffic_left.is_some() && traffic_max.is_some())
            .then_some(traffic_left.unwrap_or_default()),
        traffic_max,
        valid_until: if premium { expiry } else { None },
        max_simultaneous_downloads: if premium { None } else { Some(1) },
        concurrent_use_possible: true,
        ..Default::default()
    }
}

async fn fetch_api(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    if !login.account.username.contains('@') {
        return Err(PluginError::account_invalid(
            "NitroFlare username must be an email address",
        ));
    }
    let mut url = Url::parse(&format!("{API_BASE}/getKeyInfo"))
        .map_err(|_| PluginError::defect("nitroflare: invalid api url"))?;
    url.query_pairs_mut()
        .append_pair("user", login.account.username.trim())
        .append_pair("premiumKey", login.password.expose_secret());
    let mut profile = login_profile(&CookieJar::new());
    let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
    let body = body_text(cx, response).await?;
    let parsed = parse_json("nitroflare", &body)?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| PluginError::defect("nitroflare: unexpected login response"))?;
    api_error(obj)?;
    let result = obj
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::defect("nitroflare: missing login result"))?;
    Ok(AccountLoginResult {
        info: account_info_from_result(result),
        cookies: None,
        properties: BTreeMap::new(),
    })
}

#[async_trait]
impl HostPlugin for NitroflarePlugin {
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
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut url = Url::parse(&format!("{API_BASE}/getFileInfo"))
            .map_err(|_| PluginError::defect("nitroflare: invalid api url"))?;
        url.query_pairs_mut().append_pair("files", &fid);
        let mut profile = login_profile(&CookieJar::new());
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let body = body_text(cx, response).await?;
        if body.contains("In these moments we are upgrading the site system") {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        let parsed = parse_json("nitroflare", &body)?;
        let Some(obj) = parsed.as_object() else {
            return Ok(Availability::Uncheckable);
        };
        if let Err(err) = api_error(obj) {
            if err.kind == PluginErrorKind::FileNotFound {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            return Err(err);
        }
        let file = obj
            .get("result")
            .and_then(|r| r.get("files"))
            .and_then(|files| files.get(&fid))
            .and_then(Value::as_object);
        let Some(file) = file else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let status = file
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if status.eq_ignore_ascii_case("online") {
            link.availability = Availability::Online;
            if let Some(name) = file.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    link.name = name.to_string();
                }
            }
            link.size = file.get("size").and_then(value_as_i64).filter(|s| *s >= 0);
            Ok(Availability::Online)
        } else {
            link.availability = Availability::Offline;
            Ok(Availability::Offline)
        }
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        fetch_api(&login, cx).await
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let Some(fid) = file_id(link) else {
            return Err(PluginError::defect("nitroflare: missing file id"));
        };
        let mut url = Url::parse(&format!("{API_BASE}/getDownloadLink"))
            .map_err(|_| PluginError::defect("nitroflare: invalid api url"))?;
        url.query_pairs_mut().append_pair("file", &fid);
        let mut profile = login_profile(&CookieJar::new());
        let response = send(cx, &mut profile, RequestSpec::get(url)).await?;
        let body = body_text(cx, response).await?;
        let parsed = parse_json("nitroflare", &body)?;
        let Some(obj) = parsed.as_object() else {
            return Err(PluginError::defect(
                "nitroflare: unexpected download response",
            ));
        };
        api_error(obj)?;
        let result = obj
            .get("result")
            .and_then(Value::as_object)
            .ok_or_else(|| PluginError::defect("nitroflare: missing download result"))?;
        if result.get("recaptchaPublic").is_some() || result.get("captcha").is_some() {
            return Err(PluginError::captcha_required(
                "NitroFlare free download requires reCAPTCHA",
            ));
        }
        let direct = result
            .get("url")
            .or_else(|| result.get("accessLink"))
            .and_then(Value::as_str)
            .filter(|u| u.starts_with("http"))
            .ok_or_else(|| PluginError::temp_unavailable("nitroflare: no free download url"))?;
        let spec = DownloadableSpec::new(direct.to_string()).with_filename(link.name.clone());
        Ok(spec)
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::account_required(
            "NitroFlare premium download requires the account password, which is not exposed on AccountHandle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_plugin_api::testkit::{MockPluginContext, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, SecretString};

    fn plugin() -> NitroflarePlugin {
        NitroflarePlugin::new()
    }

    fn login(user: &str, pass: &str) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), HOST, user, AccountType::Unknown),
            password: SecretString::new(pass.to_string()),
            cookies: CookieJar::new(),
        }
    }

    #[tokio::test]
    async fn login_api_parses_premium_and_sends_credentials() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://nitroflare.com/api/v2/getKeyInfo*",
            rd_plugin_api::testkit::FixtureResponse::ok().text(
                r#"{"result":{"status":"active","trafficLeft":1000,"trafficMax":2000,"expiryDate":"2027-01-02 10:00:00"}}"#,
            ),
        );
        let result = plugin()
            .fetch_account_info(login("user@example.com", "secret-key"), &mock.context())
            .await
            .expect("login ok");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.traffic_left, Some(1000));
        assert_eq!(result.info.traffic_max, Some(2000));
        assert_eq!(
            result.info.valid_until,
            parse_datetime_ms("2027-01-02 10:00:00", "%Y-%m-%d %H:%M:%S")
        );
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 1);
        let query = recorded[0].url.query().unwrap_or_default();
        assert!(query.contains("user=user%40example.com"));
        assert!(query.contains("premiumKey=secret-key"));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn login_api_maps_wrong_login_to_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Get,
            "https://nitroflare.com/api/v2/getKeyInfo*",
            rd_plugin_api::testkit::FixtureResponse::ok()
                .text(r#"{"type":"error","message":"Wrong login","code":8}"#),
        );
        let err = plugin()
            .fetch_account_info(login("user@example.com", "bad"), &mock.context())
            .await
            .expect_err("invalid login");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_reads_api_file_info() {
        let harness = PluginTestHarness::new(plugin().id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            rd_http::Method::Get,
            "https://nitroflare.com/api/v2/getFileInfo*",
            rd_plugin_api::testkit::FixtureResponse::ok().text(
                r#"{"result":{"files":{"ABC123":{"status":"online","name":"file.bin","size":1234}}}}"#,
            ),
        );
        let mut link = harness.link("https://nitroflare.com/view/ABC123/file.bin");
        let availability = harness
            .check_link(&plugin(), &mut link, None)
            .await
            .unwrap();
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "file.bin");
        assert_eq!(link.size, Some(1234));
        harness.assert_all_consumed();
    }
}
