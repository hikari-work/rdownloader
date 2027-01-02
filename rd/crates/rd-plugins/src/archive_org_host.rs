//! `ArchiveOrg` hoster port (`jd/plugins/hoster/ArchiveOrg.java`, revision 53162).
//!
//! Public item downloads plus archive.org account login/cookie validation. Book lending,
//! `X-Obfuscate` deobfuscation, audio/video playlist filename scheme and `ArchiveOrgConfig`
//! are not ported.

use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountInfo, AccountType, Availability, Clock, DownloadLink, PluginId};
use rd_http::{BrowserProfile, CookieJar, RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::hosters::common::{body_text, hoster_manifest, parse_json, send, value_as_i64};
use crate::html::{html_unescape, sanitize_filename};
use crate::http_util::plugin_profile;

pub const ARCHIVE_ORG_ID: &str = "hoster:archive.org";
pub const ARCHIVE_ORG_NAME: &str = "ArchiveOrg";

const HOST: &str = "archive.org";
const URL_PATTERN: &str =
    r"(?i)^https?://(?:[A-Za-z0-9_.-]+\.)?archive\.org/download/[^/]+/[^/]+(?:/.*)?$";
const ARCHIVE_CONTENT_PATTERN: &str = r"(?i)^.+\.(zip|rar|7z|gz|tar|lz)/.+$";
const NOT_DOWNLOADABLE_CACHE_MS: i64 = 3 * 60 * 60 * 1000;
const ERRORMSG_FILE_NOT_DOWNLOADABLE: &str =
    "The item is not available due to issues with the item's content.";
const USER_AGENT: &str = "JDownloader";

const LOGIN_PAGE_URL: &str = "https://archive.org/login";
const CSRF_URL: &str = "https://archive.org/services/csrf-token";
const LOGIN_POST_URL: &str = "https://archive.org/services/account/login/";
const WHOAMI_URL: &str = "https://archive.org/services/user.php?op=whoami";

static ARCHIVE_CONTENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(ARCHIVE_CONTENT_PATTERN).expect("archive content pattern regex is valid")
});

fn features() -> PluginFeatures {
    PluginFeatures::COOKIE_LOGIN_OPTIONAL | PluginFeatures::USERNAME_IS_EMAIL
}

pub fn manifest() -> PluginManifest {
    hoster_manifest(
        ARCHIVE_ORG_ID,
        ARCHIVE_ORG_NAME,
        &["archive.org", "*.archive.org"],
        &[URL_PATTERN],
        features(),
    )
}

pub struct ArchiveOrg {
    id: PluginId,
}

impl Default for ArchiveOrg {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveOrg {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }

    async fn resolve_download(
        &self,
        link: &mut DownloadLink,
        account_present: bool,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if let Some(remaining) = cached_not_downloadable_remaining(link, cx.clock.now_ms()) {
            return Err(
                PluginError::temp_unavailable(ERRORMSG_FILE_NOT_DOWNLOADABLE)
                    .with_wait(Duration::from_millis(u64::try_from(remaining).unwrap_or(0))),
            );
        }
        resolve_metadata(link, account_present, cx).await?;
        let archive = is_archive_content(&link.url);
        let resumeable = !archive;
        let max_chunks = if archive { 1 } else { 0 };
        link.resumeable = Some(resumeable);
        Ok(DownloadableSpec {
            url: link.url.clone(),
            headers: Vec::new(),
            filename: Some(link.name.clone()),
            size: link.size,
            resumeable,
            max_chunks,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }
}

fn profile_with(cookies: CookieJar) -> BrowserProfile {
    let mut profile = plugin_profile();
    profile.allow_status(401);
    profile.cookies = cookies;
    profile
}

fn get_spec(url: Url) -> RequestSpec {
    RequestSpec::get(url).header("User-Agent", USER_AGENT)
}

fn parse_url(raw: &str) -> Result<Url, PluginError> {
    Url::parse(raw).map_err(|_| PluginError::defect("archive.org: invalid url"))
}

fn link_url(link: &DownloadLink) -> Result<Url, PluginError> {
    parse_url(link.url.trim())
}

fn property_bool(link: &DownloadLink, key: &str) -> bool {
    match link.properties.get(key) {
        Some(Value::Bool(true)) => true,
        Some(Value::String(text)) => {
            text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("1")
        }
        _ => false,
    }
}

fn property_i64(link: &DownloadLink, key: &str) -> Option<i64> {
    link.properties.get(key).and_then(value_as_i64)
}

fn cached_not_downloadable_remaining(link: &DownloadLink, now_ms: i64) -> Option<i64> {
    let timestamp = property_i64(link, "is_not_downloadable_timestamp")?;
    if timestamp <= 0 {
        return None;
    }
    let remaining = timestamp + NOT_DOWNLOADABLE_CACHE_MS - now_ms;
    (remaining > 0).then_some(remaining)
}

fn is_archive_content(url: &str) -> bool {
    ARCHIVE_CONTENT_RE.is_match(url)
}

fn cloudflare_challenge(status: u16, cf_mitigated: Option<&str>, body_lower: &str) -> bool {
    if !matches!(status, 403 | 503) {
        return false;
    }
    if cf_mitigated.is_some_and(|value| value.eq_ignore_ascii_case("challenge")) {
        return true;
    }
    [
        "just a moment",
        "cf-challenge",
        "challenge-platform",
        "window._cf_chl_opt",
    ]
    .iter()
    .any(|marker| body_lower.contains(marker))
}

fn has_cookie(profile: &BrowserProfile, key: &str) -> bool {
    profile.cookies.cookies().iter().rev().any(|cookie| {
        cookie.key == key
            && !cookie.value.is_empty()
            && !cookie.value.eq_ignore_ascii_case("deleted")
            && cookie.matches_host(HOST)
    })
}

fn apply_metadata(link: &mut DownloadLink, response: &Response, final_url: &Url) {
    let property_filename = link
        .properties
        .get("filename")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    let disposition = response
        .content_disposition_filename()
        .map(|raw| sanitize_filename(&html_unescape(&raw)))
        .filter(|name| !name.is_empty());
    let existing = (!link.name.trim().is_empty()).then(|| link.name.clone());
    let url_name = final_url
        .path_segments()
        .and_then(|segments| segments.filter(|s| !s.is_empty()).next_back())
        .map(|raw| sanitize_filename(&html_unescape(raw)))
        .filter(|name| !name.is_empty());
    if let Some(name) = property_filename.or(disposition).or(existing).or(url_name) {
        link.name = name.clone();
        link.final_filename = Some(name);
    }
    if let Some(size) = response
        .content_length()
        .and_then(|value| i64::try_from(value).ok())
        .filter(|value| *value > 0)
    {
        link.size = Some(size);
    }
}

async fn resolve_metadata(
    link: &mut DownloadLink,
    account_present: bool,
    cx: &PluginContext,
) -> Result<(), PluginError> {
    let url = link_url(link)?;
    let mut profile = profile_with(CookieJar::new());
    let response = send(cx, &mut profile, get_spec(url)).await?;
    let status = response.status;
    let cf_mitigated = response.header("cf-mitigated").map(str::to_string);
    let final_url = response.url.clone();
    match status {
        200 | 206 => {
            apply_metadata(link, &response, &final_url);
            link.availability = Availability::Online;
            Ok(())
        }
        403 => {
            let body = body_text(cx, response).await?;
            let lower = body.to_ascii_lowercase();
            if cloudflare_challenge(status, cf_mitigated.as_deref(), &lower) {
                return Err(PluginError::temp_unavailable(
                    "archive.org: cloudflare challenge",
                ));
            }
            if lower.contains("you must log in to view this content")
                || lower.contains("the item is not available due to issues")
            {
                if account_present {
                    link.properties.insert(
                        "is_not_downloadable_timestamp".to_string(),
                        Value::from(cx.clock.now_ms()),
                    );
                    return Err(PluginError::temp_unavailable(
                        ERRORMSG_FILE_NOT_DOWNLOADABLE,
                    ));
                }
                return Err(PluginError::account_required(
                    "archive.org: item requires account or is temporarily unavailable",
                ));
            }
            if lower.contains("item not available") {
                return Err(PluginError::temp_unavailable(
                    "archive.org: server error 403: item not available",
                ));
            }
            Err(PluginError::fatal(
                "archive.org: final download url did not lead to downloadable content",
            ))
        }
        404 | 410 => Err(PluginError::file_not_found("archive.org: file not found")),
        401 => Err(PluginError::temp_unavailable(
            "archive.org: server error 401",
        )),
        429 | 500..=599 => Err(PluginError::temp_unavailable(format!(
            "archive.org: server error {status}"
        ))),
        _ => Err(PluginError::fatal(format!(
            "archive.org: unexpected status {status}"
        ))),
    }
}

async fn whoami(profile: &mut BrowserProfile, cx: &PluginContext) -> Result<bool, PluginError> {
    let url = parse_url(WHOAMI_URL)?;
    let response = send(cx, profile, get_spec(url)).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    if !(200..=299).contains(&status) {
        return Ok(false);
    }
    let parsed = parse_json("archive.org whoami", &body)?;
    Ok(parsed.get("success") == Some(&Value::Bool(true)))
}

fn free_account_info() -> AccountInfo {
    AccountInfo {
        hoster: HOST.to_string(),
        account_type: AccountType::Free,
        valid: true,
        traffic_left: None,
        concurrent_use_possible: true,
        ..Default::default()
    }
}

fn login_result(login: &AccountLogin, cookies: CookieJar) -> AccountLoginResult {
    AccountLoginResult {
        info: free_account_info(),
        cookies: Some(cookies),
        properties: login.account.properties.clone(),
    }
}

async fn full_login(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<AccountLoginResult, PluginError> {
    let mut profile = profile_with(CookieJar::new());

    let response = send(cx, &mut profile, get_spec(parse_url(LOGIN_PAGE_URL)?)).await?;
    let status = response.status;
    let _ = body_text(cx, response).await?;
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "archive.org: login page status {status}"
        )));
    }

    let response = send(cx, &mut profile, get_spec(parse_url(CSRF_URL)?)).await?;
    let body = body_text(cx, response).await?;
    let parsed = parse_json("archive.org csrf-token", &body)?;
    let token = parsed
        .get("value")
        .and_then(|value| value.get("token"))
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| PluginError::defect("archive.org: csrf token missing"))?
        .to_string();

    let payload = serde_json::json!({
        "username": login.account.username.trim(),
        "password": login.password.expose_secret(),
        "remember": "true",
        "t": token,
    });
    let post = RequestSpec::post(parse_url(LOGIN_POST_URL)?)
        .header("Content-Type", "application/json")
        .header("x-csrf-token", token)
        .header("User-Agent", USER_AGENT)
        .body(payload.to_string());
    let response = send(cx, &mut profile, post).await?;
    let body = body_text(cx, response).await?;
    let parsed = serde_json::from_str::<Value>(&body)
        .map_err(|_| PluginError::account_invalid("archive.org login failed"))?;
    if parsed.get("success") != Some(&Value::Bool(true)) {
        let message = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("archive.org login failed");
        return Err(PluginError::account_invalid(message.to_string()));
    }

    if !has_cookie(&profile, "logged-in-sig") {
        return Err(PluginError::account_invalid(
            "Login cookie 'logged-in-sig' is missing",
        ));
    }
    if !whoami(&mut profile, cx).await? {
        return Err(PluginError::account_invalid("archive.org login failed"));
    }
    Ok(login_result(login, profile.cookies))
}

#[async_trait]
impl HostPlugin for ArchiveOrg {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        features()
    }

    fn can_handle(
        &self,
        link: &DownloadLink,
        account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> bool {
        !(account.is_none() && property_bool(link, "is_account_required"))
    }

    fn resumeable(&self, link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        !is_archive_content(&link.url)
    }

    fn max_chunks(&self) -> u32 {
        0
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        if property_bool(link, "is_account_required") && account.is_none() {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        if cached_not_downloadable_remaining(link, cx.clock.now_ms()).is_some() {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        match resolve_metadata(link, account.is_some(), cx).await {
            Ok(()) => Ok(Availability::Online),
            Err(err) if err.kind == PluginErrorKind::Stopped => Err(err),
            Err(err)
                if matches!(
                    err.kind,
                    PluginErrorKind::FileNotFound | PluginErrorKind::Offline
                ) =>
            {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            Err(_) => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if property_bool(link, "is_account_required") {
            return Err(PluginError::account_required(
                "archive.org: account required",
            ));
        }
        self.resolve_download(link, false, cx).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve_download(link, true, cx).await
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        if !login.cookies.is_empty() {
            let mut profile = profile_with(login.cookies.clone());
            match whoami(&mut profile, cx).await {
                Ok(true) => return Ok(login_result(&login, profile.cookies)),
                Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
                Ok(false) | Err(_) => {}
            }
            if login.password.expose_secret().trim().is_empty() {
                return Err(PluginError::account_invalid(
                    "archive.org: login cookies invalid and password missing",
                ));
            }
        }
        if login.password.expose_secret().trim().is_empty() {
            return Err(PluginError::account_invalid(
                "archive.org: password or cookies required",
            ));
        }
        full_login(&login, cx).await
    }
}

#[cfg(test)]
mod tests {
    use rd_core::AccountId;
    use rd_http::Method;
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, PluginTestHarness, TEST_EPOCH_MS,
    };
    use rd_plugin_api::{PluginEnvironment, SecretString};

    use super::*;

    #[test]
    fn manifest_validates_and_registers_archive_org() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("archive.org"));
        assert!(validated.matches_host("archive.org"));
        assert!(validated.matches_host("ia800.us.archive.org"));
        for raw in [
            "https://archive.org/download/alicesadventures19033gut/19033-8.txt",
            "http://archive.org/download/item/file.zip",
            "https://ia800.us.archive.org/download/item/dir/file.mp4",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "hoster should match {raw}"
            );
        }
        for raw in [
            "https://archive.org/details/item",
            "https://archive.org/download/item",
            "https://archive.org/",
            "https://web.archive.org/web/2020/https://example.test/",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "hoster should reject {raw}"
            );
        }
        let registry = crate::registry();
        let id = PluginId::hoster("archive.org");
        assert!(registry.host_plugin_by_id(&id).is_some());
        assert!(registry.descriptor(&id).is_some());
    }

    #[tokio::test]
    async fn check_link_follows_redirect_and_reads_metadata() {
        let plugin = ArchiveOrg::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let url = "https://archive.org/download/alicesadventures19033gut/19033-8.txt";
        let final_url =
            "https://dn721506.ca.archive.org/0/items/alicesadventures19033gut/19033-8.txt";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::new(302).location(final_url),
        );
        harness.expect(
            Method::Get,
            final_url,
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"19033-8.txt\"",
                )
                .header("Content-Length", "74735"),
        );
        let mut link = harness.link(url);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "19033-8.txt");
        assert_eq!(link.final_filename.as_deref(), Some("19033-8.txt"));
        assert_eq!(link.size, Some(74735));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[0].url.as_str(), url);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_handles_errors_cached_filename_and_account_property() {
        let plugin = ArchiveOrg::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);

        let not_found_url = "https://archive.org/download/item/missing.txt";
        harness.expect(Method::Get, not_found_url, FixtureResponse::new(404));
        let mut link = harness.link(not_found_url);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);

        let server_error_url = "https://archive.org/download/item/error.txt";
        harness.expect(Method::Get, server_error_url, FixtureResponse::new(500));
        let mut link = harness.link(server_error_url);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);

        let challenge_url = "https://archive.org/download/item/challenge.txt";
        harness.expect(
            Method::Get,
            challenge_url,
            FixtureResponse::new(403)
                .header("cf-mitigated", "challenge")
                .text("<title>Just a moment...</title>"),
        );
        let mut link = harness.link(challenge_url);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);

        let cached_url = "https://archive.org/download/item/other.txt";
        harness.expect(
            Method::Get,
            cached_url,
            FixtureResponse::ok()
                .header("Content-Disposition", "attachment; filename=\"other.txt\"")
                .header("Content-Length", "5"),
        );
        let mut link = harness.link(cached_url);
        link.properties.insert(
            "filename".to_string(),
            Value::String("cached.txt".to_string()),
        );
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "cached.txt");
        harness.assert_all_consumed();

        let no_http = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let mut link = no_http.link("https://archive.org/download/item/account.txt");
        link.properties
            .insert("is_account_required".to_string(), Value::Bool(true));
        let availability = no_http
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert!(no_http.recorded().is_empty());

        let mut link = no_http.link("https://archive.org/download/item/cached-gone.txt");
        link.properties.insert(
            "is_not_downloadable_timestamp".to_string(),
            Value::from(TEST_EPOCH_MS),
        );
        let availability = no_http
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert!(no_http.recorded().is_empty());
        no_http.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_direct_spec_and_archive_limits() {
        let plugin = ArchiveOrg::new();
        let url = "https://archive.org/download/alicesadventures19033gut/19033-8.txt";
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"19033-8.txt\"",
                )
                .header("Content-Length", "74735"),
        );
        let mut link = harness.link(url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, link.url);
        assert_eq!(spec.filename.as_deref(), Some("19033-8.txt"));
        assert_eq!(spec.size, Some(74735));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert!(spec.headers.is_empty());
        assert_eq!(link.resumeable, Some(true));
        harness.assert_all_consumed();

        let archive_url = "https://archive.org/download/item/data.zip/inner/file.txt";
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            archive_url,
            FixtureResponse::ok().header("Content-Length", "10"),
        );
        let mut link = harness.link(archive_url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(link.resumeable, Some(false));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_maps_errors_and_requires_account() {
        let plugin = ArchiveOrg::new();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://archive.org/download/item/missing.txt";
        harness.expect(Method::Get, url, FixtureResponse::new(404));
        let mut link = harness.link(url);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("404");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://archive.org/download/item/error.txt";
        harness.expect(Method::Get, url, FixtureResponse::new(500));
        let mut link = harness.link(url);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("500");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://archive.org/download/item/login.txt";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::new(403).text("<div>You must log in to view this content</div>"),
        );
        let mut link = harness.link(url);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("login required");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let url = "https://archive.org/download/item/blocked.txt";
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::new(403).text(
                "<div>Item not available</div><div>The item is not available due to issues with the item's content.</div>",
            ),
        );
        let mut link = harness.link(url);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("not downloadable");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let mut link = harness.link("https://archive.org/download/item/account.txt");
        link.properties
            .insert("is_account_required".to_string(), Value::Bool(true));
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("account property");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        assert!(harness.recorded().is_empty());

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let mut link = harness.link("https://archive.org/download/item/deleted.txt");
        link.properties.insert(
            "is_not_downloadable_timestamp".to_string(),
            Value::from(TEST_EPOCH_MS),
        );
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("cached unavailable");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        assert_eq!(err.wait, Some(Duration::from_millis(3 * 60 * 60 * 1000)));
        assert!(harness.recorded().is_empty());
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn fetch_account_info_full_login_returns_free_account() {
        let plugin = ArchiveOrg::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            LOGIN_PAGE_URL,
            FixtureResponse::ok().text("<html>login</html>"),
        );
        harness.expect(
            Method::Get,
            CSRF_URL,
            FixtureResponse::ok().text(r#"{"value":{"token":"csrf123"}}"#),
        );
        harness.expect(
            Method::Post,
            LOGIN_POST_URL,
            FixtureResponse::ok()
                .set_cookie("logged-in-sig=sig123; Path=/; Domain=archive.org")
                .text(r#"{"success":true}"#),
        );
        harness.expect(
            Method::Get,
            WHOAMI_URL,
            FixtureResponse::ok()
                .text(r#"{"success":true,"value":{"username":"user@example.com"}}"#),
        );
        let mut account = AccountHandle::new(
            AccountId(1),
            "archive.org",
            "user@example.com",
            AccountType::Unknown,
        );
        account
            .properties
            .insert("k".to_string(), Value::String("v".to_string()));
        let login = AccountLogin {
            account,
            password: SecretString::new("secret".to_string()),
            cookies: CookieJar::new(),
        };
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("login succeeds");
        assert_eq!(result.info.hoster, "archive.org");
        assert_eq!(result.info.account_type, AccountType::Free);
        assert!(result.info.valid);
        assert!(result.info.traffic_left.is_none());
        let cookies = result.cookies.expect("cookies");
        assert!(!cookies.is_empty());
        assert_eq!(
            result.properties.get("k"),
            Some(&Value::String("v".to_string()))
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 4);
        let post = &recorded[2];
        assert_eq!(post.method, Method::Post);
        assert_eq!(post.header("x-csrf-token"), Some("csrf123"));
        assert!(post
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json")));
        let parsed: Value =
            serde_json::from_slice(post.body.as_ref().expect("post body")).expect("post body json");
        assert_eq!(
            parsed.get("username").and_then(Value::as_str),
            Some("user@example.com")
        );
        assert_eq!(
            parsed.get("password").and_then(Value::as_str),
            Some("secret")
        );
        assert_eq!(parsed.get("remember").and_then(Value::as_str), Some("true"));
        assert_eq!(parsed.get("t").and_then(Value::as_str), Some("csrf123"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn fetch_account_info_cookie_login_and_invalid_login() {
        let plugin = ArchiveOrg::new();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        let mut cookies = CookieJar::new();
        cookies.apply_set_cookie(
            "logged-in-sig=sig123; Path=/; Domain=archive.org",
            &Url::parse("https://archive.org/").expect("url"),
            0,
        );
        harness.expect(
            Method::Get,
            WHOAMI_URL,
            FixtureResponse::ok()
                .text(r#"{"success":true,"value":{"username":"user@example.com"}}"#),
        );
        let login = AccountLogin {
            account: AccountHandle::new(
                AccountId(1),
                "archive.org",
                "user@example.com",
                AccountType::Unknown,
            ),
            password: SecretString::new(String::new()),
            cookies,
        };
        let result = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect("cookie login succeeds");
        assert_eq!(harness.recorded().len(), 1);
        assert!(!result.cookies.expect("cookies").is_empty());
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        harness.expect(
            Method::Get,
            LOGIN_PAGE_URL,
            FixtureResponse::ok().text("<html>login</html>"),
        );
        harness.expect(
            Method::Get,
            CSRF_URL,
            FixtureResponse::ok().text(r#"{"value":{"token":"csrf123"}}"#),
        );
        harness.expect(
            Method::Post,
            LOGIN_POST_URL,
            FixtureResponse::ok().text(r#"{"success":false,"error":"bad credentials"}"#),
        );
        let login = AccountLogin {
            account: AccountHandle::new(
                AccountId(1),
                "archive.org",
                "user@example.com",
                AccountType::Unknown,
            ),
            password: SecretString::new("wrong".to_string()),
            cookies: CookieJar::new(),
        };
        let err = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect_err("bad password");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(err.message, "bad credentials");
        assert_eq!(harness.recorded().len(), 3);
        harness.assert_all_consumed();

        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::AccountCheck);
        let mut cookies = CookieJar::new();
        cookies.apply_set_cookie(
            "logged-in-sig=sig123; Path=/; Domain=archive.org",
            &Url::parse("https://archive.org/").expect("url"),
            0,
        );
        harness.expect(
            Method::Get,
            WHOAMI_URL,
            FixtureResponse::ok().text(r#"{"success":false}"#),
        );
        let login = AccountLogin {
            account: AccountHandle::new(
                AccountId(1),
                "archive.org",
                "user@example.com",
                AccountType::Unknown,
            ),
            password: SecretString::new(String::new()),
            cookies,
        };
        let err = plugin
            .fetch_account_info(login, &harness.context())
            .await
            .expect_err("invalid cookies");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        harness.assert_all_consumed();
    }
}
