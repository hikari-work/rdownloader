//! `MediafireCom` host plugin (`jd/plugins/hoster/MediafireCom.java`, revision 54385).
//!
//! Link checks use the public `file/get_info.php` API. Free download resolution reuses stored
//! `directurl` properties / direct CDN links, otherwise scrapes the download page in legacy order.

use std::sync::LazyLock;

use async_trait::async_trait;
use base64::Engine as _;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, EntryKind, HostPlugin,
    ManifestEntry, PluginContext, PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::first_wave_cloud::mediafire::get_file_id_from_url;
use crate::first_wave_cloud::value_as_i64;
use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const MEDIAFIRE_ID: &str = "hoster:mediafire.com";
pub const MEDIAFIRE_NAME: &str = "MediafireCom";

const FILE_URL_PATTERN: &str = r"(?i)^https?://(?:(?:www|app)\.)?(?:mediafire\.com|mfi\.re)/file/[a-z0-9]+(?:[^?#]*)(?:\?[^#]*)?$";
const DIRECT_URL_PATTERN: &str = r"(?i)^https?://download\d+\.mediafire(?:cdn)?\.com/.+$";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: MEDIAFIRE_ID.to_string(),
        kind: PluginKind::Host,
        name: MEDIAFIRE_NAME.to_string(),
        display_name: Some("mediafire.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![
            "mediafire.com".to_string(),
            "*.mediafire.com".to_string(),
            "mfi.re".to_string(),
            "*.mfi.re".to_string(),
        ],
        url_patterns: vec![FILE_URL_PATTERN.to_string(), DIRECT_URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

static DIRECT_CDN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(DIRECT_URL_PATTERN).expect("direct cdn regex is valid"));
static KNO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)kNO\s*=\s*"(https?://[^"]+)""#).expect("mediafire kNO regex is valid")
});
static DOWNLOAD_BUTTON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)href\s*=\s*"(https?://[^"]+)"\s*id\s*=\s*"downloadButton""#)
        .expect("mediafire downloadButton regex is valid")
});
static BODY_DIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://download\d+\.mediafire(?:cdn)?\.com/[^/]+/[a-z0-9]+/[^/"'\s<>]+"#)
        .expect("mediafire body direct regex is valid")
});
static SCRAMBLED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)data-scrambled-url\s*=\s*"([^"]*)""#)
        .expect("mediafire scrambled url regex is valid")
});
static DELETE_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}").expect("delete date regex is valid"));

fn parse_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "yes" | "true" | "1"
    )
}

fn file_id_for(link: &DownloadLink) -> Option<String> {
    link.properties
        .get("fileid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| get_file_id_from_url(&link.url))
}

fn apply_file_info(link: &mut DownloadLink, file: &serde_json::Map<String, Value>) {
    if let Some(filename) = file
        .get("filename")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = filename.to_string();
        link.final_filename = Some(filename.to_string());
    }
    if let Some(size) = file
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size >= 0)
    {
        link.size = Some(size);
    }
    if !file
        .get("privacy")
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case("public"))
    {
        link.properties
            .insert("privatefile".to_string(), Value::Bool(true));
    }
    if file
        .get("password_protected")
        .and_then(Value::as_str)
        .is_some_and(parse_boolean)
    {
        link.properties
            .insert("passwordProtected".to_string(), Value::Bool(true));
    }
}

fn is_deleted(file: &serde_json::Map<String, Value>) -> bool {
    file.get("delete_date")
        .and_then(Value::as_str)
        .is_some_and(|date| DELETE_DATE_RE.is_match(date))
}

fn stored_direct_url(link: &DownloadLink) -> Option<String> {
    let url = link.url.trim();
    if DIRECT_CDN_RE.is_match(url) {
        return Some(url.to_string());
    }
    link.properties
        .get("directurl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn https_page_url(raw: &str) -> Option<Url> {
    let mut url = Url::parse(raw.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    if url.scheme() == "http" {
        url.set_scheme("https").ok()?;
    }
    Some(url)
}

fn is_mediafire_page_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if host.starts_with("download") || host.contains("mediafirecdn") {
        return false;
    }
    host == "mediafire.com"
        || host.ends_with(".mediafire.com")
        || host == "mfi.re"
        || host.ends_with(".mfi.re")
}

fn decode_scrambled(raw: &str) -> Option<String> {
    let input = raw.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(input))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .ok()?;
    let text = String::from_utf8_lossy(&decoded);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn extract_from_body(body: &str) -> Option<String> {
    if let Some(caps) = KNO_RE.captures(body) {
        return Some(caps[1].to_string());
    }
    if let Some(caps) = DOWNLOAD_BUTTON_RE.captures(body) {
        return Some(caps[1].to_string());
    }
    if let Some(found) = BODY_DIRECT_RE.find(body) {
        return Some(found.as_str().to_string());
    }
    SCRAMBLED_RE
        .captures(body)
        .and_then(|caps| decode_scrambled(&caps[1]))
}

fn kno_url(body: &str) -> Option<String> {
    KNO_RE.captures(body).map(|caps| caps[1].to_string())
}

fn cloudflare_challenge(status: u16, cf_mitigated: Option<&str>, body: &str) -> bool {
    if matches!(status, 403 | 503) {
        return true;
    }
    if cf_mitigated.is_some_and(|value| value.eq_ignore_ascii_case("challenge")) {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("just a moment")
        || lower.contains("cf-challenge")
        || lower.contains("challenge-platform")
        || lower.contains("window._cf_chl_opt")
}

struct PageResponse {
    status: u16,
    url: Url,
    cf_mitigated: Option<String>,
    location: Option<String>,
    body: String,
}

async fn get_page(cx: &PluginContext, url: Url) -> Result<PageResponse, PluginError> {
    let mut profile = plugin_profile();
    let response = cx
        .http
        .request(&mut profile, RequestSpec::get(url).follow_redirects(false))
        .await
        .map_err(map_http_error)?;
    let status = response.status;
    let url = response.url.clone();
    let cf_mitigated = response.header("cf-mitigated").map(str::to_string);
    let location = response.header("location").map(str::to_string);
    let body = response.body.text().await.map_err(map_http_error)?;
    Ok(PageResponse {
        status,
        url,
        cf_mitigated,
        location,
        body,
    })
}

/// `MediafireCom` hoster.
pub struct MediafireCom {
    id: PluginId,
}

impl Default for MediafireCom {
    fn default() -> Self {
        Self::new()
    }
}

impl MediafireCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("mediafire.com"),
        }
    }

    async fn scrape_direct_url(
        &self,
        link: &DownloadLink,
        cx: &PluginContext,
    ) -> Result<String, PluginError> {
        let mut page_url = https_page_url(&link.url)
            .ok_or_else(|| PluginError::defect("mediafire: invalid url"))?;
        for _ in 0..3 {
            let page = get_page(cx, page_url.clone()).await?;
            if cloudflare_challenge(page.status, page.cf_mitigated.as_deref(), &page.body) {
                return Err(PluginError::temp_unavailable(format!(
                    "mediafire download page blocked by Cloudflare challenge (status {})",
                    page.status
                )));
            }
            if matches!(page.status, 404 | 410) {
                return Err(PluginError::offline("mediafire file not found"));
            }
            if let Some(direct) = kno_url(&page.body) {
                return Ok(direct);
            }
            if (300..=399).contains(&page.status) {
                let Some(location) = page.location.as_deref() else {
                    return Err(PluginError::temp_unavailable(
                        "mediafire redirect without Location header",
                    ));
                };
                let resolved = html::resolve_url(&page.url, location).ok_or_else(|| {
                    PluginError::temp_unavailable("mediafire invalid redirect Location header")
                })?;
                if is_mediafire_page_url(&resolved) {
                    page_url = Url::parse(&resolved)
                        .map_err(|_| PluginError::defect("mediafire invalid redirect url"))?;
                    continue;
                }
                return Ok(resolved);
            }
            if !(200..=299).contains(&page.status) {
                return Err(PluginError::temp_unavailable(format!(
                    "mediafire download page status {}",
                    page.status
                )));
            }
            if let Some(direct) = extract_from_body(&page.body) {
                return Ok(direct);
            }
            return Err(PluginError::temp_unavailable(
                "mediafire: no direct download URL found on page",
            ));
        }
        Err(PluginError::temp_unavailable(
            "mediafire: too many page redirects",
        ))
    }
}

#[async_trait]
impl HostPlugin for MediafireCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::PREMIUM
            | PluginFeatures::COOKIE_LOGIN_OPTIONAL
            | PluginFeatures::USERNAME_IS_EMAIL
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
        let Some(file_id) = file_id_for(link) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let api_url = format!(
            "https://www.mediafire.com/api/1.5/file/get_info.php?quick_key={file_id}&response_format=json"
        );
        let Ok(url) = Url::parse(&api_url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut profile = plugin_profile();
        let spec = RequestSpec::get(url)
            .header("Accept", "*/*")
            .header("X-Requested-With", "XMLHttpRequest");
        let response = match cx.http.request(&mut profile, spec).await {
            Ok(response) => response,
            Err(_) => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        };
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        if !(200..=299).contains(&status) {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        let body = match response.body.text().await {
            Ok(body) => body,
            Err(_) => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&body) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let Some(response_obj) = parsed.get("response").and_then(Value::as_object) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let result = response_obj
            .get("result")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let api_error = response_obj
            .get("error")
            .is_some_and(|value| !value.is_null());
        if result.eq_ignore_ascii_case("error") || api_error {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        let Some(file_obj) = response_obj.get("file_info").and_then(Value::as_object) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        apply_file_info(link, file_obj);
        if is_deleted(file_obj) {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let direct = match stored_direct_url(link) {
            Some(direct) => direct,
            None => self.scrape_direct_url(link, cx).await?,
        };
        link.resumeable = Some(true);
        link.availability = Availability::Online;
        Ok(DownloadableSpec {
            url: direct,
            headers: Vec::new(),
            filename: Some(link.name.clone()),
            size: link.size,
            resumeable: true,
            max_chunks: 1,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        crate::hosters::mediafire::MediafirePlugin::new()
            .fetch_account_info(login, cx)
            .await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        crate::hosters::mediafire::MediafirePlugin::new()
            .handle_premium(link, account, cx)
            .await
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const FILE_URL: &str =
        "https://www.mediafire.com/file/zdmfk5x2p76ukhk/AOT_2_-_English_Patched.zip/file";
    const API_URL: &str = "https://www.mediafire.com/api/1.5/file/get_info.php?quick_key=zdmfk5x2p76ukhk&response_format=json";

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(
            PluginId::hoster("mediafire.com"),
            PluginEnvironment::LinkCheck,
        )
    }

    #[test]
    fn manifest_validates_and_matches_file_and_direct_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("mediafire.com"));
        assert!(validated.matches_host("www.mediafire.com"));
        assert!(validated.matches_host("mfi.re"));
        for raw in [
            FILE_URL,
            "https://www.mediafire.com/file/abc123/name.zip",
            "https://mfi.re/file/abc123",
            "https://download123.mediafire.com/hash/abc123/name.zip",
            "https://download123.mediafirecdn.com/hash/abc123/name.zip",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        assert!(!validated
            .matches_url(&Url::parse("https://www.mediafire.com/folder/abcdefghijklm").unwrap()));
    }

    #[tokio::test]
    async fn check_link_reads_api_file_info() {
        let harness = new_harness();
        harness.expect(
            Method::Get,
            API_URL,
            FixtureResponse::ok().text(
                &serde_json::json!({"response":{"result":"Success","file_info":{
                    "filename":"AOT 2 - English Patched.zip",
                    "size":2858053411i64,
                    "privacy":"public",
                    "password_protected":"no"
                }}})
                .to_string(),
            ),
        );
        let plugin = MediafireCom::new();
        let mut link = harness.link(FILE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "AOT 2 - English Patched.zip");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("AOT 2 - English Patched.zip")
        );
        assert_eq!(link.size, Some(2858053411));
        assert!(!link.properties.contains_key("privatefile"));
        assert!(!link.properties.contains_key("passwordProtected"));
        harness.assert_all_consumed();
        assert_eq!(harness.recorded().len(), 1);
    }

    #[tokio::test]
    async fn check_link_maps_api_error_to_offline_and_unexpected_to_uncheckable() {
        let plugin = MediafireCom::new();

        let harness = new_harness();
        harness.expect(
            Method::Get,
            API_URL,
            FixtureResponse::ok().text(
                &serde_json::json!({"response":{"result":"Error","error":110,"message":"File not found"}})
                    .to_string(),
            ),
        );
        let mut link = harness.link(FILE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();

        let unexpected = new_harness();
        unexpected.expect(
            Method::Get,
            API_URL,
            FixtureResponse::ok().text("<html>not json</html>"),
        );
        let mut link = unexpected.link(FILE_URL);
        let availability = unexpected
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(link.availability, Availability::Uncheckable);
        unexpected.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_uses_direct_cdn_url_and_directurl_property_without_requests() {
        let plugin = MediafireCom::new();
        let direct = "https://download123.mediafire.com/hash/abc123/name.zip";

        let harness = new_harness();
        let mut link = harness.link(direct);
        link.name = "name.zip".to_string();
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, direct);
        assert_eq!(spec.filename.as_deref(), Some("name.zip"));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert!(harness.recorded().is_empty());

        let stored = new_harness();
        let mut link = stored.link("https://www.mediafire.com/file/abc123/name.zip");
        link.name = "name.zip".to_string();
        link.properties
            .insert("directurl".to_string(), Value::String(direct.to_string()));
        let spec = stored
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, direct);
        assert!(stored.recorded().is_empty());
    }

    #[tokio::test]
    async fn handle_free_extracts_kn_and_download_button() {
        let plugin = MediafireCom::new();

        let kno = new_harness();
        let kno_direct = "https://download999.mediafire.com/hash/abc123/name.zip";
        kno.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::ok().text(&format!(r#"<script>var kNO = "{kno_direct}";</script>"#)),
        );
        let mut link = kno.link(FILE_URL);
        link.name = "name.zip".to_string();
        let spec = kno.handle(&plugin, &mut link, None).await.expect("handle");
        assert_eq!(spec.url, kno_direct);
        kno.assert_all_consumed();

        let button = new_harness();
        let button_direct = "https://download777.mediafire.com/hash/abc123/name.zip";
        button.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::ok().text(&format!(
                r#"<a href="{button_direct}" id="downloadButton">Download</a>"#
            )),
        );
        let mut link = button.link(FILE_URL);
        link.name = "name.zip".to_string();
        let spec = button
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, button_direct);
        button.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_extracts_direct_regex_redirect_and_scrambled_url() {
        let plugin = MediafireCom::new();

        let regex_harness = new_harness();
        let regex_direct = "https://download555.mediafirecdn.com/hash/abc123/name.zip";
        regex_harness.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::ok().text(&format!("<p>Download: {regex_direct}</p>")),
        );
        let mut link = regex_harness.link(FILE_URL);
        link.name = "name.zip".to_string();
        let spec = regex_harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, regex_direct);
        regex_harness.assert_all_consumed();

        let redirect = new_harness();
        let redirect_direct = "https://download333.mediafire.com/hash/abc123/name.zip";
        redirect.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::new(302).location(redirect_direct),
        );
        let mut link = redirect.link(FILE_URL);
        link.name = "name.zip".to_string();
        let spec = redirect
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, redirect_direct);
        redirect.assert_all_consumed();

        let scrambled = new_harness();
        let scrambled_direct = "https://download222.mediafire.com/hash/abc123/name.zip";
        let encoded = base64::engine::general_purpose::STANDARD.encode(scrambled_direct.as_bytes());
        scrambled.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::ok().text(&format!(
                r#"<button data-scrambled-url="{encoded}">Download</button>"#
            )),
        );
        let mut link = scrambled.link(FILE_URL);
        link.name = "name.zip".to_string();
        let spec = scrambled
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, scrambled_direct);
        scrambled.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_cloudflare_403_and_missing_url_are_temp_unavailable() {
        let plugin = MediafireCom::new();

        let challenge = new_harness();
        challenge.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::new(403)
                .header("cf-mitigated", "challenge")
                .text("<html><title>Just a moment...</title></html>"),
        );
        let mut link = challenge.link(FILE_URL);
        link.name = "name.zip".to_string();
        let error = challenge
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("cloudflare challenge");
        assert_eq!(error.kind, PluginErrorKind::TempUnavailable);
        assert!(error.message.to_ascii_lowercase().contains("cloudflare"));
        challenge.assert_all_consumed();

        let missing = new_harness();
        missing.expect(
            Method::Get,
            FILE_URL,
            FixtureResponse::ok().text("<html><body>No download link here</body></html>"),
        );
        let mut link = missing.link(FILE_URL);
        link.name = "name.zip".to_string();
        let error = missing
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("missing url");
        assert_eq!(error.kind, PluginErrorKind::TempUnavailable);
        missing.assert_all_consumed();
    }
}
