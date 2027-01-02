//! `VidaraTo` host plugin (`jd/plugins/hoster/VidaraTo.java`, revision 54292).
//!
//! Link checks and resolves the API `streaming_url` master HLS playlist. The engine owns HLS
//! downloading; this plugin returns the master URL as the downloadable spec.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{hls_output_filename, Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const VIDARA_ID: &str = "hoster:vidara.to";
pub const VIDARA_NAME: &str = "VidaraTo";
pub const VIDARA_DOMAINS: [&str; 9] = [
    "vidara.to",
    "vidara.so",
    "vidaraa.cc",
    "streamix.so",
    "stmix.io",
    "oisauh.co",
    "vabiou.com",
    "czzbgnw.com",
    "gasobni.com",
];

fn url_pattern() -> String {
    let domains = VIDARA_DOMAINS
        .iter()
        .map(|domain| domain.replace('.', r"\."))
        .collect::<Vec<_>>()
        .join("|");
    format!(r"https?://(?:www\.)?(?:{domains})/(?:e|v)/([A-Za-z0-9]{{12,}})")
}

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&url_pattern()).expect("vidara url pattern regex is valid"));
static HTML_TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title>\s*(.*?)\s*<").expect("title regex is valid"));

pub fn manifest() -> PluginManifest {
    let mut hosts = Vec::with_capacity(VIDARA_DOMAINS.len() * 2);
    for domain in VIDARA_DOMAINS {
        hosts.push(domain.to_string());
        hosts.push(format!("*.{domain}"));
    }
    PluginManifest {
        id: VIDARA_ID.to_string(),
        kind: PluginKind::Host,
        name: VIDARA_NAME.to_string(),
        display_name: Some("vidara.to".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts,
        url_patterns: vec![url_pattern()],
        extensions: Vec::new(),
        features: PluginFeatures::VIDEO_STREAMING,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

struct Target {
    page_url: Url,
    page_url_string: String,
    api_url: Url,
    fid: String,
}

fn parse_target(raw: &str) -> Option<Target> {
    let page_url = Url::parse(raw.trim()).ok()?;
    let caps = URL_RE.captures(page_url.as_str())?;
    let fid = caps[1].to_string();
    let host = page_url.host_str()?;
    let api_url = Url::parse(&format!("https://{host}/api/stream")).ok()?;
    Some(Target {
        page_url,
        page_url_string: raw.trim().to_string(),
        api_url,
        fid,
    })
}

fn stream_request(target: &Target) -> RequestSpec {
    let body = serde_json::json!({
        "device": "web",
        "filecode": target.fid,
    })
    .to_string();
    RequestSpec::post(target.api_url.clone())
        .header("Content-Type", "application/json")
        .body(body)
}

fn has_alphanumeric(value: &str) -> bool {
    value.chars().any(char::is_alphanumeric)
}

fn usable_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    has_alphanumeric(trimmed).then(|| trimmed.to_string())
}

fn api_title(json: &Value) -> Option<String> {
    json.get("title")
        .and_then(Value::as_str)
        .and_then(usable_title)
}

fn streaming_url(json: &Value) -> Option<String> {
    json.get("streaming_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn html_title(page: &str) -> Option<String> {
    let caps = HTML_TITLE_RE.captures(page)?;
    let raw = caps[1].trim();
    let raw = raw.strip_prefix("Watch").unwrap_or(raw).trim_start();
    let decoded = html::html_unescape(raw);
    usable_title(&decoded)
}

async fn fetch_html_title(
    target: &Target,
    cx: &PluginContext,
) -> Result<Option<String>, PluginError> {
    let mut profile = plugin_profile();
    let response = cx
        .http
        .request(&mut profile, RequestSpec::get(target.page_url.clone()))
        .await
        .map_err(map_http_error)?;
    if !(200..=299).contains(&response.status) {
        return Ok(None);
    }
    let body = response.body.text().await.map_err(map_http_error)?;
    Ok(html_title(&body))
}

fn existing_title(link: &DownloadLink, fid: &str) -> Option<String> {
    let name = link.name.trim();
    let lower = name.to_ascii_lowercase();
    let fid_lower = fid.to_ascii_lowercase();
    if name.is_empty()
        || lower == fid_lower
        || lower == format!("{fid_lower}.ts")
        || lower == format!("{fid_lower}.mp4")
    {
        return None;
    }
    let base = if lower.ends_with(".mp4") {
        &name[..name.len() - 4]
    } else if lower.ends_with(".ts") {
        &name[..name.len() - 3]
    } else {
        name
    };
    usable_title(base.trim())
}

/// `VidaraTo` hoster.
pub struct VidaraTo {
    id: PluginId,
}

impl Default for VidaraTo {
    fn default() -> Self {
        Self::new()
    }
}

impl VidaraTo {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("vidara.to"),
        }
    }

    async fn fetch_stream_json(
        &self,
        target: &Target,
        cx: &PluginContext,
    ) -> Result<Value, PluginError> {
        let mut profile = plugin_profile();
        let response = cx
            .http
            .request(&mut profile, stream_request(target))
            .await
            .map_err(map_http_error)?;
        match response.status {
            404 | 410 => {
                return Err(PluginError::offline("vidara video not found"));
            }
            200..=299 => {}
            status => {
                return Err(PluginError::temp_unavailable(format!(
                    "vidara api status {status}"
                )));
            }
        }
        let body = response.body.text().await.map_err(map_http_error)?;
        serde_json::from_str(&body).map_err(|_| PluginError::defect("vidara: invalid api json"))
    }
}

#[async_trait]
impl HostPlugin for VidaraTo {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::VIDEO_STREAMING
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(target) = parse_target(&link.url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut profile = plugin_profile();
        let response = match cx.http.request(&mut profile, stream_request(&target)).await {
            Ok(response) => response,
            Err(_) => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        };
        match response.status {
            404 | 410 => {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            200..=299 => {}
            _ => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        }
        let body = match response.body.text().await {
            Ok(body) => body,
            Err(_) => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        };
        let Ok(json) = serde_json::from_str::<Value>(&body) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let title = match api_title(&json) {
            Some(title) => title,
            None => match fetch_html_title(&target, cx).await {
                Ok(Some(title)) => title,
                _ => target.fid.clone(),
            },
        };
        link.name = hls_output_filename(&title);
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let target =
            parse_target(&link.url).ok_or_else(|| PluginError::defect("vidara: invalid url"))?;
        let json = self.fetch_stream_json(&target, cx).await?;
        let master = streaming_url(&json)
            .ok_or_else(|| PluginError::defect("vidara: missing streaming_url"))?;
        let title = match api_title(&json) {
            Some(title) => title,
            None => match existing_title(link, &target.fid) {
                Some(title) => title,
                None => match fetch_html_title(&target, cx).await {
                    Ok(Some(title)) => title,
                    _ => target.fid.clone(),
                },
            },
        };
        let filename = hls_output_filename(&title);
        link.name = filename.clone();
        link.availability = Availability::Online;
        link.resumeable = Some(false);
        Ok(DownloadableSpec {
            url: master,
            headers: vec![("Referer".to_string(), target.page_url_string)],
            filename: Some(filename),
            size: link.size,
            resumeable: false,
            max_chunks: 1,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("vidara: accounts not supported"))
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("vidara.to"), PluginEnvironment::LinkCheck)
    }

    const PAGE_URL: &str = "https://vidara.so/v/EAiboRJfc8FJY";
    const API_URL: &str = "https://vidara.so/api/stream";
    const MASTER_URL: &str = "https://cdn.vidara.test/master.m3u8?token=abc";

    #[test]
    fn manifest_validates_and_matches_domains() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("vidara.to"));
        for raw in [
            "https://vidara.to/v/EAiboRJfc8FJY",
            "https://www.vidara.so/e/EAiboRJfc8FJY",
            "https://vidaraa.cc/v/EAiboRJfc8FJY",
            "https://streamix.so/v/EAiboRJfc8FJY",
            "https://stmix.io/v/EAiboRJfc8FJY",
            "https://oisauh.co/v/EAiboRJfc8FJY",
            "https://vabiou.com/v/EAiboRJfc8FJY",
            "https://czzbgnw.com/v/EAiboRJfc8FJY",
            "https://gasobni.com/v/EAiboRJfc8FJY",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        assert!(validated.matches_host("vidara.to"));
        assert!(validated.matches_host("www.vidara.so"));
        assert!(!validated.matches_url(&Url::parse("https://vidara.so/x/EAiboRJfc8FJY").unwrap()));
    }

    #[test]
    fn existing_title_strips_ts_and_mp4_and_rejects_fid_placeholders() {
        let harness = new_harness();
        let mut link = harness.link(PAGE_URL);
        link.name = "Clip.mp4".to_string();
        assert_eq!(
            existing_title(&link, "EAiboRJfc8FJY").as_deref(),
            Some("Clip")
        );
        link.name = "Clip.ts".to_string();
        assert_eq!(
            existing_title(&link, "EAiboRJfc8FJY").as_deref(),
            Some("Clip")
        );
        link.name = "EAiboRJfc8FJY.mp4".to_string();
        assert_eq!(existing_title(&link, "EAiboRJfc8FJY"), None);
        link.name = "EAiboRJfc8FJY.ts".to_string();
        assert_eq!(existing_title(&link, "EAiboRJfc8FJY"), None);
        link.name = "EAiboRJfc8FJY".to_string();
        assert_eq!(existing_title(&link, "EAiboRJfc8FJY"), None);
        link.name = String::new();
        assert_eq!(existing_title(&link, "EAiboRJfc8FJY"), None);
    }

    #[tokio::test]
    async fn check_link_uses_api_title_and_posts_json() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            API_URL,
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "streaming_url": MASTER_URL,
                    "title": "Belvaa 015010597"
                })
                .to_string(),
            ),
        );
        let plugin = VidaraTo::new();
        let mut link = harness.link(PAGE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Belvaa 015010597.mp4");
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Post);
        assert_eq!(recorded[0].url.as_str(), API_URL);
        assert_eq!(recorded[0].header("content-type"), Some("application/json"));
        let body: Value =
            serde_json::from_slice(recorded[0].body.as_deref().expect("body")).expect("json body");
        assert_eq!(
            body,
            serde_json::json!({"device": "web", "filecode": "EAiboRJfc8FJY"})
        );
    }

    #[tokio::test]
    async fn check_link_falls_back_to_html_title_then_fid() {
        let plugin = VidaraTo::new();

        let harness = new_harness();
        harness.expect(
            Method::Post,
            API_URL,
            FixtureResponse::ok()
                .text(&serde_json::json!({"streaming_url": MASTER_URL, "title": ""}).to_string()),
        );
        harness.expect(
            Method::Get,
            PAGE_URL,
            FixtureResponse::ok()
                .text("<html><head><title>Watch Belvaa &amp; Friends</title></head></html>"),
        );
        let mut link = harness.link(PAGE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Belvaa & Friends.mp4");
        harness.assert_all_consumed();

        let fallback = new_harness();
        fallback.expect(
            Method::Post,
            API_URL,
            FixtureResponse::ok().text(
                &serde_json::json!({"streaming_url": MASTER_URL, "title": "!!! ..."}).to_string(),
            ),
        );
        fallback.expect(
            Method::Get,
            PAGE_URL,
            FixtureResponse::ok().text("<html><title>Watch</title></html>"),
        );
        let mut link = fallback.link(PAGE_URL);
        let availability = fallback
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "EAiboRJfc8FJY.mp4");
        fallback.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_maps_404_to_offline() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            API_URL,
            FixtureResponse::new(404).text(r#"{"error":"Video not found"}"#),
        );
        let plugin = VidaraTo::new();
        let mut link = harness.link(PAGE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_master_streaming_url_with_referer() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            API_URL,
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "streaming_url": MASTER_URL,
                    "title": "Belvaa 015010597"
                })
                .to_string(),
            ),
        );
        let plugin = VidaraTo::new();
        let mut link = harness.link(PAGE_URL);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, MASTER_URL);
        assert_eq!(
            spec.headers,
            vec![("Referer".to_string(), PAGE_URL.to_string())]
        );
        assert_eq!(spec.filename.as_deref(), Some("Belvaa 015010597.mp4"));
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(link.name, "Belvaa 015010597.mp4");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_missing_streaming_url_is_defect() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            API_URL,
            FixtureResponse::ok().text(r#"{"title":"Belvaa"}"#),
        );
        let plugin = VidaraTo::new();
        let mut link = harness.link(PAGE_URL);
        let error = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("missing streaming_url");
        assert_eq!(error.kind, PluginErrorKind::PluginDefect);
        harness.assert_all_consumed();
    }
}
