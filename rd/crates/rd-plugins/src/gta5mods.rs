//! `Gta5ModsCom` decrypter (`jd/plugins/decrypter/Gta5ModsCom.java`, revision 53026).

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const GTA5_ID: &str = "decrypter:Gta5ModsCom";
pub const GTA5_NAME: &str = "Gta5ModsCom";
pub const GTA5_URL_PATTERN: &str = r"https?://(?:gta5\-mods\.com|www\.gta5\-mods\.com|id\.gta5\-mods\.com|ms\.gta5\-mods\.com|bg\.gta5\-mods\.com|ca\.gta5\-mods\.com|cs\.gta5\-mods\.com|da\.gta5\-mods\.com|de\.gta5\-mods\.com|el\.gta5\-mods\.com|es\.gta5\-mods\.com|fr\.gta5\-mods\.com|gl\.gta5\-mods\.com|ko\.gta5\-mods\.com|hi\.gta5\-mods\.com|it\.gta5\-mods\.com|hu\.gta5\-mods\.com|mk\.gta5\-mods\.com|nl\.gta5\-mods\.com|no\.gta5\-mods\.com|pl\.gta5\-mods\.com|pt\.gta5\-mods\.com|ro\.gta5\-mods\.com|ru\.gta5\-mods\.com|sl\.gta5\-mods\.com|fi\.gta5\-mods\.com|sv\.gta5\-mods\.com|vi\.gta5\-mods\.com|tr\.gta5\-mods\.com|uk\.gta5\-mods\.com|zh\.gta5\-mods\.com)/(tools|vehicles|paintjobs|weapons|scripts|player|maps|misc)/[a-zA-Z0-9\-]{4,}(/download/\d+)?";

const IGNORE_PATH_SEGMENTS: &[&str] = &[
    "day",
    "tags",
    "most-downloaded",
    "week",
    "highest-rated",
    "month",
    "most-liked",
    "latest-uploads",
];

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: GTA5_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: GTA5_NAME.to_string(),
        display_name: Some(GTA5_NAME.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![GTA5_URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

static WAIT_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^Due to a high number of requests we have temporarily blocked traffic from your ip address for (\d+) (minute|second|hour)s?\b")
        .expect("gta5-mods wait time regex is valid")
});
static DL_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<a class\s*=\s*"btn btn-primary btn-download"\s*href\s*=\s*"(https?://files\.gta5\-mods\.com/uploads/[^"]+)""#)
        .expect("gta5-mods direct link regex is valid")
});
static FILESIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"class="file-size"[^>]*>, (\d+[^<]+)</span>"#)
        .expect("gta5-mods file size regex is valid")
});
static NOT_FOUND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r">\s*The page you were looking for doesn't exist")
        .expect("gta5-mods not found regex is valid")
});
static DOWNLOAD_BUTTON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<a href="([^"]+)" class="btn btn-primary btn-download""#)
        .expect("gta5-mods download button regex is valid")
});
static REFRESH_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"url=(.+);?").expect("gta5-mods refresh url regex is valid"));

static SIZE_DECIMAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([0-9]+)[.,:]([0-9]+)").expect("gta5-mods size decimal regex is valid")
});
static SIZE_INTEGER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]+)").expect("gta5-mods size integer regex is valid"));
static SIZE_TB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)t((é|e)ra(-| )?)?(b|byte|ib|ig|o|octet)")
        .expect("gta5-mods size tb regex is valid")
});
static SIZE_GB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)g(iga(-| )?)?(b|byte|ib|ig|o|octet)")
        .expect("gta5-mods size gb regex is valid")
});
static SIZE_MB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)m((é|e)ga(-| )?)?(b|byte|ib|ig|o|octet)")
        .expect("gta5-mods size mb regex is valid")
});
static SIZE_KB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)k(ilo(-| )?)?(b|byte|ib|ig|o|octet)")
        .expect("gta5-mods size kb regex is valid")
});

/// Crawls `gta5-mods.com` mod links into direct or external links.
pub struct Gta5ModsCom {
    id: PluginId,
}

impl Default for Gta5ModsCom {
    fn default() -> Self {
        Self::new()
    }
}

impl Gta5ModsCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("Gta5ModsCom"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for Gta5ModsCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let raw_input = input.url.trim().to_string();
        let url = Url::parse(&raw_input).map_err(|_| defect("invalid gta5-mods url"))?;
        if is_ignored_url(&url) {
            return Ok(());
        }
        let mut profile = plugin_profile();
        profile.set_header("Referer", &raw_input);

        let page = get_page(cx, &mut profile, &url).await?;
        if page.status == 404 {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "gta5-mods page not found",
            ));
        }
        if NOT_FOUND_RE.is_match(&page.body) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "gta5-mods page not found",
            ));
        }
        let filesize = FILESIZE_RE
            .captures(&page.body)
            .map(|caps| caps[1].to_string());
        if let Some(caps) = DL_URL_RE.captures(&page.body) {
            return emit_direct_link(&input, cx, &caps[1], filesize.as_deref());
        }
        let Some(button_href) = DOWNLOAD_BUTTON_RE
            .captures(&page.body)
            .map(|caps| caps[1].to_string())
        else {
            if !page.body.contains("class=\"num-downloads\"") {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::FileNotFound,
                    "gta5-mods download unavailable",
                ));
            }
            return Err(defect("gta5-mods download button missing"));
        };
        let resolved = html::resolve_url(&page.url, &button_href)
            .ok_or_else(|| defect("gta5-mods download button url invalid"))?;
        let button_url =
            Url::parse(&resolved).map_err(|_| defect("gta5-mods download button url invalid"))?;
        if !matches!(button_url.scheme(), "http" | "https") {
            return Err(defect("gta5-mods download button url scheme invalid"));
        }
        let second = get_page(cx, &mut profile, &button_url).await?;
        if let Some(caps) = DL_URL_RE.captures(&second.body) {
            return emit_direct_link(&input, cx, &caps[1], filesize.as_deref());
        }
        let Some(target) = second.redirect else {
            return Err(defect("gta5-mods redirect target missing"));
        };
        let plugin_id = PluginId::hoster(target.host_str().unwrap_or("unknown"));
        let mut link = CrawledLink::new(LinkId(1), target.as_str(), plugin_id, cx.clock.now_ms());
        link.url_origin = Some(raw_input);
        cx.distribute(vec![link]);
        Ok(())
    }
}

fn defect(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

fn is_ignored_url(url: &Url) -> bool {
    let path = url.path().trim_end_matches('/');
    let Some(segment) = path.rsplit('/').find(|part| !part.is_empty()) else {
        return false;
    };
    IGNORE_PATH_SEGMENTS
        .iter()
        .any(|ignored| segment.eq_ignore_ascii_case(ignored))
}

fn direct_http_url(raw: &str) -> String {
    const PREFIX: &str = "directhttp://";
    if raw.len() >= PREFIX.len()
        && raw.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
    {
        raw.to_string()
    } else {
        format!("directhttp://{raw}")
    }
}

fn html_only_decode(raw: &str) -> String {
    html::html_unescape(raw)
}

fn upload_filename(decoded_upload_url: &str) -> Result<String, PluginError> {
    let parts = crate::first_wave_cloud::java_split_trimmed(decoded_upload_url, '/');
    let last = parts.last().copied().unwrap_or_default();
    let (_, remainder) = last
        .split_once('-')
        .ok_or_else(|| defect("gta5-mods upload url missing filename separator"))?;
    Ok(
        html::html_unescape(&html::percent_decode(&remainder.replace('+', " ")))
            .trim()
            .to_string(),
    )
}

fn parse_legacy_size(raw: &str) -> Option<i64> {
    let value = if let Some(caps) = SIZE_DECIMAL_RE.captures(raw) {
        format!("{}.{}", &caps[1], &caps[2]).parse::<f64>().ok()?
    } else {
        SIZE_INTEGER_RE
            .captures(raw)?
            .get(1)?
            .as_str()
            .parse::<f64>()
            .ok()?
    };
    let power = if SIZE_TB_RE.is_match(raw) {
        4
    } else if SIZE_GB_RE.is_match(raw) {
        3
    } else if SIZE_MB_RE.is_match(raw) {
        2
    } else if SIZE_KB_RE.is_match(raw) {
        1
    } else {
        0
    };
    let base: f64 = if raw.contains("ib") || raw.contains("ig") {
        1024.0
    } else {
        1000.0
    };
    let bytes = value * base.powi(power);
    if !bytes.is_finite() || bytes < 0.0 || bytes > i64::MAX as f64 {
        return None;
    }
    Some(bytes.round() as i64)
}

fn resolve_location(
    status: u16,
    headers: &[(String, String)],
    base: &Url,
) -> Result<Option<Url>, PluginError> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    let location = matches!(status, 201 | 301 | 302 | 303 | 305 | 307 | 308)
        .then(|| {
            header("location")
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .flatten();
    let target = if let Some(location) = location {
        Some(
            base.join(location)
                .map_err(|_| defect("gta5-mods invalid redirect location"))?,
        )
    } else if let Some(refresh) = header("refresh") {
        REFRESH_URL_RE
            .captures(refresh)
            .map(|caps| {
                let raw = caps[1].trim().trim_end_matches(';');
                base.join(raw)
                    .map_err(|_| defect("gta5-mods invalid refresh location"))
            })
            .transpose()?
    } else {
        None
    };
    match target {
        Some(url) => {
            if !matches!(url.scheme(), "http" | "https") {
                return Err(defect("gta5-mods redirect target scheme invalid"));
            }
            Ok(Some(url))
        }
        None => Ok(None),
    }
}

struct Page {
    status: u16,
    url: Url,
    body: String,
    redirect: Option<Url>,
}

async fn fetch_page(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    url: &Url,
) -> Result<Page, PluginError> {
    check_cancel(cx)?;
    let response = cx
        .http
        .request(
            profile,
            RequestSpec::get(url.clone()).follow_redirects(false),
        )
        .await
        .map_err(map_http_error)?;
    check_cancel(cx)?;
    let status = response.status;
    let redirect = resolve_location(status, &response.headers, url)?;
    let body = response.body.text().await.map_err(map_http_error)?;
    check_cancel(cx)?;
    Ok(Page {
        status,
        url: url.clone(),
        body,
        redirect,
    })
}

async fn get_page(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    url: &Url,
) -> Result<Page, PluginError> {
    let mut started = Instant::now();
    let mut page = fetch_page(cx, profile, url).await?;
    let mut waits = 0u32;
    loop {
        if waits == 10 {
            return Err(PluginError::temp_unavailable(
                "gta5-mods rate limit persisted after 10 waits",
            ));
        }
        let Some(caps) = WAIT_TIME_RE.captures(&page.body) else {
            return Ok(page);
        };
        let seconds_raw = caps
            .get(1)
            .map(|m| m.as_str())
            .ok_or_else(|| defect("gta5-mods wait time missing number"))?;
        let unit = caps
            .get(2)
            .map(|m| m.as_str().to_ascii_lowercase())
            .ok_or_else(|| defect("gta5-mods wait time missing unit"))?;
        let seconds: u32 = seconds_raw
            .parse()
            .map_err(|_| defect("gta5-mods wait time number invalid"))?;
        let unit_ms: u64 = match unit.as_str() {
            "second" => 1_000,
            "minute" => 60_000,
            "hour" => 3_600_000,
            _ => return Err(defect("gta5-mods wait time unit invalid")),
        };
        let wait_ms = u64::from(seconds).saturating_mul(unit_ms);
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let remaining = wait_ms.saturating_sub(elapsed_ms);
        if remaining > 0 {
            tokio::select! {
                _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                _ = tokio::time::sleep(Duration::from_millis(remaining)) => {}
            }
        }
        waits += 1;
        started = Instant::now();
        page = fetch_page(cx, profile, url).await?;
    }
}

fn emit_direct_link(
    input: &CryptedLink,
    cx: &CrawlContext,
    upload_url: &str,
    filesize: Option<&str>,
) -> Result<(), PluginError> {
    let decoded_url = html_only_decode(upload_url);
    let name = upload_filename(&decoded_url)?;
    let direct_url = direct_http_url(&decoded_url);
    let mut link = CrawledLink::new(
        LinkId(1),
        &direct_url,
        PluginId::hoster("directhttp"),
        cx.clock.now_ms(),
    );
    link.name = name;
    link.size = filesize.and_then(parse_legacy_size);
    link.availability = Availability::Online;
    link.url_origin = Some(input.url.trim().to_string());
    cx.distribute(vec![link]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::Value;

    use super::*;

    #[test]
    fn manifest_validates_and_matches_fixture_urls() {
        let manifest = manifest();
        assert_eq!(manifest.id, GTA5_ID);
        let validated = assert_manifest_valid(&manifest);
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/plugin_urls/decrypter%3AGta5ModsCom.json"
        ))
        .expect("gta5-mods fixture json");
        let pattern = fixture["patterns"][0]["pattern"]
            .as_str()
            .expect("fixture pattern");
        assert_eq!(manifest.url_patterns, vec![pattern.to_string()]);
        for raw in fixture["patterns"][0]["valid"]
            .as_array()
            .expect("fixture valid")
        {
            let url = Url::parse(raw.as_str().expect("valid url")).expect("parse valid url");
            assert!(validated.matches_url(&url), "should match {url}");
        }
        for raw in fixture["patterns"][0]["invalid"]
            .as_array()
            .expect("fixture invalid")
        {
            let url = Url::parse(raw.as_str().expect("invalid url")).expect("parse invalid url");
            assert!(!validated.matches_url(&url), "should not match {url}");
        }
    }

    #[tokio::test]
    async fn ignored_paths_return_without_requests() {
        let plugin = Gta5ModsCom::new();
        for raw in [
            "https://gta5-mods.com/tools/aaaa/day/",
            "https://gta5-mods.com/tools/aaaa/DAY?x=1",
        ] {
            let harness = CrawlHarness::new(plugin.id().clone());
            let mut cx = harness.context();
            plugin
                .decrypt(CryptedLink::new(raw), &mut cx)
                .await
                .expect("ignored path");
            assert!(harness.links().is_empty());
            assert!(harness.recorded().is_empty());
        }
    }

    #[tokio::test]
    async fn initial_page_direct_link_extracts_name_size_and_referer() {
        let plugin = Gta5ModsCom::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let url = "https://www.gta5-mods.com/tools/simple-mod-control";
        let page = r#"<span class="file-size" data-x>, 1.5 MB</span><a class="btn btn-primary btn-download" href="https://files.gta5-mods.com/uploads/abc-Hello%20Mod.zip">"#;
        harness.expect(Method::Get, url, FixtureResponse::ok().text(page));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("direct link");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "directhttp://https://files.gta5-mods.com/uploads/abc-Hello%20Mod.zip"
        );
        assert_eq!(links[0].name, "Hello Mod.zip");
        assert_eq!(links[0].size, Some(1_500_000));
        assert_eq!(links[0].plugin_id, PluginId::hoster("directhttp"));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[0].url_origin.as_deref(), Some(url));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].header("referer"), Some(url));
    }

    #[tokio::test]
    async fn download_button_flow_keeps_initial_size_and_referer() {
        let plugin = Gta5ModsCom::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let url = "https://www.gta5-mods.com/tools/aaaa";
        let button_url = "https://www.gta5-mods.com/tools/aaaa/download/123";
        let first = r#"<span class="file-size">, 20.5 MB</span><a href="/tools/aaaa/download/123" class="btn btn-primary btn-download">Download</a>"#;
        let second = r#"<a class="btn btn-primary btn-download" href="https://files.gta5-mods.com/uploads/xyz-Second%20File.zip">"#;
        harness.expect(Method::Get, url, FixtureResponse::ok().text(first));
        harness.expect(Method::Get, button_url, FixtureResponse::ok().text(second));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("button flow");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "directhttp://https://files.gta5-mods.com/uploads/xyz-Second%20File.zip"
        );
        assert_eq!(links[0].name, "Second File.zip");
        assert_eq!(links[0].size, Some(20_500_000));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].header("referer"), Some(url));
        assert_eq!(recorded[1].header("referer"), Some(url));
    }

    #[tokio::test]
    async fn external_redirect_emits_unchecked_hoster_link() {
        let plugin = Gta5ModsCom::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let url = "https://www.gta5-mods.com/tools/aaaa";
        let button_url = "https://www.gta5-mods.com/tools/aaaa/download/123";
        let target = "https://drive.google.com/file/d/abc/view";
        let first = r#"<span class="file-size">, 1 MB</span><a href="/tools/aaaa/download/123" class="btn btn-primary btn-download">Download</a>"#;
        harness.expect(Method::Get, url, FixtureResponse::ok().text(first));
        harness.expect(
            Method::Get,
            button_url,
            FixtureResponse::new(302).location(target),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("external redirect");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, target);
        assert_eq!(links[0].plugin_id, PluginId::hoster("drive.google.com"));
        assert_eq!(links[0].size, None);
        assert_eq!(links[0].availability, Availability::Unchecked);
        assert_eq!(links[0].url_origin.as_deref(), Some(url));
    }

    fn assert_decrypter_error(result: Result<(), PluginError>, reason: DecrypterRetryReason) {
        let err = result.expect_err("expected decrypter error");
        assert_eq!(err.kind, PluginErrorKind::Decrypter(reason));
    }

    #[tokio::test]
    async fn not_found_and_defect_cases_map_to_legacy_reasons() {
        let plugin = Gta5ModsCom::new();
        let url = "https://www.gta5-mods.com/tools/aaaa";
        let button_url = "https://www.gta5-mods.com/tools/aaaa/download/123";

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(Method::Get, url, FixtureResponse::new(404));
        let mut cx = harness.context();
        assert_decrypter_error(
            plugin.decrypt(CryptedLink::new(url), &mut cx).await,
            DecrypterRetryReason::FileNotFound,
        );

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(">\n  The page you were looking for doesn't exist"),
        );
        let mut cx = harness.context();
        assert_decrypter_error(
            plugin.decrypt(CryptedLink::new(url), &mut cx).await,
            DecrypterRetryReason::FileNotFound,
        );

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text("<html>empty</html>"),
        );
        let mut cx = harness.context();
        assert_decrypter_error(
            plugin.decrypt(CryptedLink::new(url), &mut cx).await,
            DecrypterRetryReason::FileNotFound,
        );

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(r#"<div class="num-downloads">1</div>"#),
        );
        let mut cx = harness.context();
        assert_decrypter_error(
            plugin.decrypt(CryptedLink::new(url), &mut cx).await,
            DecrypterRetryReason::PluginDefect,
        );

        let harness = CrawlHarness::new(plugin.id().clone());
        let first = r#"<a href="/tools/aaaa/download/123" class="btn btn-primary btn-download">Download</a>"#;
        harness.expect(Method::Get, url, FixtureResponse::ok().text(first));
        harness.expect(
            Method::Get,
            button_url,
            FixtureResponse::ok().text("<html>no target</html>"),
        );
        let mut cx = harness.context();
        assert_decrypter_error(
            plugin.decrypt(CryptedLink::new(url), &mut cx).await,
            DecrypterRetryReason::PluginDefect,
        );
    }

    #[tokio::test]
    async fn wait_page_retries_then_succeeds() {
        let plugin = Gta5ModsCom::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let url = "https://www.gta5-mods.com/tools/aaaa";
        let wait = "Due to a high number of requests we have temporarily blocked traffic from your ip address for 0 seconds\n";
        let direct = r#"<a class="btn btn-primary btn-download" href="https://files.gta5-mods.com/uploads/abc-Hello.zip">"#;
        harness.expect(Method::Get, url, FixtureResponse::ok().text(wait));
        harness.expect(Method::Get, url, FixtureResponse::ok().text(direct));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("wait retry then direct");
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(harness.links().len(), 1);
    }

    #[tokio::test]
    async fn ten_wait_pages_return_temp_unavailable() {
        let plugin = Gta5ModsCom::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let url = "https://www.gta5-mods.com/tools/aaaa";
        let wait = "Due to a high number of requests we have temporarily blocked traffic from your ip address for 0 seconds\n";
        for _ in 0..10 {
            harness.expect(Method::Get, url, FixtureResponse::ok().text(wait));
        }
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text("<html>final</html>"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect_err("rate limit persisted");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        harness.assert_all_consumed();
        assert_eq!(harness.recorded().len(), 11);
        assert!(harness.links().is_empty());
    }
}
