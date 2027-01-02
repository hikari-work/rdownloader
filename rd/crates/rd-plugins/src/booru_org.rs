//! `BooruOrgCrawler` native decrypter for tbib.org, booru.org and safebooru.org tag listings.
//!
//! Ported from `jd/plugins/decrypter/BooruOrgCrawler.java`.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, DownloadLink, LinkId, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    AccountHandle, CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason,
    DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext, PluginError,
    PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const BOORU_ORG_DECRYPTER_ID: &str = "BooruOrgCrawler";

/// Legacy `getAnnotationUrls()` listing patterns, in domain order.
const LISTING_PATTERNS: [&str; 3] = [
    r"https?://(?:\w+\.)?(?:tbib\.org)/.*?index\.php\?page=post\&s=list\&tags=[A-Za-z0-9_\-]+",
    r"https?://(?:\w+\.)?(?:booru\.org)/.*?index\.php\?page=post\&s=list\&tags=[A-Za-z0-9_\-]+",
    r"https?://(?:\w+\.)?(?:safebooru\.org)/.*?index\.php\?page=post\&s=list\&tags=[A-Za-z0-9_\-]+",
];

const ENTRIES_PER_PAGE: usize = 20;
const DEFAULT_WAIT_SECONDS: i64 = 1;
const MAX_WAIT_SECONDS: i64 = 30;

static POST_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)id="p(\d+)""#).expect("valid post id regex"));
static EMPTY_PAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)>\s*Nobody here but us chickens|Check your blacklist")
        .expect("valid empty page regex")
});
static AD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)You are viewing an advertisement").expect("valid ad regex"));
static TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<title>([^<>\"]+)</title>"#).expect("valid title regex"));
static IMAGE_BY_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)"([^"]+)" id="image""#).expect("valid image id regex"));
static IMAGE_BY_HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)"(https?://img\.booru\.org//images/\d+/[^<>\"]+)""#)
        .expect("valid image host regex")
});
static IMAGE_SOURCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<\s*source\s+[^>]*src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#)
        .expect("valid source regex")
});

/// Legacy `BooruOrg.getAnnotationUrls()` post view patterns, in domain order.
const VIEW_PATTERNS: [&str; 3] = [
    r"https?://(?:\w+\.)?(?:tbib\.org)/.*?index\.php\?page=post\&s=view\&id=(\d+)",
    r"https?://(?:\w+\.)?(?:booru\.org)/.*?index\.php\?page=post\&s=view\&id=(\d+)",
    r"https?://(?:\w+\.)?(?:safebooru\.org)/.*?index\.php\?page=post\&s=view\&id=(\d+)",
];

const HOST_DOMAINS: [&str; 6] = [
    "tbib.org",
    "booru.org",
    "safebooru.org",
    "*.tbib.org",
    "*.booru.org",
    "*.safebooru.org",
];

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: format!("decrypter:{BOORU_ORG_DECRYPTER_ID}"),
        kind: PluginKind::Decrypter,
        name: BOORU_ORG_DECRYPTER_ID.to_string(),
        display_name: None,
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: LISTING_PATTERNS
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: Some(1),
        config_schema: Some(json!({
            "type": "object",
            "properties": {
                "paginationWaitSeconds": {
                    "type": "integer",
                    "default": 1,
                    "minimum": 0,
                    "maximum": 30,
                    "title": "Crawler: Wait time between pagination requests in seconds",
                    "order": 10
                }
            }
        })),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct BooruOrgCrawler {
    id: PluginId,
}

impl BooruOrgCrawler {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter(BOORU_ORG_DECRYPTER_ID),
        }
    }

    async fn decrypt_inner(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
    ) -> Result<(), PluginError> {
        let parsed = Url::parse(&input.url).map_err(|_| defect("invalid booru url"))?;
        let package_name = parsed
            .query_pairs()
            .find(|(key, _)| key == "tags")
            .map(|(_, value)| html::html_unescape(value.as_ref()).trim().to_string())
            .ok_or_else(|| defect("missing booru tags"))?;
        let url_part = input.url.as_str();
        let mut profile = plugin_profile();
        let mut page = fetch_page(cx, &mut profile, parsed).await?;
        if page.status == 404 {
            return Err(defect("booru listing returned 404"));
        }
        if EMPTY_PAGE_RE.is_match(&page.body) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "booru listing empty or blacklisted",
            ));
        }
        let mut offset = 0usize;
        let mut dupes: HashSet<String> = HashSet::new();
        let mut next_link_id = 1u64;
        loop {
            let ids: Vec<String> = POST_ID_RE
                .captures_iter(&page.body)
                .filter_map(|captures| captures.get(1).map(|m| m.as_str().to_string()))
                .collect();
            if ids.is_empty() {
                break;
            }
            let entries_per_page_current = ids.len();
            let mut number_of_new_items_this_page = 0usize;
            for id in ids {
                if !dupes.insert(id.clone()) {
                    continue;
                }
                let view_url = page
                    .url
                    .join(&format!("index.php?page=post&s=view&id={id}"))
                    .map_err(|_| defect("invalid booru view url"))?;
                let host = view_url
                    .host_str()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let host = if host.is_empty() {
                    "unknown".to_string()
                } else {
                    host
                };
                let mut link = CrawledLink::new(
                    LinkId(next_link_id),
                    view_url.as_str(),
                    PluginId::hoster(&host),
                    cx.clock.now_ms(),
                );
                next_link_id += 1;
                link.name = format!("{id}.jpeg");
                link.availability = Availability::Online;
                link.properties.insert(
                    "packageName".to_string(),
                    Value::String(package_name.clone()),
                );
                link.properties
                    .insert("linkID".to_string(), Value::String(id));
                cx.distribute(vec![link]);
                offset += 1;
                number_of_new_items_this_page += 1;
            }
            check_cancel(cx)?;
            if number_of_new_items_this_page == 0 {
                break;
            }
            let wait_seconds = cx
                .config
                .get("paginationWaitSeconds")
                .and_then(|value| value.as_i64())
                .unwrap_or(DEFAULT_WAIT_SECONDS)
                .clamp(0, MAX_WAIT_SECONDS) as u64;
            if wait_seconds > 0 {
                tokio::select! {
                    _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                    _ = tokio::time::sleep(Duration::from_secs(wait_seconds)) => {}
                }
            }
            let next_url = Url::parse(&format!("{url_part}&pid={offset}"))
                .map_err(|_| defect("invalid booru pagination url"))?;
            let mut next_page = fetch_page(cx, &mut profile, next_url.clone()).await?;
            if AD_RE.is_match(&next_page.body) {
                next_page = fetch_page(cx, &mut profile, next_url).await?;
            }
            page = next_page;
            if entries_per_page_current < ENTRIES_PER_PAGE {
                break;
            }
        }
        if offset == 0 {
            return Err(defect("no booru posts found"));
        }
        Ok(())
    }
}

impl Default for BooruOrgCrawler {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![(manifest(), Arc::new(BooruOrgCrawler::new()))]
}

fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

fn defect(message: impl Into<String>) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

struct FetchedPage {
    status: u16,
    url: Url,
    body: String,
}

async fn fetch_page(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<FetchedPage, PluginError> {
    let response = tokio::select! {
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = cx.http.request(profile, RequestSpec::get(url)) => result.map_err(map_http_error)?,
    };
    let status = response.status;
    let final_url = response.url;
    let body = tokio::select! {
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = response.body.text() => result.map_err(map_http_error)?,
    };
    Ok(FetchedPage {
        status,
        url: final_url,
        body,
    })
}

pub struct BooruOrgHost {
    id: PluginId,
}

impl BooruOrgHost {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("tbib.org"),
        }
    }
}

impl Default for BooruOrgHost {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn host_manifest() -> PluginManifest {
    PluginManifest {
        id: "hoster:tbib.org".to_string(),
        kind: PluginKind::Host,
        name: "BooruOrg".to_string(),
        display_name: Some("tbib.org".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: HOST_DOMAINS
            .iter()
            .map(|host| (*host).to_string())
            .collect(),
        url_patterns: VIEW_PATTERNS
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

async fn fetch_host_page(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<FetchedPage, PluginError> {
    let response = tokio::select! {
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = cx.http.request(profile, RequestSpec::get(url)) => result.map_err(map_http_error)?,
    };
    let status = response.status;
    let final_url = response.url;
    let body = tokio::select! {
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = response.body.text() => result.map_err(map_http_error)?,
    };
    Ok(FetchedPage {
        status,
        url: final_url,
        body,
    })
}

fn extract_image_url(body: &str) -> Option<String> {
    if let Some(url) = IMAGE_BY_ID_RE
        .captures(body)
        .and_then(|captures| captures.get(1))
    {
        return Some(url.as_str().to_string());
    }
    if let Some(url) = IMAGE_BY_HOST_RE
        .captures(body)
        .and_then(|captures| captures.get(1))
    {
        return Some(url.as_str().to_string());
    }
    let captures = IMAGE_SOURCE_RE.captures(body)?;
    (1..=3)
        .filter_map(|index| captures.get(index))
        .map(|m| m.as_str())
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

fn extension_from_url(raw: &str) -> Option<String> {
    let path = raw.split(['?', '#']).next().unwrap_or(raw);
    let file = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = file.rsplit_once('.')?;
    if ext.is_empty() || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!(".{}", ext.to_ascii_lowercase()))
}

async fn resolve_post(link: &mut DownloadLink, cx: &PluginContext) -> Result<String, PluginError> {
    let parsed =
        Url::parse(&link.url).map_err(|_| PluginError::defect("invalid booru post url"))?;
    let fid = parsed
        .query_pairs()
        .find(|(key, _)| key == "id")
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PluginError::defect("missing booru post id"))?;
    let mut profile = plugin_profile();
    let page = fetch_host_page(cx, &mut profile, parsed).await?;
    if page.status == 404 || page.body.len() <= 100 || !page.url.as_str().contains(&fid) {
        return Err(PluginError::file_not_found("booru post not found"));
    }
    let image_url = extract_image_url(&page.body)
        .map(|url| html::html_unescape(&url).trim().to_string())
        .ok_or_else(|| PluginError::defect("missing booru image url"))?;
    let ext = extension_from_url(&image_url).unwrap_or_else(|| ".jpg".to_string());
    let base = match TITLE_RE
        .captures(&page.body)
        .and_then(|captures| captures.get(1))
    {
        Some(title) => format!("{fid}_{}", title.as_str()),
        None => fid,
    };
    let decoded = html::html_unescape(&base);
    let sanitized = html::sanitize_filename(decoded.trim());
    let filename = if sanitized.to_ascii_lowercase().ends_with(&ext) {
        sanitized
    } else {
        format!("{sanitized}{ext}")
    };
    link.name = filename.clone();
    link.final_filename = Some(filename);
    let image = page
        .url
        .join(&image_url)
        .map_err(|_| PluginError::defect("invalid booru image url"))?;
    let response = cx
        .http
        .request(&mut profile, RequestSpec::head(image))
        .await
        .map_err(map_http_error)?;
    if matches!(response.status, 404 | 410) {
        return Err(PluginError::file_not_found("booru image not found"));
    }
    if let Some(size) = response
        .content_length()
        .and_then(|len| i64::try_from(len).ok())
    {
        link.size = Some(size);
    }
    link.availability = Availability::Online;
    Ok(image_url)
}

#[async_trait]
impl HostPlugin for BooruOrgHost {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        resolve_post(link, cx).await?;
        Ok(link.availability)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let image_url = resolve_post(link, cx).await?;
        Ok(DownloadableSpec::new(image_url).with_filename(link.name.clone()))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::premium_only(
            "booru.org has no premium account flow",
        ))
    }
}

#[async_trait]
impl DecrypterPlugin for BooruOrgCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn max_concurrent(&self) -> usize {
        1
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        self.decrypt_inner(&input, cx).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::{MemoryPluginConfigStore, PluginConfigStore, PluginErrorKind};

    use super::*;

    const LISTING_URL: &str = "https://safebooru.org/index.php?page=post&s=list&tags=blue_sky";

    fn wait_zero_harness() -> CrawlHarness {
        let store = Arc::new(MemoryPluginConfigStore::new());
        store
            .set("paginationWaitSeconds", serde_json::json!(0))
            .expect("set pagination wait");
        CrawlHarness::new(PluginId::decrypter(BOORU_ORG_DECRYPTER_ID)).config(store)
    }

    #[test]
    fn manifest_validates_and_matches_listing_urls() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        assert_eq!(manifest.id, "decrypter:BooruOrgCrawler");
        assert_eq!(manifest.url_patterns.len(), 3);
        assert_eq!(manifest.max_concurrent, Some(1));
        assert_eq!(
            manifest
                .config_schema
                .as_ref()
                .and_then(|value| value.pointer("/properties/paginationWaitSeconds/default")),
            Some(&serde_json::json!(1))
        );
        for url in [
            "https://tbib.org/index.php?page=post&s=list&tags=blue_sky",
            "http://booru.org/index.php?page=post&s=list&tags=a",
            "https://safebooru.org/index.php?page=post&s=list&tags=tag-1",
            "https://www.safebooru.org/index.php?page=post&s=list&tags=tag",
        ] {
            let url = Url::parse(url).expect("valid url");
            assert!(validated.matches_url(&url), "accept {url}");
        }
        for url in [
            "https://safebooru.org/index.php?page=post&s=view&id=123",
            "https://example.com/index.php?page=post&s=list&tags=a",
        ] {
            let url = Url::parse(url).expect("valid url");
            assert!(!validated.matches_url(&url), "reject {url}");
        }
    }

    #[tokio::test]
    async fn crawls_posts_dedupes_and_paginates_with_pid_offset() {
        let plugin = BooruOrgCrawler::new();
        let harness = wait_zero_harness();
        let mut page1 = String::from(r#"<span id="p100"></span><span id="p100"></span>"#);
        for id in 101..=119 {
            page1.push_str(&format!(r#"<span id="p{id}"></span>"#));
        }
        harness.expect(Method::Get, LISTING_URL, FixtureResponse::ok().text(&page1));
        harness.expect(
            Method::Get,
            format!("{LISTING_URL}&pid=20"),
            FixtureResponse::ok().text(r#"<span id="p200"></span>"#),
        );
        harness.expect(
            Method::Get,
            format!("{LISTING_URL}&pid=21"),
            FixtureResponse::ok().text(""),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(LISTING_URL), &mut cx)
            .await
            .expect("decrypt");
        let requests: Vec<String> = harness
            .recorded()
            .into_iter()
            .map(|request| request.url.to_string())
            .collect();
        assert_eq!(
            requests,
            vec![
                LISTING_URL.to_string(),
                format!("{LISTING_URL}&pid=20"),
                format!("{LISTING_URL}&pid=21"),
            ]
        );
        let links = harness.links();
        assert_eq!(links.len(), 21);
        let first = &links[0];
        assert_eq!(
            first.url,
            "https://safebooru.org/index.php?page=post&s=view&id=100"
        );
        assert_eq!(first.name, "100.jpeg");
        assert_eq!(first.plugin_id, PluginId::hoster("safebooru.org"));
        assert_eq!(first.availability, Availability::Online);
        assert_eq!(
            first.properties.get("packageName"),
            Some(&serde_json::json!("blue_sky"))
        );
        assert_eq!(
            first.properties.get("linkID"),
            Some(&serde_json::json!("100"))
        );
        assert!(links[20].url.ends_with("id=200"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn retries_advertisement_page_once() {
        let plugin = BooruOrgCrawler::new();
        let harness = wait_zero_harness();
        let listing = "https://tbib.org/index.php?page=post&s=list&tags=solo";
        let next_url = format!("{listing}&pid=1");
        harness.expect(
            Method::Get,
            listing,
            FixtureResponse::ok().text(r#"<span id="p7"></span>"#),
        );
        harness.expect(
            Method::Get,
            next_url.as_str(),
            FixtureResponse::ok().text("<div>YOU ARE VIEWING AN ADVERTISEMENT</div>"),
        );
        harness.expect(
            Method::Get,
            next_url.as_str(),
            FixtureResponse::ok().text(""),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(listing), &mut cx)
            .await
            .expect("decrypt");
        assert_eq!(harness.links().len(), 1);
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[1].url.as_str(), next_url);
        assert_eq!(recorded[2].url.as_str(), next_url);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn error_mapping_matches_legacy() {
        let plugin = BooruOrgCrawler::new();

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(Method::Get, LISTING_URL, FixtureResponse::new(404));
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new(LISTING_URL), &mut cx)
            .await
            .expect_err("404");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        ));
        harness.assert_all_consumed();

        for body in [
            "<div>Nobody here but us chickens</div>",
            "Check your blacklist",
        ] {
            let harness = CrawlHarness::new(plugin.id().clone());
            harness.expect(Method::Get, LISTING_URL, FixtureResponse::ok().text(body));
            let mut cx = harness.context();
            let err = plugin
                .decrypt(CryptedLink::new(LISTING_URL), &mut cx)
                .await
                .expect_err("empty or blacklisted");
            assert!(matches!(
                err.kind,
                PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
            ));
            harness.assert_all_consumed();
        }

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            LISTING_URL,
            FixtureResponse::ok().text("<div>no posts here</div>"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new(LISTING_URL), &mut cx)
            .await
            .expect_err("no posts");
        assert!(matches!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        ));
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn hoster_resolves_post_image_and_size() {
        use rd_plugin_api::testkit::PluginTestHarness;
        use rd_plugin_api::PluginEnvironment;

        let plugin = BooruOrgHost::new();
        let harness =
            PluginTestHarness::new(PluginId::hoster("tbib.org"), PluginEnvironment::LinkCheck);
        let post_url = "https://safebooru.org/index.php?page=post&s=view&id=7486566";
        let image_url = "https://safebooru.org//images/359/x.png?1";
        harness.expect(
            Method::Get,
            post_url,
            FixtureResponse::ok().text(
                "<html><head><title>Post</title></head><body><div>padding to exceed the legacy 100 character minimum page length check</div><img src=\"https://safebooru.org//images/359/x.png?1\" id=\"image\"></body></html>",
            ),
        );
        harness.expect(
            Method::Head,
            image_url,
            FixtureResponse::ok().header("Content-Length", "1234"),
        );
        let mut link = harness.link(post_url);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, image_url);
        assert!(spec
            .filename
            .as_deref()
            .is_some_and(|name| name.ends_with(".png")));
        assert_eq!(link.size, Some(1234));
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
    }
}
