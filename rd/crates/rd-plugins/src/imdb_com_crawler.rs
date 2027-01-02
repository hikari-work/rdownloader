//! `ImdbComCrawler` ported from `jd/plugins/decrypter/ImdbComCrawler.java`
//! (revision 52672). Crawls IMDb video/photo gallery pages and paginates
//! `?page=N` result pages with cross-page duplicate suppression.

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, Clock, CrawledLink, LinkId, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::html::html_unescape;
use crate::http_util::{map_http_error, plugin_profile};
use crate::porn_embed::html_ext;

const URL_PATTERN: &str = r"https?://(?:www\.)?(?:imdb\.com)/(?:(?:[a-z]{2}/)?media/index/rg\d+|(?:[a-z]{2}/)?title/tt\d+(/mediaindex)?|(?:[a-z]{2}/)?name/nm\d+(/mediaindex)?|(?:[a-z]{2}/)?(?:name|title)/(?:nm|tt)\d+/videogallery)";

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(URL_PATTERN).expect("imdb url pattern regex"));
static HTTP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)http://").expect("http rewrite regex"));
static APPEND_VIDEOGALLERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:[a-z]{2}/)?(?:name|title)/(?:nm|tt)\d+$")
        .expect("videogallery append regex")
});
static VIDEO_GALLERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:[a-z]{2}/)?(?:name|title)/(?:nm|tt)\d+/videogallery")
        .expect("video gallery regex")
});
static PAGINATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\?page=(\d+)&ref_=").expect("pagination regex"));
static ITEMPROP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"itemprop='url'>([^<>"]*?)</a>"#).expect("itemprop name regex"));
static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<title>\s*(.*?)\s*(-\s*Videos\s*-\s*IMDb\s*)?</title>").expect("title name regex")
});
static FALLBACK_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-z]{2}\d+)").expect("fallback id regex"));
static TYPE_VIDEO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(video|videoplayer)/(?:([\w\-]+)/)?vi(\d+)").expect("type video regex")
});
static VIDEO_FID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:rm|vi)(\d+)").expect("video fid regex"));
static TYPE_PHOTO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:[a-z]{2}/)?(?:name|title)/[a-z]{2}(\d+)/mediaviewer/rm(\d+)")
        .expect("type photo regex")
});
static ZERO_VIDEOS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"video-total">\s*0–0"#).expect("zero videos regex"));

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: "decrypter:ImdbComCrawler".to_string(),
        kind: PluginKind::Decrypter,
        name: "ImdbComCrawler".to_string(),
        display_name: Some("ImdbComCrawler".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::IMAGE_GALLERY,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct ImdbComCrawler {
    id: PluginId,
}

impl Default for ImdbComCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl ImdbComCrawler {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("ImdbComCrawler"),
        }
    }
}

fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        return Err(PluginError::stopped());
    }
    Ok(())
}

fn not_found() -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, "imdb page not found")
}

fn defect(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

fn capture_group1(re: &Regex, text: &str) -> Option<String> {
    re.captures(text)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn not_found_page(body: &str) -> bool {
    body.contains("id=\"no_content\"")
        || body.contains("class=\"ilm_notice\"")
        || ZERO_VIDEOS_RE.is_match(body)
}

#[async_trait]
impl DecrypterPlugin for ImdbComCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::IMAGE_GALLERY
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        URL_RE.is_match(url.as_str())
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let mut contenturl = HTTP_RE
            .replacen(input.url.trim(), 1, "https://")
            .into_owned();
        if APPEND_VIDEOGALLERY_RE.is_match(&contenturl) {
            contenturl.push_str("/videogallery");
        }
        let url = Url::parse(&contenturl).map_err(|_| defect("invalid imdb url"))?;

        let mut profile = plugin_profile();
        check_cancel(cx)?;
        let resp = cx
            .http
            .request(&mut profile, RequestSpec::get(url))
            .await
            .map_err(map_http_error)?;
        check_cancel(cx)?;
        let mut base_url = resp.url.clone();
        if resp.status == 404 {
            return Err(not_found());
        }
        let mut body = resp.body.text().await.map_err(map_http_error)?;
        if not_found_page(&body) {
            return Err(not_found());
        }

        let mut maxpage: u32 = 1;
        for caps in PAGINATION_RE.captures_iter(&body) {
            if let Ok(page) = caps[1].parse::<u32>() {
                maxpage = maxpage.max(page);
            }
        }
        let raw_name = capture_group1(&ITEMPROP_RE, &body)
            .or_else(|| capture_group1(&TITLE_RE, &body))
            .unwrap_or_else(|| {
                let id = capture_group1(&FALLBACK_ID_RE, &contenturl)
                    .unwrap_or_else(|| "null".to_string());
                format!("imdb.com - {id}")
            });
        let fp_name = html_unescape(&raw_name).trim().to_string();

        let mut dupes: HashSet<String> = HashSet::new();
        let mut next_id = 1u64;
        let mut total_emitted = 0usize;
        let mut page: u32 = 1;
        loop {
            check_cancel(cx)?;
            let replaced = body.replace("pro.imdb.com", "www.imdb.com");
            let urls = html_ext::extract_http_links(&replaced, Some(&base_url));
            let dupes_size_old = dupes.len();
            let mut batch = Vec::new();
            if VIDEO_GALLERY_RE.is_match(&contenturl) {
                for found in urls {
                    if !TYPE_VIDEO_RE.is_match(&found) {
                        continue;
                    }
                    if !dupes.insert(found.clone()) {
                        continue;
                    }
                    let fid =
                        capture_group1(&VIDEO_FID_RE, &found).unwrap_or_else(|| "null".to_string());
                    let mut link = CrawledLink::new(
                        LinkId(next_id),
                        found,
                        PluginId::hoster("imdb.com"),
                        cx.clock.now_ms(),
                    );
                    next_id += 1;
                    link.name = format!("{fid}_{fp_name}.mp4");
                    link.availability = Availability::Online;
                    link.properties.insert(
                        "explicitPackageName".to_string(),
                        Value::String(fp_name.clone()),
                    );
                    batch.push(link);
                }
            } else {
                for found in urls {
                    let Some(caps) = TYPE_PHOTO_RE.captures(&found) else {
                        continue;
                    };
                    if !dupes.insert(found.clone()) {
                        continue;
                    }
                    let rm_id = caps[2].to_string();
                    let mut link = CrawledLink::new(
                        LinkId(next_id),
                        found,
                        PluginId::hoster("imdb.com"),
                        cx.clock.now_ms(),
                    );
                    next_id += 1;
                    link.name = format!("{fp_name}_{rm_id}_.jpg");
                    link.availability = Availability::Online;
                    link.properties.insert(
                        "explicitPackageName".to_string(),
                        Value::String(fp_name.clone()),
                    );
                    batch.push(link);
                }
            }
            let new_items = dupes.len() - dupes_size_old;
            if !batch.is_empty() {
                total_emitted += batch.len();
                cx.distribute(batch);
            }
            check_cancel(cx)?;
            if page >= maxpage || new_items == 0 {
                break;
            }
            page += 1;
            let page_url = Url::parse(&format!("{contenturl}?page={page}"))
                .map_err(|_| defect("invalid imdb url"))?;
            check_cancel(cx)?;
            let resp = cx
                .http
                .request(&mut profile, RequestSpec::get(page_url))
                .await
                .map_err(map_http_error)?;
            check_cancel(cx)?;
            base_url = resp.url.clone();
            body = resp.body.text().await.map_err(map_http_error)?;
        }
        if total_emitted == 0 {
            return Err(defect("imdb returned no links"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    #[test]
    fn manifest_validates_and_matches_legacy_fixture() {
        let validated = assert_manifest_valid(&manifest());
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/plugin_urls/decrypter%3AImdbComCrawler.json"
        ))
        .expect("imdb fixture json");
        let patterns = fixture["patterns"].as_array().expect("patterns array");
        assert!(!patterns.is_empty());
        for pattern in patterns {
            for url in pattern["valid"].as_array().expect("valid array") {
                let url = Url::parse(url.as_str().expect("valid url")).expect("valid url parse");
                assert!(
                    validated.matches_url(&url),
                    "expected fixture match for {url}"
                );
            }
            for url in pattern["invalid"].as_array().expect("invalid array") {
                let url =
                    Url::parse(url.as_str().expect("invalid url")).expect("invalid url parse");
                assert!(
                    !validated.matches_url(&url),
                    "expected fixture non-match for {url}"
                );
            }
        }

        let plugin = ImdbComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let cx = harness.context();
        for raw in [
            "https://www.imdb.com/title/tt123",
            "https://www.imdb.com/title/tt123/videogallery",
            "https://www.imdb.com/title/tt123/mediaindex",
            "https://www.imdb.com/name/nm456",
            "https://www.imdb.com/name/nm456/mediaindex",
            "https://www.imdb.com/name/nm456/videogallery",
            "https://imdb.com/de/title/tt123",
            "https://imdb.com/media/index/rg9",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(
                plugin.can_handle(&url, &cx),
                "expected can_handle for {raw}"
            );
        }
        let url = Url::parse("https://example.test/title/tt123").expect("url");
        assert!(!plugin.can_handle(&url, &cx));
    }

    #[tokio::test]
    async fn video_gallery_paginates_and_dedupes() {
        let plugin = ImdbComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.imdb.com/title/tt100/videogallery",
            FixtureResponse::ok().text(
                r#"<html><head><title>Fallback - Videos - IMDb</title></head><body>
<a itemprop='url'>Show Title</a>
<a href="?page=2&ref_=adv_nxt">next</a>
<a href="https://pro.imdb.com/video/screenplay/vi111">v1</a>
<a href="https://www.imdb.com/videoplayer/vi222">v2</a>
<a href="https://www.imdb.com/title/tt100/">show</a>
<a href="https://www.imdb.com/video/screenplay/vi111">dup</a>
</body></html>"#,
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.imdb.com/title/tt100/videogallery?page=2",
            FixtureResponse::ok().text(
                r#"<html><body>
<a href="https://www.imdb.com/video/screenplay/vi111">dup</a>
<a href="/video/screenplay/vi333">new</a>
</body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("http://www.imdb.com/title/tt100/videogallery"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 3);
        let expected = [
            (
                "https://www.imdb.com/video/screenplay/vi111",
                "111_Show Title.mp4",
                1u64,
            ),
            (
                "https://www.imdb.com/videoplayer/vi222",
                "222_Show Title.mp4",
                2u64,
            ),
            (
                "https://www.imdb.com/video/screenplay/vi333",
                "333_Show Title.mp4",
                3u64,
            ),
        ];
        for (i, (url, name, id)) in expected.iter().enumerate() {
            assert_eq!(links[i].url, *url);
            assert_eq!(links[i].name, *name);
            assert_eq!(links[i].id, LinkId(*id));
            assert_eq!(links[i].availability, Availability::Online);
            assert_eq!(links[i].plugin_id, PluginId::hoster("imdb.com"));
            assert_eq!(
                links[i].properties.get("explicitPackageName"),
                Some(&Value::String("Show Title".to_string()))
            );
        }
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0].url.as_str(),
            "https://www.imdb.com/title/tt100/videogallery"
        );
        assert_eq!(
            recorded[1].url.as_str(),
            "https://www.imdb.com/title/tt100/videogallery?page=2"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn video_gallery_stops_when_page_adds_no_new_items() {
        let plugin = ImdbComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.imdb.com/title/tt200/videogallery",
            FixtureResponse::ok().text(
                r#"<html><head><title>Show Two - Videos - IMDb</title></head><body>
<a href="?page=3&ref_=adv_nxt">next</a>
<a href="https://www.imdb.com/video/screenplay/vi111">v1</a>
</body></html>"#,
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.imdb.com/title/tt200/videogallery?page=2",
            FixtureResponse::ok().text(
                r#"<html><body>
<a href="https://www.imdb.com/video/screenplay/vi111">dup</a>
</body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.imdb.com/title/tt200"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://www.imdb.com/video/screenplay/vi111");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0].url.as_str(),
            "https://www.imdb.com/title/tt200/videogallery"
        );
        assert_eq!(
            recorded[1].url.as_str(),
            "https://www.imdb.com/title/tt200/videogallery?page=2"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn photo_gallery_uses_rm_id_in_filename() {
        let plugin = ImdbComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let input = "https://www.imdb.com/title/tt100/mediaindex";
        harness.expect(
            Method::Get,
            input,
            FixtureResponse::ok().text(
                r#"<html><head><title>Photo Show - Videos - IMDb</title></head><body>
<a href="https://www.imdb.com/title/tt100/mediaviewer/rm456">p1</a>
<a href="https://www.imdb.com/name/nm123/mediaviewer/rm789">p2</a>
<a href="https://www.imdb.com/title/tt100/">show</a>
</body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(input), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "Photo Show_456_.jpg");
        assert_eq!(links[1].name, "Photo Show_789_.jpg");
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[1].availability, Availability::Online);
        for link in &links {
            assert_eq!(
                link.properties.get("explicitPackageName"),
                Some(&Value::String("Photo Show".to_string()))
            );
        }
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url.as_str(), input);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn not_found_and_empty_pages_map_to_typed_errors() {
        let plugin = ImdbComCrawler::new();
        let input = "https://www.imdb.com/media/index/rg1";
        let file_not_found = PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound);
        let cases = vec![
            (FixtureResponse::new(404), file_not_found.clone()),
            (
                FixtureResponse::ok().text(r#"<div id="no_content"></div>"#),
                file_not_found.clone(),
            ),
            (
                FixtureResponse::ok().text(r#"<div class="ilm_notice">none</div>"#),
                file_not_found.clone(),
            ),
            (
                FixtureResponse::ok().text("<span class=\"video-total\">\n0–0 videos</span>"),
                file_not_found,
            ),
            (
                FixtureResponse::ok().text("<html><body>Nothing</body></html>"),
                PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect),
            ),
        ];
        for (response, expected) in cases {
            let harness = CrawlHarness::new(plugin.id().clone());
            harness.expect(Method::Get, input, response);
            let mut cx = harness.context();
            let error = plugin
                .decrypt(CryptedLink::new(input), &mut cx)
                .await
                .expect_err("expected typed error");
            assert_eq!(error.kind, expected);
            harness.assert_all_consumed();
        }
    }
}
