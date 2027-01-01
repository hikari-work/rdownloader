//! `WebArchiveOrg` port (`jd/plugins/decrypter/WebArchiveOrg.java`, revision 53586).

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::PluginId;
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use url::Url;

use super::common::{
    check_cancel, derr, extract_http_links, filename_from_url_str, host_of, new_link, parse_url,
    response_text, send, ARCHIVE_USER_AGENT,
};

/// Legacy `WebArchiveOrg` URL pattern.
pub const WEB_ARCHIVE_PATTERN: &str =
    r"https?://(?:web\.archive\.org)/web/[0-9]+((if|im|oe)_|\*)?/.+";

static WEB_ARCHIVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(WEB_ARCHIVE_PATTERN).expect("web archive pattern compiles"));
static DIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/web/(\d+)(if|im|oe)_/(https?.+)").expect("direct pattern compiles")
});
static OTHER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/web/(\d+)/(https?.+)").expect("other pattern compiles"));
static FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/web/(\d+)[^/]*/(.+)").expect("file pattern compiles"));
static EMBEDDED_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"https?://.*?(https*://.+)").expect("embedded url pattern compiles")
});
static PLAYBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<iframe id="playback"[^>]*src="(https?://[^"]+)"#)
        .expect("playback iframe pattern compiles")
});
static YOUTUBE_ID_V_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)v=([A-Za-z0-9\-_]{11})").expect("youtube v pattern compiles")
});
static YOUTUBE_ID_V_SLASH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/v/([A-Za-z0-9\-_]{11})").expect("youtube v/ pattern compiles")
});
static YOUTUBE_ID_SHORTS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/shorts/([A-Za-z0-9\-_]{11})").expect("youtube shorts pattern")
});
static YOUTUBE_ID_EMBED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/embed/([A-Za-z0-9\-_]{11})").expect("youtube embed pattern compiles")
});
static YOUTUBE_ID_LIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/live/([A-Za-z0-9\-_]{11})").expect("youtube live pattern compiles")
});

/// Decrypter for Wayback Machine URLs.
pub struct WebArchiveOrg {
    id: PluginId,
}

impl Default for WebArchiveOrg {
    fn default() -> Self {
        Self::new()
    }
}

impl WebArchiveOrg {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("WebArchiveOrg"),
        }
    }
}

/// Manifest for `WebArchiveOrg`.
pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:WebArchiveOrg",
        "WebArchiveOrg",
        vec![WEB_ARCHIVE_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

fn direct_http_url(raw: &str) -> String {
    if raw
        .get(..13)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("directhttp://"))
    {
        raw.to_string()
    } else {
        format!("directhttp://{raw}")
    }
}

/// Legacy `TbCmV2.getVideoIDFromUrl`.
fn youtube_video_id(url: &str) -> Option<String> {
    let patterns = [
        &*YOUTUBE_ID_V_RE,
        &*YOUTUBE_ID_V_SLASH_RE,
        &*YOUTUBE_ID_SHORTS_RE,
        &*YOUTUBE_ID_EMBED_RE,
        &*YOUTUBE_ID_LIVE_RE,
    ];
    for pattern in patterns {
        if let Some(caps) = pattern.captures(url) {
            if let Some(id) = caps.get(1).map(|m| m.as_str()) {
                // Legacy embed alternative excluded `videoseries?` with a negative lookahead;
                // the Rust rewrite matches it as an 11-char id, so reject it explicitly.
                if id.eq_ignore_ascii_case("videoseries") {
                    continue;
                }
                return Some(id.to_string());
            }
        }
    }
    None
}

fn is_youtube_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    host_of(&url).is_some_and(|host| {
        host == "youtube.com"
            || host.ends_with(".youtube.com")
            || host == "youtu.be"
            || host.ends_with(".youtu.be")
    })
}

fn looks_downloadable(resp: &rd_http::Response) -> bool {
    if !(200..=299).contains(&resp.status) {
        return false;
    }
    if resp.content_disposition_filename().is_some() {
        return true;
    }
    let content_type = resp
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.is_empty() {
        return false;
    }
    !content_type.contains("text/html") && !content_type.contains("application/xhtml")
}

fn direct_http_link(
    index: usize,
    raw_url: &str,
    name: Option<String>,
    cx: &CrawlContext,
) -> rd_core::CrawledLink {
    let url = direct_http_url(raw_url);
    let mut link = new_link(index, &url, PluginId::hoster("directhttp"), cx);
    if let Some(name) = name {
        if !name.is_empty() {
            link.name = name;
        }
    }
    link.availability = rd_core::Availability::Online;
    link
}

fn last_segment(raw: &str) -> Option<String> {
    let segment = raw.rsplit('/').next()?;
    (!segment.is_empty()).then(|| segment.to_string())
}

async fn fetch_page(cx: &CrawlContext, url: Url) -> Result<rd_http::Response, PluginError> {
    let req = RequestSpec::get(url).header("User-Agent", ARCHIVE_USER_AGENT);
    send(cx, req).await
}

async fn crawl_youtube(
    cx: &CrawlContext,
    video_id: &str,
) -> Result<Vec<rd_core::CrawledLink>, PluginError> {
    let url = Url::parse(&format!(
        "https://web.archive.org/web/2oe_/http://wayback-fakeurl.archive.org/yt/{}",
        super::common::encode_uri_component(video_id)
    ))
    .map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid youtube wayback url",
        )
    })?;
    let resp = send(cx, RequestSpec::get(url.clone()).follow_redirects(false)).await?;
    let Some(location) = resp
        .header("location")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "youtube wayback url is offline",
        ));
    };
    let target = url.join(location).map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid wayback redirect",
        )
    })?;
    let target_str = target.to_string();
    Ok(vec![direct_http_link(
        0,
        &target_str,
        filename_from_url_str(&target_str),
        cx,
    )])
}

async fn decrypt_inner(
    cx: &CrawlContext,
    contenturl: &str,
) -> Result<Vec<rd_core::CrawledLink>, PluginError> {
    let original_url = OTHER_RE
        .captures(contenturl)
        .and_then(|caps| caps.get(2))
        .map(|m| m.as_str());
    if let Some(original) = original_url {
        if is_youtube_url(original) {
            if let Some(video_id) = youtube_video_id(contenturl) {
                return crawl_youtube(cx, &video_id).await;
            }
        }
    }
    if DIRECT_RE.is_match(contenturl) {
        let link = direct_http_link(0, contenturl, filename_from_url_str(contenturl), cx);
        return Ok(vec![link]);
    }
    let Some(file_caps) = FILE_RE.captures(contenturl) else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "unsupported web.archive.org url",
        ));
    };
    let file_id = file_caps.get(1).map(|m| m.as_str()).unwrap_or_default();
    let linkpart = file_caps.get(2).map(|m| m.as_str()).unwrap_or_default();
    let fileurl = format!("https://web.archive.org/web/{file_id}if_/{linkpart}");
    let page_url = Url::parse(&fileurl).map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid archive file url",
        )
    })?;
    let resp = fetch_page(cx, page_url).await?;
    if resp.status == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "wayback file not found",
        ));
    }
    let final_url = resp.url.clone();
    if !final_url.as_str().contains(file_id) {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "wayback redirect lost file id",
        ));
    }
    if looks_downloadable(&resp) {
        let name = resp
            .content_disposition_filename()
            .map(|raw| super::common::sanitize_filename(&raw))
            .or_else(|| filename_from_url_str(final_url.as_str()))
            .or_else(|| filename_from_url_str(&fileurl));
        let size = resp
            .content_length()
            .and_then(|len| i64::try_from(len).ok());
        let mut link = direct_http_link(0, final_url.as_str(), name, cx);
        link.size = size;
        return Ok(vec![link]);
    }
    let body = response_text(resp).await?;
    let mut direct_urls: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for url in extract_http_links(&body, Some(&final_url)) {
        if !WEB_ARCHIVE_RE.is_match(&url) {
            continue;
        }
        if DIRECT_RE.is_match(&url) {
            if seen.insert(url.clone()) {
                direct_urls.push(url);
            }
            continue;
        }
        if let Some(caps) = EMBEDDED_URL_RE.captures(&url) {
            if let Some(external) = caps.get(1) {
                let direct = format!(
                    "https://web.archive.org/web/{file_id}if_/{external}",
                    external = external.as_str()
                );
                if seen.insert(direct.clone()) {
                    direct_urls.push(direct);
                }
            }
        }
    }
    if !direct_urls.is_empty() {
        return Ok(direct_urls
            .iter()
            .enumerate()
            .map(|(index, url)| direct_http_link(index, url, last_segment(url), cx))
            .collect());
    }
    if let Some(caps) = PLAYBACK_RE.captures(&body) {
        if let Some(src) = caps.get(1) {
            let resolved = final_url
                .join(src.as_str())
                .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid playback url"))?;
            return Ok(vec![direct_http_link(
                0,
                resolved.as_str(),
                filename_from_url_str(resolved.as_str()),
                cx,
            )]);
        }
    }
    Err(derr(
        DecrypterRetryReason::FileNotFound,
        "wayback page has no supported content",
    ))
}

#[async_trait]
impl DecrypterPlugin for WebArchiveOrg {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        WEB_ARCHIVE_RE.is_match(url.as_str())
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let url = parse_url(&input.url)?;
        let links = decrypt_inner(cx, url.as_str()).await?;
        check_cancel(cx)?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    #[tokio::test]
    async fn direct_url_is_passed_to_directhttp_without_requests() {
        let plugin = WebArchiveOrg::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let input = "https://web.archive.org/web/20240101000000if_/https://example.test/file.zip";
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(input), &mut cx)
            .await
            .expect("direct");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, format!("directhttp://{input}"));
        assert_eq!(links[0].plugin_id, PluginId::hoster("directhttp"));
        assert_eq!(links[0].name, "file.zip");
        assert_eq!(links[0].availability, rd_core::Availability::Online);
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn downloadable_file_is_returned_as_directhttp() {
        let plugin = WebArchiveOrg::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://web.archive.org/web/2016if_/http://example.test/page",
            FixtureResponse::ok()
                .header("Content-Type", "video/mp4")
                .header("Content-Length", "1234")
                .header("Content-Disposition", "attachment; filename=\"movie.mp4\""),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://web.archive.org/web/2016/http://example.test/page"),
                &mut cx,
            )
            .await
            .expect("downloadable");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "directhttp://https://web.archive.org/web/2016if_/http://example.test/page"
        );
        assert_eq!(links[0].name, "movie.mp4");
        assert_eq!(links[0].size, Some(1234));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn html_listing_collects_direct_and_wrapped_external_links() {
        let plugin = WebArchiveOrg::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://web.archive.org/web/2016if_/http://example.test/page",
            FixtureResponse::ok().text(
                r#"<html><body>
                <a href="https://web.archive.org/web/2016if_/https://example.test/a.bin">a</a>
                <a href="https://web.archive.org/web/2016if_/https://example.test/a.bin">dupe</a>
                <a href="https://web.archive.org/web/2016/http://other.test/file.pdf">b</a>
                <a href="https://example.test/not-archive">ignore</a>
                </body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://web.archive.org/web/2016/http://example.test/page"),
                &mut cx,
            )
            .await
            .expect("listing");
        let crawled = harness.links();
        let urls: Vec<&str> = crawled.iter().map(|link| link.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "directhttp://https://web.archive.org/web/2016if_/https://example.test/a.bin",
                "directhttp://https://web.archive.org/web/2016if_/http://other.test/file.pdf",
            ]
        );
        let names: Vec<String> = harness.links().into_iter().map(|l| l.name).collect();
        assert_eq!(names, vec!["a.bin", "file.pdf"]);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn playback_iframe_and_youtube_special_flows() {
        let plugin = WebArchiveOrg::new();
        let playback = CrawlHarness::new(plugin.id().clone());
        playback.expect(
            Method::Get,
            "https://web.archive.org/web/2016if_/http://example.test/book",
            FixtureResponse::ok().text(
                r#"<html><iframe id="playback" src="https://example.test/book.pdf"></iframe></html>"#,
            ),
        );
        let mut cx = playback.context();
        plugin
            .decrypt(
                CryptedLink::new("https://web.archive.org/web/2016/http://example.test/book"),
                &mut cx,
            )
            .await
            .expect("iframe");
        let links = playback.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "directhttp://https://example.test/book.pdf");
        playback.assert_all_consumed();

        let youtube = CrawlHarness::new(plugin.id().clone());
        youtube.expect(
            Method::Get,
            "https://web.archive.org/web/2oe_/http://wayback-fakeurl.archive.org/yt/dQw4w9WgXcQ",
            FixtureResponse::new(302).location("https://example.test/video.mp4"),
        );
        let mut cx = youtube.context();
        plugin
            .decrypt(
                CryptedLink::new(
                    "https://web.archive.org/web/2020/https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                ),
                &mut cx,
            )
            .await
            .expect("youtube");
        assert_eq!(
            youtube.links()[0].url,
            "directhttp://https://example.test/video.mp4"
        );
        youtube.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_file_and_unknown_page_are_file_not_found() {
        let plugin = WebArchiveOrg::new();
        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://web.archive.org/web/9999if_/http://example.test/gone",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://web.archive.org/web/9999/http://example.test/gone"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let unknown = CrawlHarness::new(plugin.id().clone());
        unknown.expect(
            Method::Get,
            "https://web.archive.org/web/9999if_/http://example.test/page",
            FixtureResponse::ok().text("<html>no links</html>"),
        );
        let mut cx = unknown.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://web.archive.org/web/9999/http://example.test/page"),
                &mut cx,
            )
            .await
            .expect_err("no content");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }
}
