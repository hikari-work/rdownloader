//! `RedditComCrawlerRedditMedia` port
//! (`jd/plugins/decrypter/RedditComCrawlerRedditMedia.java`, revision 50080).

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
    check_cancel, derr, extract_http_links, hoster_for_url, new_link, parse_url, response_text,
    send,
};

/// Legacy `RedditComCrawlerRedditMedia` URL pattern.
pub const REDDIT_MEDIA_PATTERN: &str =
    r"https?://(?:www\.)?(?:redditmedia\.com)/mediaembed/([a-z0-9]+)";

static MEDIA_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"redditmedia\.com/mediaembed/([a-z0-9]+)").expect("id regex"));
static IFRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<iframe\b[^>]*\bsrc="((?:https?:)?//[^"]+)"#).expect("iframe regex")
});
static SEEK_PREVIEW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)data-seek-preview-url="([^"]+)""#).expect("seek preview regex")
});
static HLS_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)data-hls-url="([^"]+)""#).expect("hls url regex"));

/// Decrypter extracting the embedded media target from `redditmedia.com/mediaembed/<id>`.
pub struct RedditComCrawlerRedditMedia {
    id: PluginId,
}

impl Default for RedditComCrawlerRedditMedia {
    fn default() -> Self {
        Self::new()
    }
}

impl RedditComCrawlerRedditMedia {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("RedditComCrawlerRedditMedia"),
        }
    }
}

/// Manifest for `RedditComCrawlerRedditMedia`.
pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:RedditComCrawlerRedditMedia",
        "RedditComCrawlerRedditMedia",
        vec![REDDIT_MEDIA_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

fn resolve_target(raw: &str, base: &Url) -> Result<Url, PluginError> {
    let trimmed = raw.trim();
    let resolved = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Url::parse(trimmed)
    } else {
        base.join(trimmed)
    }
    .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid media target"))?;
    if matches!(resolved.scheme(), "http" | "https") {
        Ok(resolved)
    } else {
        Err(derr(
            DecrypterRetryReason::PluginDefect,
            "unsupported media target scheme",
        ))
    }
}

#[async_trait]
impl DecrypterPlugin for RedditComCrawlerRedditMedia {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let input_url = parse_url(&input.url)?;
        let Some(media_id) = MEDIA_ID_RE
            .captures(input_url.as_str())
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
        else {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "missing redditmedia media id",
            ));
        };
        /* Legacy always uses the www host even when the input had no subdomain. */
        let page_url = Url::parse(&format!(
            "https://www.redditmedia.com/mediaembed/{media_id}"
        ))
        .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid media url"))?;
        let resp = send(cx, RequestSpec::get(page_url)).await?;
        let final_url = resp.url.clone();
        if resp.status == 404 || !final_url.as_str().contains(&media_id) {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "redditmedia embed not found",
            ));
        }
        let body = response_text(resp).await?;
        check_cancel(cx)?;
        let target = IFRAME_RE
            .captures(&body)
            .or_else(|| SEEK_PREVIEW_RE.captures(&body))
            .or_else(|| HLS_URL_RE.captures(&body))
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str());
        if let Some(target) = target {
            let resolved = resolve_target(target, &final_url)?;
            let url = resolved.to_string();
            let link = new_link(0, &url, hoster_for_url(&url), cx);
            cx.distribute(vec![link]);
            return Ok(());
        }
        let links = extract_http_links(&body, Some(&final_url));
        if links.is_empty() {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "redditmedia embed has no links",
            ));
        }
        let crawled: Vec<_> = links
            .iter()
            .enumerate()
            .map(|(index, url)| new_link(index, url, hoster_for_url(url), cx))
            .collect();
        cx.distribute(crawled);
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
    async fn extracts_iframe_protocol_relative_target() {
        let plugin = RedditComCrawlerRedditMedia::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/abc123",
            FixtureResponse::ok().text(r#"<iframe src="//www.youtube.com/embed/xyz"></iframe>"#),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://redditmedia.com/mediaembed/abc123"),
                &mut cx,
            )
            .await
            .expect("iframe");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://www.youtube.com/embed/xyz");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn extracts_seek_preview_before_hls_and_falls_back_to_page_links() {
        let plugin = RedditComCrawlerRedditMedia::new();
        let seek = CrawlHarness::new(plugin.id().clone());
        seek.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/xmz9o3",
            FixtureResponse::ok().text(
                r#"<video data-seek-preview-url="https://v.redd.it/preview/DASH_720.mp4" data-hls-url="https://v.redd.it/hls/playlist.m3u8"></video>"#,
            ),
        );
        let mut cx = seek.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/xmz9o3"),
                &mut cx,
            )
            .await
            .expect("seek preview");
        assert_eq!(
            seek.links()[0].url,
            "https://v.redd.it/preview/DASH_720.mp4"
        );

        let hls = CrawlHarness::new(plugin.id().clone());
        hls.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/hlsonly",
            FixtureResponse::ok()
                .text(r#"<video data-hls-url="https://v.redd.it/hls/playlist.m3u8"></video>"#),
        );
        let mut cx = hls.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/hlsonly"),
                &mut cx,
            )
            .await
            .expect("hls");
        assert_eq!(hls.links()[0].url, "https://v.redd.it/hls/playlist.m3u8");

        let external = CrawlHarness::new(plugin.id().clone());
        external.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/ext1",
            FixtureResponse::ok().text(
                r#"<html><body><a href="https://example.test/one.mp4">one</a><a href="https://example.test/two.jpg">two</a></body></html>"#,
            ),
        );
        let mut cx = external.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/ext1"),
                &mut cx,
            )
            .await
            .expect("external links");
        let external_links = external.links();
        let urls: Vec<&str> = external_links
            .iter()
            .map(|link| link.url.as_str())
            .collect();
        assert_eq!(
            urls,
            vec![
                "https://example.test/one.mp4",
                "https://example.test/two.jpg"
            ]
        );
        external.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_media_and_redirect_to_home_are_file_not_found() {
        let plugin = RedditComCrawlerRedditMedia::new();
        let gone = CrawlHarness::new(plugin.id().clone());
        gone.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/gone",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = gone.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/gone"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let redirect = CrawlHarness::new(plugin.id().clone());
        redirect.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/gone2",
            FixtureResponse::new(302).location("https://www.redditmedia.com/"),
        );
        redirect.expect(
            Method::Get,
            "https://www.redditmedia.com/",
            FixtureResponse::ok().text("<html>home</html>"),
        );
        let mut cx = redirect.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/gone2"),
                &mut cx,
            )
            .await
            .expect_err("redirect to home");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        redirect.assert_all_consumed();

        let empty = CrawlHarness::new(plugin.id().clone());
        empty.expect(
            Method::Get,
            "https://www.redditmedia.com/mediaembed/empty",
            FixtureResponse::ok().text("<html>nothing here</html>"),
        );
        let mut cx = empty.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.redditmedia.com/mediaembed/empty"),
                &mut cx,
            )
            .await
            .expect_err("empty");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }
}
