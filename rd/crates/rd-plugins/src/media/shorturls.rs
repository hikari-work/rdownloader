//! Short-URL redirector decrypters: `TwitterComShorturls`, `VKontakteRuShorturls`
//! (`jd/plugins/decrypter/TwitterComShorturls.java`, `VKontakteRuShorturls.java`) and
//! `SoundCloudComDecrypterShorturls` (`SoundCloudComDecrypterShorturls.java`).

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
    check_cancel, derr, filename_from_url_str, html_unescape, online_link, parse_url,
    response_text, send,
};

/// Legacy `TwitterComShorturls` URL pattern.
pub const TWITTER_SHORTURLS_PATTERN: &str = r"https?://(?:www\.)?t\.co/[a-zA-Z0-9]+";
/// Legacy `VKontakteRuShorturls` URL pattern.
pub const VK_SHORTURLS_PATTERN: &str = r"https?://(?:www\.)?(?:vk\.cc)/([A-Za-z0-9]+)";
/// Legacy `SoundCloudComDecrypterShorturls` URL pattern.
pub const SOUNDCLOUD_SHORTURLS_PATTERN: &str = r"https?://(?:www\.)?(?:snd\.sc)/[A-Za-z0-9]+";

/// `SoundCloudComDecrypter` URL pattern; shorturls only forward redirects matching it.
pub const SOUNDCLOUD_DECRYPTER_PATTERN: &str = r#"https?://((?:www\.|m\.)?soundcloud\.com/[^<>"']+(?:\?format=html\&page=\d+|\?page=\d+)?|api\.soundcloud\.com/tracks/\d+(?:\?secret_token=[A-Za-z0-9\-_]+)?|api\.soundcloud\.com/playlists/\d+(?:\?|.*?\&)secret_token=[A-Za-z0-9\-_]+)"#;

static META_REFRESH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)http-equiv="refresh"\s+content="\d+;URL=(https?[^<>"]*?)(?:#_=_)?["']"#)
        .expect("meta refresh regex compiles")
});

static SOUNDCLOUD_DECRYPTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(SOUNDCLOUD_DECRYPTER_PATTERN).expect("soundcloud decrypt pattern"));

fn meta_refresh_target(body: &str) -> Option<String> {
    META_REFRESH_RE
        .captures(body)
        .and_then(|caps| caps.get(1))
        .map(|target| html_unescape(target.as_str().trim()))
        .filter(|target| !target.is_empty())
}

/// Decrypter resolving `t.co` links via `Location` or meta-refresh.
pub struct TwitterComShorturls {
    id: PluginId,
}

impl Default for TwitterComShorturls {
    fn default() -> Self {
        Self::new()
    }
}

impl TwitterComShorturls {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("TwitterComShorturls"),
        }
    }
}

/// Manifest for `TwitterComShorturls`.
pub fn twitter_shorturls_manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:TwitterComShorturls",
        "TwitterComShorturls",
        vec![TWITTER_SHORTURLS_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

#[async_trait]
impl DecrypterPlugin for TwitterComShorturls {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let url = parse_url(&input.url)?;
        let resp = send(cx, RequestSpec::get(url.clone()).follow_redirects(false)).await?;
        let status = resp.status;
        let location = resp
            .header("location")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let body = if location.is_none() && !matches!(status, 403 | 404) {
            Some(response_text(resp).await?)
        } else {
            None
        };
        if matches!(status, 403 | 404) {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "twitter shorturl not found",
            ));
        }
        let target = location.or_else(|| body.as_deref().and_then(meta_refresh_target));
        let Some(target) = target else {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "twitter shorturl has no redirect target",
            ));
        };
        let resolved = url.join(target.trim()).map_err(|_| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "invalid redirect target",
            )
        })?;
        if !matches!(resolved.scheme(), "http" | "https") {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "unsupported redirect target",
            ));
        }
        check_cancel(cx)?;
        let target_str = resolved.to_string();
        let link = online_link(0, &target_str, filename_from_url_str(&target_str), None, cx);
        cx.distribute(vec![link]);
        Ok(())
    }
}

/// Decrypter resolving `vk.cc` short links through redirect `to` parameters.
pub struct VKontakteRuShorturls {
    id: PluginId,
}

impl Default for VKontakteRuShorturls {
    fn default() -> Self {
        Self::new()
    }
}

impl VKontakteRuShorturls {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("VKontakteRuShorturls"),
        }
    }
}

/// Manifest for `VKontakteRuShorturls`.
pub fn vk_shorturls_manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:VKontakteRuShorturls",
        "VKontakteRuShorturls",
        vec![VK_SHORTURLS_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

/// Legacy `maxrounds` value.
const VK_MAX_ROUNDS: usize = 10;

fn query_to_target(url: &Url) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == "to")
        .map(|(_, value)| html_unescape(value.as_ref()))
        .filter(|value| !value.is_empty())
}

#[async_trait]
impl DecrypterPlugin for VKontakteRuShorturls {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let mut current = parse_url(&input.url)?;
        if current.scheme() == "http" {
            let _ = current.set_scheme("https");
        }
        let mut round = 0usize;
        let final_link = loop {
            check_cancel(cx)?;
            let resp = send(
                cx,
                RequestSpec::get(current.clone()).follow_redirects(false),
            )
            .await?;
            let Some(location) = resp
                .header("location")
                .map(str::trim)
                .filter(|value| !value.is_empty())
            else {
                return Err(derr(
                    DecrypterRetryReason::FileNotFound,
                    "vk shorturl has no redirect",
                ));
            };
            if round >= VK_MAX_ROUNDS {
                return Err(derr(
                    DecrypterRetryReason::PluginDefect,
                    "vk shorturl redirect loop",
                ));
            }
            let next = current.join(location).map_err(|_| {
                derr(
                    DecrypterRetryReason::PluginDefect,
                    "invalid redirect location",
                )
            })?;
            if let Some(target) = query_to_target(&next) {
                break target;
            }
            round += 1;
            current = next;
        };
        let target = parse_url(&final_link)?;
        if !matches!(target.scheme(), "http" | "https") {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "unsupported vk shorturl target",
            ));
        }
        check_cancel(cx)?;
        let target_str = target.to_string();
        let link = online_link(0, &target_str, filename_from_url_str(&target_str), None, cx);
        cx.distribute(vec![link]);
        Ok(())
    }
}

/// Decrypter resolving `snd.sc` links to supported SoundCloud URLs.
pub struct SoundCloudComDecrypterShorturls {
    id: PluginId,
}

impl Default for SoundCloudComDecrypterShorturls {
    fn default() -> Self {
        Self::new()
    }
}

impl SoundCloudComDecrypterShorturls {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("SoundCloudComDecrypterShorturls"),
        }
    }
}

/// Manifest for `SoundCloudComDecrypterShorturls`.
pub fn soundcloud_shorturls_manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:SoundCloudComDecrypterShorturls",
        "SoundCloudComDecrypterShorturls",
        vec![SOUNDCLOUD_SHORTURLS_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

#[async_trait]
impl DecrypterPlugin for SoundCloudComDecrypterShorturls {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let url = parse_url(&input.url)?;
        let https_url = if url.scheme() == "http" {
            let mut clone = url.clone();
            let _ = clone.set_scheme("https");
            clone
        } else {
            url
        };
        let resp = send(
            cx,
            RequestSpec::get(https_url.clone()).follow_redirects(false),
        )
        .await?;
        if resp.status == 404 {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "soundcloud shorturl not found",
            ));
        }
        let Some(location) = resp
            .header("location")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "soundcloud shorturl has no redirect",
            ));
        };
        let redirect = https_url
            .join(location)
            .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid redirect"))?;
        if !SOUNDCLOUD_DECRYPTER_RE.is_match(redirect.as_str()) {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "soundcloud shorturl redirect not supported",
            ));
        }
        check_cancel(cx)?;
        let target = redirect.to_string();
        let link = online_link(0, &target, filename_from_url_str(&target), None, cx);
        cx.distribute(vec![link]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    fn assert_distributed(harness: &CrawlHarness, expected: &str) {
        let links = harness.links();
        assert_eq!(links.len(), 1, "expected one link");
        assert_eq!(links[0].url, expected);
    }

    #[tokio::test]
    async fn twitter_shorturl_follows_location_and_meta_refresh() {
        let plugin = TwitterComShorturls::new();
        let location = CrawlHarness::new(plugin.id().clone());
        location.expect(
            Method::Get,
            "https://t.co/abc123",
            FixtureResponse::new(301).location("https://example.test/video.mp4"),
        );
        let mut cx = location.context();
        plugin
            .decrypt(CryptedLink::new("https://t.co/abc123"), &mut cx)
            .await
            .expect("location redirect");
        assert_distributed(&location, "https://example.test/video.mp4");
        location.assert_all_consumed();

        let meta = CrawlHarness::new(plugin.id().clone());
        meta.expect(
            Method::Get,
            "https://t.co/meta1",
            FixtureResponse::ok().text(
                r#"<html><head><meta http-equiv="refresh" content="0;URL=https://example.test/meta.mp4#_=_"></head></html>"#,
            ),
        );
        let mut cx = meta.context();
        plugin
            .decrypt(CryptedLink::new("https://t.co/meta1"), &mut cx)
            .await
            .expect("meta refresh");
        assert_distributed(&meta, "https://example.test/meta.mp4");
        meta.assert_all_consumed();
    }

    #[tokio::test]
    async fn twitter_shorturl_maps_missing_target_and_403_404_to_file_not_found() {
        let plugin = TwitterComShorturls::new();
        for status in [403u16, 404u16] {
            let harness = CrawlHarness::new(plugin.id().clone());
            harness.expect(
                Method::Get,
                "https://t.co/gone",
                FixtureResponse::new(status).text("missing"),
            );
            let mut cx = harness.context();
            let err = plugin
                .decrypt(CryptedLink::new("https://t.co/gone"), &mut cx)
                .await
                .expect_err("offline");
            assert_eq!(
                err.kind,
                PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
            );
            harness.assert_all_consumed();
        }
        let plain = CrawlHarness::new(plugin.id().clone());
        plain.expect(
            Method::Get,
            "https://t.co/plain",
            FixtureResponse::ok().text("<html>no redirect</html>"),
        );
        let mut cx = plain.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://t.co/plain"), &mut cx)
            .await
            .expect_err("no target");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[tokio::test]
    async fn vk_shorturl_follows_redirect_chain_to_to_parameter() {
        let plugin = VKontakteRuShorturls::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://vk.cc/abc",
            FixtureResponse::new(302).location("https://vk.cc/def"),
        );
        harness.expect(
            Method::Get,
            "https://vk.cc/def",
            FixtureResponse::new(302)
                .location("https://vk.com/away.php?to=https%3A%2F%2Fexample.test%2Ffile.zip%3Fx%3D1&amp;utf=1"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("http://vk.cc/abc"), &mut cx)
            .await
            .expect("vk shorturl");
        assert_distributed(&harness, "https://example.test/file.zip?x=1");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn vk_shorturl_errors_on_missing_redirect_and_loop() {
        let plugin = VKontakteRuShorturls::new();
        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://vk.cc/none",
            FixtureResponse::ok().text("no redirect"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://vk.cc/none"), &mut cx)
            .await
            .expect_err("missing");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let loopy = CrawlHarness::new(plugin.id().clone());
        for _ in 0..=VK_MAX_ROUNDS {
            loopy.expect(
                Method::Get,
                "https://vk.cc/loop",
                FixtureResponse::new(302).location("https://vk.cc/loop"),
            );
        }
        let mut cx = loopy.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://vk.cc/loop"), &mut cx)
            .await
            .expect_err("loop");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
        loopy.assert_all_consumed();
    }

    #[tokio::test]
    async fn soundcloud_shorturl_forwards_only_supported_targets() {
        let plugin = SoundCloudComDecrypterShorturls::new();
        let good = CrawlHarness::new(plugin.id().clone());
        good.expect(
            Method::Get,
            "https://snd.sc/abc",
            FixtureResponse::new(302).location("https://soundcloud.com/user/track"),
        );
        let mut cx = good.context();
        plugin
            .decrypt(CryptedLink::new("http://snd.sc/abc"), &mut cx)
            .await
            .expect("supported redirect");
        assert_distributed(&good, "https://soundcloud.com/user/track");

        let bad = CrawlHarness::new(plugin.id().clone());
        bad.expect(
            Method::Get,
            "https://snd.sc/bad",
            FixtureResponse::new(302).location("https://example.test/not-soundcloud"),
        );
        let mut cx = bad.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://snd.sc/bad"), &mut cx)
            .await
            .expect_err("unsupported redirect");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let gone = CrawlHarness::new(plugin.id().clone());
        gone.expect(
            Method::Get,
            "https://snd.sc/gone",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = gone.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://snd.sc/gone"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[test]
    fn manifests_match_url_fixtures() {
        let fixtures = [
            twitter_shorturls_manifest(),
            vk_shorturls_manifest(),
            soundcloud_shorturls_manifest(),
        ];
        for manifest in fixtures {
            rd_plugin_api::testkit::assert_manifest_valid(&manifest);
        }
    }
}
