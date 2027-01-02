//! `ZopharNetCrawler` port (`jd/plugins/decrypter/ZopharNetCrawler.java`).

use std::sync::LazyLock;

use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::first_wave_cloud::{
    body_text, check_cancel, decrypter_manifest, fetch, hoster_for, next_link,
};
use crate::http_util::plugin_profile;

pub const ZOPHAR_ID: &str = "decrypter:ZopharNetCrawler";

/// Legacy annotation pattern with `(?!download_file)` removed because Rust `regex`
/// has no lookaround. `can_handle` restores the exclusion.
pub const ZOPHAR_URL_PATTERN: &str =
    r#"https?://(?:www\.)?zophar\.net/[^<>"/]*?/[^<>"/]*?(/[^<>"/]+)?\.html"#;

const UNSUPPORTED_URL_OR_OFFLINE: &str = "UNSUPPORTED_URL_OR_OFFLINE";

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(ZOPHAR_URL_PATTERN).expect("zophar url pattern compiles"));
static DOWNLOAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"(https?://[^/]+/download_file/\d+)""#).expect("download pattern compiles")
});
static SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<b>Filesize</b></td>.*?<td align="right">(\d+(\.\d+)? (KB|MB|B))</td>"#)
        .expect("size pattern compiles")
});
static FILENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"/([^<>"/]*?)\.html"#).expect("filename pattern compiles"));

/// Manifest for the native ZopharNetCrawler decrypter.
pub fn manifest() -> PluginManifest {
    decrypter_manifest(ZOPHAR_ID, &[ZOPHAR_URL_PATTERN])
}

/// Decrypter for zophar.net pages exposing a `download_file` link.
pub struct ZopharNetCrawler {
    id: PluginId,
}

impl Default for ZopharNetCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl ZopharNetCrawler {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("ZopharNetCrawler"),
        }
    }
}

/// Legacy matching plus the restored `download_file` path exclusion.
fn can_handle_url(url: &Url) -> bool {
    URL_RE.is_match(url.as_str()) && !url.path().starts_with("/download_file")
}

/// Legacy `SizeFormatter.getSize` decimal units (`KB`/`MB`/`B` without `ib`/`ig`).
fn parse_size(text: &str) -> Option<i64> {
    let (number, unit) = text.split_once(' ')?;
    let value = number.parse::<f64>().ok()?;
    let unit = match unit {
        "KB" => 1_000.0,
        "MB" => 1_000_000.0,
        "B" => 1.0,
        _ => return None,
    };
    let bytes = (value * unit).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes > i64::MAX as f64 {
        return None;
    }
    Some(bytes as i64)
}

#[async_trait::async_trait]
impl DecrypterPlugin for ZopharNetCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        can_handle_url(url)
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let url = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url")
        })?;
        let response = fetch(cx, &mut plugin_profile(), RequestSpec::get(url)).await?;
        if !can_handle_url(&response.url) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "redirected url not supported",
            ));
        }
        if response.status == 404 {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "zophar page not found",
            ));
        }
        let body = body_text(cx, response).await?;
        check_cancel(cx)?;
        let file_url = DOWNLOAD_RE
            .captures(&body)
            .map(|caps| caps[1].to_string())
            .ok_or_else(|| {
                PluginError::decrypter(
                    DecrypterRetryReason::FileNotFound,
                    UNSUPPORTED_URL_OR_OFFLINE,
                )
            })?;
        let size = SIZE_RE
            .captures(&body)
            .and_then(|caps| parse_size(&caps[1]));
        let mut next_id = 0u64;
        let hoster = hoster_for(&file_url);
        let mut link: CrawledLink = next_link(cx, &mut next_id, file_url, hoster);
        link.availability = Availability::Online;
        if let Some(name) = FILENAME_RE
            .captures(&input.url)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str())
            .filter(|name| !name.is_empty())
        {
            link.name = name.to_string();
        }
        link.size = size;
        cx.distribute(vec![link]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::Value;

    use super::*;

    #[test]
    fn manifest_and_fixture_corpus_match() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/plugin_urls/decrypter%3AZopharNetCrawler.json"
        ))
        .expect("fixture json");
        let patterns = fixture["patterns"].as_array().expect("fixture patterns");
        assert_eq!(patterns.len(), 1);
        for pattern in patterns {
            for valid in pattern["valid"].as_array().expect("valid array") {
                let url = Url::parse(valid.as_str().expect("valid string")).expect("valid url");
                assert!(
                    validated.matches_url(&url),
                    "golden valid url did not match: {url}"
                );
            }
            for invalid in pattern["invalid"].as_array().expect("invalid array") {
                let url =
                    Url::parse(invalid.as_str().expect("invalid string")).expect("invalid url");
                assert!(
                    !validated.matches_url(&url),
                    "golden invalid url matched: {url}"
                );
            }
        }

        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let cx = harness.context();
        let download_file =
            Url::parse("https://zophar.net/download_file/123/name.html").expect("url");
        assert!(validated.matches_url(&download_file));
        assert!(!plugin.can_handle(&download_file, &cx));
        let page = Url::parse("https://www.zophar.net/nintendo-nes/game.html").expect("url");
        assert!(plugin.can_handle(&page, &cx));
        assert!(crate::registry()
            .decrypter_by_id(&PluginId::decrypter("ZopharNetCrawler"))
            .is_some());
    }

    #[tokio::test]
    async fn emits_download_link_with_filename_and_size() {
        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.zophar.net/nintendo-nes/game.html",
            FixtureResponse::ok().text(
                r#"<html><body>
                <b>Filesize</b></td><td align="right">1.5 MB</td>
                <a href="https://roms.zophar.net/download_file/123">Download</a>
                </body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.zophar.net/nintendo-nes/game.html"),
                &mut cx,
            )
            .await
            .expect("success");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://roms.zophar.net/download_file/123");
        assert_eq!(links[0].name, "game");
        assert_eq!(links[0].size, Some(1_500_000));
        assert_eq!(links[0].availability, Availability::Online);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn emits_download_link_without_size_marker() {
        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.zophar.net/nintendo-nes/game.html",
            FixtureResponse::ok().text(
                r#"<html><body>
                <a href="https://roms.zophar.net/download_file/123">Download</a>
                </body></html>"#,
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.zophar.net/nintendo-nes/game.html"),
                &mut cx,
            )
            .await
            .expect("success");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://roms.zophar.net/download_file/123");
        assert_eq!(links[0].size, None);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_404_to_file_not_found() {
        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.zophar.net/nintendo-nes/missing.html",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.zophar.net/nintendo-nes/missing.html"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_missing_download_url_to_unsupported_or_offline() {
        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.zophar.net/nintendo-nes/game.html",
            FixtureResponse::ok().text("<html><body>no download link here</body></html>"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.zophar.net/nintendo-nes/game.html"),
                &mut cx,
            )
            .await
            .expect_err("offline");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        assert_eq!(err.message, UNSUPPORTED_URL_OR_OFFLINE);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn redirect_outside_can_handle_is_rejected() {
        let plugin = ZopharNetCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.zophar.net/nintendo-nes/game.html",
            FixtureResponse::new(302).location("https://example.test/landing.html"),
        );
        harness.expect(
            Method::Get,
            "https://example.test/landing.html",
            FixtureResponse::ok().text(
                r#"<html><body>
                <a href="https://roms.zophar.net/download_file/123">Download</a>
                </body></html>"#,
            ),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.zophar.net/nintendo-nes/game.html"),
                &mut cx,
            )
            .await
            .expect_err("redirect");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        harness.assert_all_consumed();
    }

    #[test]
    fn parses_decimal_size_units() {
        assert_eq!(parse_size("1.5 MB"), Some(1_500_000));
        assert_eq!(parse_size("512 KB"), Some(512_000));
        assert_eq!(parse_size("1 B"), Some(1));
    }
}
