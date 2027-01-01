use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;

use rd_core::PluginId;
use rd_http::Method;
use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
use rd_plugin_api::{
    CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginErrorKind,
};
use url::Url;

use super::*;

fn all_plugins() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    builtin_decrypters()
}

fn plugin(id: &str) -> Arc<dyn DecrypterPlugin> {
    let full = format!("decrypter:{id}");
    all_plugins()
        .into_iter()
        .find(|(manifest, _)| manifest.id == full)
        .map(|(_, plugin)| plugin)
        .unwrap_or_else(|| panic!("generated plugin missing: {full}"))
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/plugin_urls")
}

fn fixture_path(id: &str) -> PathBuf {
    fixture_dir().join(format!("decrypter%3A{id}.json"))
}

async fn decrypt(id: &str, url: &str, harness: &CrawlHarness) -> Result<(), PluginError> {
    decrypt_link(id, CryptedLink::new(url), harness).await
}

async fn decrypt_link(
    id: &str,
    link: CryptedLink,
    harness: &CrawlHarness,
) -> Result<(), PluginError> {
    let plugin = plugin(id);
    let mut cx = harness.context();
    plugin.decrypt(link, &mut cx).await
}

fn error_kind(err: PluginError) -> PluginErrorKind {
    err.kind
}

#[test]
fn builtin_decrypters_cover_implemented_families_and_manifest_validate() {
    let plugins = all_plugins();
    assert_eq!(plugins.len(), 23 + 12 + 7);
    let mut ids = BTreeSet::new();
    for (manifest, _) in &plugins {
        assert!(
            ids.insert(manifest.id.clone()),
            "duplicate id {}",
            manifest.id
        );
        let validated = assert_manifest_valid(manifest);
        assert!(
            validated.url_patterns.len() <= rd_plugin_api::MAX_URL_PATTERNS,
            "{} too many patterns",
            manifest.id
        );
        for pattern in &manifest.url_patterns {
            assert!(
                pattern.len() <= rd_plugin_api::MAX_PATTERN_BYTES,
                "{} pattern too long: {} bytes",
                manifest.id,
                pattern.len()
            );
        }
    }
    for (class, _) in UNIMPLEMENTED {
        assert!(
            !ids.contains(&format!("decrypter:{class}")),
            "skipped {class} must not be registered"
        );
    }
    for id in [
        "decrypter:AdshortCo",
        "decrypter:AmateurMasturbationsCom",
        "decrypter:AnotepadComCrawler",
        "decrypter:HqpornerCom",
        "decrypter:MightyScriptAdLinkFlyDefault",
        "decrypter:PastebinComCrawler",
        "decrypter:XxxBunkerCom",
    ] {
        assert!(ids.contains(id), "missing {id}");
    }
}

#[test]
fn golden_url_fixtures_match_generated_manifests() {
    let plugins = all_plugins();
    for (manifest, _) in &plugins {
        let validated = assert_manifest_valid(manifest);
        let id = manifest.id.trim_start_matches("decrypter:");
        let path = fixture_path(id);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("missing fixture {}: {err}", path.display()));
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("fixture json parses");
        let mut seen_valid = 0usize;
        for pattern in fixture["patterns"]
            .as_array()
            .expect("fixture patterns array")
        {
            for valid in pattern["valid"].as_array().expect("valid array") {
                let raw_url = valid.as_str().expect("valid url string");
                let url = Url::parse(raw_url).expect("valid url parses");
                assert!(
                    validated.matches_url(&url),
                    "{id}: valid fixture url not matched: {raw_url}"
                );
                seen_valid += 1;
            }
            for invalid in pattern["invalid"].as_array().expect("invalid array") {
                let raw_url = invalid.as_str().expect("invalid url string");
                let url = Url::parse(raw_url).expect("invalid url parses");
                assert!(
                    !validated.matches_url(&url),
                    "{id}: invalid fixture url matched: {raw_url}"
                );
            }
        }
        assert!(seen_valid > 0, "{id}: fixture has no valid URLs");
    }
}

#[test]
fn unimplemented_family_overrides_are_declared_with_reasons() {
    let names: BTreeSet<&str> = UNIMPLEMENTED.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        BTreeSet::from(["EroVideoNet", "SexComCrawler", "UboachanNet"])
    );
    for (_, reason) in UNIMPLEMENTED {
        assert!(!reason.is_empty());
    }
}

#[tokio::test]
async fn porn_embed_configurable_subclasses_keep_offline_and_selfhosted_behavior() {
    // 404 status maps to FileNotFound.
    let harness = CrawlHarness::new(PluginId::decrypter("XxxBunkerCom"));
    harness.expect(
        Method::Get,
        "https://xxxbunker.com/some-video",
        FixtureResponse::new(404).text("gone"),
    );
    let err = decrypt("XxxBunkerCom", "https://xxxbunker.com/some-video", &harness)
        .await
        .expect_err("404 offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // XxxBunker offline marker + selfhosted marker + og:title filename.
    let harness = CrawlHarness::new(PluginId::decrypter("XxxBunkerCom"));
    harness.expect(
        Method::Get,
        "https://xxxbunker.com/video-id",
        FixtureResponse::ok().text(
            r#"<html><head><meta property="og:title" content="Bunker Title"></head>
            <body>xxxbunker.com/embed/12345</body></html>"#,
        ),
    );
    decrypt("XxxBunkerCom", "https://xxxbunker.com/video-id", &harness)
        .await
        .expect("selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "Bunker Title.mp4");
    assert_eq!(links[0].availability, rd_core::Availability::Online);

    // DonkParty URL title + dash replacement + selfhosted marker.
    let harness = CrawlHarness::new(PluginId::decrypter("DonkPartyComCrawler"));
    harness.expect(
        Method::Get,
        "https://donkparty.com/videos/1/hot-video",
        FixtureResponse::ok().text("<div>video_id: '42'</div>"),
    );
    decrypt(
        "DonkPartyComCrawler",
        "https://donkparty.com/videos/1/hot-video",
        &harness,
    )
    .await
    .expect("selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "hot video.mp4");

    // DonkParty offline marker page.
    let harness = CrawlHarness::new(PluginId::decrypter("DonkPartyComCrawler"));
    harness.expect(
        Method::Get,
        "https://donkparty.com/videos/1/hot-video",
        FixtureResponse::ok().text("<title> free sex video - DonkParty</title>"),
    );
    let err = decrypt(
        "DonkPartyComCrawler",
        "https://donkparty.com/videos/1/hot-video",
        &harness,
    )
    .await
    .expect_err("marker offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Kamababa selfhosted markers + URL title.
    let harness = CrawlHarness::new(PluginId::decrypter("KamababaComCrawler"));
    harness.expect(
        Method::Get,
        "https://kamababax.com/some-video",
        FixtureResponse::ok().text(r#"<div class="video-player"></div>"#),
    );
    decrypt(
        "KamababaComCrawler",
        "https://kamababax.com/some-video",
        &harness,
    )
    .await
    .expect("selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "some video.mp4");

    // Kamababa assume offline on no results.
    let harness = CrawlHarness::new(PluginId::decrypter("KamababaComCrawler"));
    harness.expect(
        Method::Get,
        "https://kamababax.com/some-video",
        FixtureResponse::ok().text("<html><body>empty page without markers</body></html>"),
    );
    let err = decrypt(
        "KamababaComCrawler",
        "https://kamababax.com/some-video",
        &harness,
    )
    .await
    .expect_err("assume offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Pornozavr selfhosted marker + URL title with dash replacement.
    let harness = CrawlHarness::new(PluginId::decrypter("PornozavrNetCrawler"));
    harness.expect(
        Method::Get,
        "https://pornozavr.net/video-1-cold-night.html",
        FixtureResponse::ok()
            .text(r#"<meta property="og:video:url" content="https://cdn.test/movie.mp4">"#),
    );
    decrypt(
        "PornozavrNetCrawler",
        "https://pornozavr.net/video-1-cold-night.html",
        &harness,
    )
    .await
    .expect("selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "cold night.mp4");

    // PrivateRecords dead-domain rewrite, selfhosted marker, URL title.
    let harness = CrawlHarness::new(PluginId::decrypter("PrivateRecordsCom"));
    harness.expect(
        Method::Get,
        "https://privaterecords.life/videos/1-first-time.html",
        FixtureResponse::ok().text(r#"<script>video_url: 'https://cdn.test/get_file/1'</script>"#),
    );
    decrypt(
        "PrivateRecordsCom",
        "https://webcamvau.com/videos/1-first-time.html",
        &harness,
    )
    .await
    .expect("dead domain rewrite");
    let recorded = harness.recorded();
    assert_eq!(
        recorded[0].url.as_str(),
        "https://privaterecords.life/videos/1-first-time.html"
    );
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "first-time.mp4");

    // PrivateRecords offline via URL suffix marker.
    let harness = CrawlHarness::new(PluginId::decrypter("PrivateRecordsCom"));
    harness.expect(
        Method::Get,
        "https://privaterecords.life/videos/1-first-time.html",
        FixtureResponse::new(302).location("https://privaterecords.life/404.php"),
    );
    harness.expect(
        Method::Get,
        "https://privaterecords.life/404.php",
        FixtureResponse::ok().text("<html><body>not a video</body></html>"),
    );
    let err = decrypt(
        "PrivateRecordsCom",
        "https://privaterecords.life/videos/1-first-time.html",
        &harness,
    )
    .await
    .expect_err("404 suffix offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Crazyporn deny own embed result + assume selfhosted + body-lacks offset.
    let harness = CrawlHarness::new(PluginId::decrypter("CrazypornXxxCrawler"));
    harness.expect(
        Method::Get,
        "https://crazyporn.xxx/videos/1/Tricky-Title/",
        FixtureResponse::ok()
            .text(r#"<html><body><a href="https://crazyporn.xxx/embed/1">embed</a></body></html>"#),
    );
    decrypt(
        "CrazypornXxxCrawler",
        "https://crazyporn.xxx/videos/1/Tricky-Title/",
        &harness,
    )
    .await
    .expect("selfhosted after deny");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://crazyporn.xxx/videos/1/Tricky-Title/");
    assert_eq!(links[0].name, "Tricky-Title.mp4");

    let harness = CrawlHarness::new(PluginId::decrypter("CrazypornXxxCrawler"));
    harness.expect(
        Method::Get,
        "https://crazyporn.xxx/videos/1/Tricky-Title/",
        FixtureResponse::ok().text("<html><body>no embed marker here</body></html>"),
    );
    let err = decrypt(
        "CrazypornXxxCrawler",
        "https://crazyporn.xxx/videos/1/Tricky-Title/",
        &harness,
    )
    .await
    .expect_err("body lacks embed");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // AmateurMasturbations URL /404.php offline marker + redirect-to-external result.
    let harness = CrawlHarness::new(PluginId::decrypter("AmateurMasturbationsCom"));
    harness.expect(
        Method::Get,
        "https://amateurmasturbations.com/1/a/",
        FixtureResponse::new(302).location("https://other.test/page"),
    );
    decrypt(
        "AmateurMasturbationsCom",
        "https://amateurmasturbations.com/1/a/",
        &harness,
    )
    .await
    .expect("external redirect");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://other.test/page");

    // UnknownPornScript8 deny own host embed + URL title.
    let harness = CrawlHarness::new(PluginId::decrypter("UnknownPornScript8Crawler"));
    harness.expect(
        Method::Get,
        "https://pornziz.com/video/sweet-clip-1.html",
        FixtureResponse::ok()
            .text(r#"<html><body><a href="https://pornziz.com/embed/12">e</a></body></html>"#),
    );
    decrypt(
        "UnknownPornScript8Crawler",
        "https://pornziz.com/video/sweet-clip-1.html",
        &harness,
    )
    .await
    .expect("selfhosted fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "sweet clip.mp4");

    // RashaPorno plain config only 404 offline -> no links on empty page.
    let harness = CrawlHarness::new(PluginId::decrypter("RashaPornoCom"));
    harness.expect(
        Method::Get,
        "https://rasha-porno.cc/video/1",
        FixtureResponse::ok().text("<html><body>empty</body></html>"),
    );
    decrypt("RashaPornoCom", "https://rasha-porno.cc/video/1", &harness)
        .await
        .expect("empty ok");
    assert!(harness.links().is_empty());
}

#[tokio::test]
async fn porn_embed_remaining_configurable_subclasses_cover_overrides() {
    // CamVideos: assume selfhosted + URL title capture group 2.
    let harness = CrawlHarness::new(PluginId::decrypter("CamVideosOrgCrawler"));
    harness.expect(
        Method::Get,
        "https://camvideos.org/videos/1/My-Title/",
        FixtureResponse::ok().text("<html><body>no embeds here</body></html>"),
    );
    decrypt(
        "CamVideosOrgCrawler",
        "https://camvideos.org/videos/1/My-Title/",
        &harness,
    )
    .await
    .expect("assume selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "My-Title.mp4");

    // Pornzog: 404 offline status.
    let harness = CrawlHarness::new(PluginId::decrypter("PornzogCom"));
    harness.expect(
        Method::Get,
        "https://pornzog.com/video/1",
        FixtureResponse::new(404).text("gone"),
    );
    let err = decrypt("PornzogCom", "https://pornzog.com/video/1", &harness)
        .await
        .expect_err("404 offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // UnknownPornScript1: offline body marker + URL title with dash replacement + assume selfhosted.
    let harness = CrawlHarness::new(PluginId::decrypter("UnknownPornScript1Crawler"));
    harness.expect(
        Method::Get,
        "https://pornsteep.com/video/my-clip-123.html",
        FixtureResponse::ok().text("<html><body>> We're sorry, the content titled X</body></html>"),
    );
    let err = decrypt(
        "UnknownPornScript1Crawler",
        "https://pornsteep.com/video/my-clip-123.html",
        &harness,
    )
    .await
    .expect_err("marker offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    let harness = CrawlHarness::new(PluginId::decrypter("UnknownPornScript1Crawler"));
    harness.expect(
        Method::Get,
        "https://pornsteep.com/video/my-clip-123.html",
        FixtureResponse::ok().text("<html><body>no embeds</body></html>"),
    );
    decrypt(
        "UnknownPornScript1Crawler",
        "https://pornsteep.com/video/my-clip-123.html",
        &harness,
    )
    .await
    .expect("selfhosted fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "my clip.mp4");

    // WildPornstars: own embed denied + assume selfhosted + URL title.
    let harness = CrawlHarness::new(PluginId::decrypter("WildPornstarsComCrawler"));
    harness.expect(
        Method::Get,
        "https://wild-pornstars.com/videos/1/Hot-Clip/",
        FixtureResponse::ok().text(
            r#"<html><body><a href="https://wild-pornstars.com/embed/9">e</a></body></html>"#,
        ),
    );
    decrypt(
        "WildPornstarsComCrawler",
        "https://wild-pornstars.com/videos/1/Hot-Clip/",
        &harness,
    )
    .await
    .expect("selfhosted after deny");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "Hot-Clip.mp4");
}

#[tokio::test]
async fn porn_embed_hooks_cover_custom_subclass_flows() {
    // BadJoJo: extern source fallback.
    let harness = CrawlHarness::new(PluginId::decrypter("BadJoJoComDecrypter"));
    harness.expect(
        Method::Get,
        "https://badjojo.com/1/some/",
        FixtureResponse::ok().text(
            r#"<html><body><h4>Source</h4><a href="/out.php?url=https%3A%2F%2Fextern.test%2Fv">x</a></body></html>"#,
        ),
    );
    decrypt(
        "BadJoJoComDecrypter",
        "https://badjojo.com/1/some/",
        &harness,
    )
    .await
    .expect("extern fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://extern.test/v");

    // BadJoJo: redirected off supported host -> offline.
    let harness = CrawlHarness::new(PluginId::decrypter("BadJoJoComDecrypter"));
    harness.expect(
        Method::Get,
        "https://badjojo.com/1/some/",
        FixtureResponse::new(302).location("https://other.test/gone"),
    );
    harness.expect(
        Method::Get,
        "https://other.test/gone",
        FixtureResponse::ok().text("<html><body>not supported</body></html>"),
    );
    let err = decrypt(
        "BadJoJoComDecrypter",
        "https://badjojo.com/1/some/",
        &harness,
    )
    .await
    .expect_err("off host offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Boysfood: iframe fallback, URL title, own embed denied.
    let harness = CrawlHarness::new(PluginId::decrypter("BoysfoodComCrawler"));
    harness.expect(
        Method::Get,
        "https://boysfood.com/videos/123/some-title",
        FixtureResponse::ok().text(
            r#"<html><body><iframe width="500" src="https://player.test/embed/9"></iframe></body></html>"#,
        ),
    );
    decrypt(
        "BoysfoodComCrawler",
        "https://boysfood.com/videos/123/some-title",
        &harness,
    )
    .await
    .expect("iframe fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://player.test/embed/9");

    let harness = CrawlHarness::new(PluginId::decrypter("BoysfoodComCrawler"));
    harness.expect(
        Method::Get,
        "https://boysfood.com/videos/123/some-title",
        FixtureResponse::ok()
            .text(r#"<html><body><a href="https://boysfood.com/embed/9">e</a></body></html>"#),
    );
    decrypt(
        "BoysfoodComCrawler",
        "https://boysfood.com/videos/123/some-title",
        &harness,
    )
    .await
    .expect("selfhosted after deny");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://boysfood.com/videos/123/some-title");
    assert_eq!(links[0].name, "some title.mp4");

    // Fapbox URL title on selfhosted fallback (assume selfhosted).
    let harness = CrawlHarness::new(PluginId::decrypter("FapboxComCrawler"));
    harness.expect(
        Method::Get,
        "https://fapbox.com/videos/44/hook-title",
        FixtureResponse::ok().text("<html><body>nothing embeddable</body></html>"),
    );
    decrypt(
        "FapboxComCrawler",
        "https://fapbox.com/videos/44/hook-title",
        &harness,
    )
    .await
    .expect("assume selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "hook title.mp4");

    // StileProject URL title hook + offline marker.
    let harness = CrawlHarness::new(PluginId::decrypter("StileProjectComDecrypter"));
    harness.expect(
        Method::Get,
        "https://stileproject.com/video/video-slug-99.html",
        FixtureResponse::ok().text("<html><body>nothing embeddable</body></html>"),
    );
    decrypt(
        "StileProjectComDecrypter",
        "https://stileproject.com/video/video-slug-99.html",
        &harness,
    )
    .await
    .expect("assume selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "video slug.mp4");

    let harness = CrawlHarness::new(PluginId::decrypter("StileProjectComDecrypter"));
    harness.expect(
        Method::Get,
        "https://stileproject.com/video/video-slug-99.html",
        FixtureResponse::ok().text("<html><body>>404 Error Page</body></html>"),
    );
    let err = decrypt(
        "StileProjectComDecrypter",
        "https://stileproject.com/video/video-slug-99.html",
        &harness,
    )
    .await
    .expect_err("offline marker");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Camwhores: dead-domain rewrite + selfhosted body marker + title body regex.
    let harness = CrawlHarness::new(PluginId::decrypter("CamwhoresTvCrawler"));
    harness.expect(
        Method::Get,
        "https://camwhores.tv/videos/123/some-clip/",
        FixtureResponse::ok().text(
            r#"<html><body><script>video_title: 'Cam Title'</script>camwhores.tv/embed/123</body></html>"#,
        ),
    );
    decrypt(
        "CamwhoresTvCrawler",
        "https://camwhores.org/videos/123/some-clip/",
        &harness,
    )
    .await
    .expect("camwhores selfhosted");
    assert_eq!(
        harness.recorded()[0].url.as_str(),
        "https://camwhores.tv/videos/123/some-clip/"
    );
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "Cam Title.mp4");

    // Definebabe: selfhosted marker + body title cascade + offline marker.
    let harness = CrawlHarness::new(PluginId::decrypter("DefinebabeComDecrypter"));
    harness.expect(
        Method::Get,
        "https://definebabe.com/video/abc/Some-Title/",
        FixtureResponse::ok().text(
            r#"<html><head><meta property="og:title" content="Babe Title"></head>
            <body><script>video_id=123</script></body></html>"#,
        ),
    );
    decrypt(
        "DefinebabeComDecrypter",
        "https://definebabe.com/video/abc/Some-Title/",
        &harness,
    )
    .await
    .expect("definebabe selfhosted");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].name, "Babe Title.mp4");

    let harness = CrawlHarness::new(PluginId::decrypter("DefinebabeComDecrypter"));
    harness.expect(
        Method::Get,
        "https://definebabe.com/video/abc/Some-Title/",
        FixtureResponse::ok().text("<html><body>Error with fetching video</body></html>"),
    );
    let err = decrypt(
        "DefinebabeComDecrypter",
        "https://definebabe.com/video/abc/Some-Title/",
        &harness,
    )
    .await
    .expect_err("definebabe offline");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // Fullporner: sets title property for xiaoshenke.net embeds.
    let harness = CrawlHarness::new(PluginId::decrypter("FullpornerCom"));
    harness.expect(
        Method::Get,
        "https://fullporner.com/watch/aaaaaaaaaaaaaaaaaaaaaaaa",
        FixtureResponse::ok().text(
            r#"<html><body><div class="single-video-title foo"><h2>Full Title</h2></div>
            <a href="https://xiaoshenke.net/videox/abcdef">x</a></body></html>"#,
        ),
    );
    decrypt(
        "FullpornerCom",
        "https://fullporner.com/watch/aaaaaaaaaaaaaaaaaaaaaaaa",
        &harness,
    )
    .await
    .expect("fullporner");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0].properties.get("title").and_then(|v| v.as_str()),
        Some("Full Title")
    );

    // Caminspector: sets referrer origin on results.
    let harness = CrawlHarness::new(PluginId::decrypter("CaminspectorNet"));
    harness.expect(
        Method::Get,
        "https://caminspector.net/videos/1/some-title/",
        FixtureResponse::ok().text(r#"<a href="https://player.test/e/1">x</a>"#),
    );
    decrypt(
        "CaminspectorNet",
        "https://caminspector.net/videos/1/some-title/",
        &harness,
    )
    .await
    .expect("caminspector");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0].url_origin.as_deref(),
        Some("https://caminspector.net/videos/1/some-title/")
    );

    // Pornado: direct pornhub embed pre-process without HTTP, and title from URL d param.
    let harness = CrawlHarness::new(PluginId::decrypter("PornadoCo"));
    decrypt(
        "PornadoCo",
        "https://pornado.co/video?id=ph12ab34",
        &harness,
    )
    .await
    .expect("pornado pre-process");
    assert!(harness.recorded().is_empty());
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://www.pornhub.com/embed/ph12ab34");

    let harness = CrawlHarness::new(PluginId::decrypter("PornadoCo"));
    harness.expect(
        Method::Get,
        "https://pornado.co/video?id=ab12&d=Title-From-Url",
        FixtureResponse::ok()
            .text("<html><body><a href=\"https://player.test/e/1\">e</a></body></html>"),
    );
    decrypt(
        "PornadoCo",
        "https://pornado.co/video?id=ab12&d=Title-From-Url",
        &harness,
    )
    .await
    .expect("pornado fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://player.test/e/1");
}

#[tokio::test]
async fn porn_embed_hqporner_posts_properties_and_fetches_direct_fallback() {
    // Embed result from mydaddy.cc gets actress/title properties.
    let harness = CrawlHarness::new(PluginId::decrypter("HqpornerCom"));
    harness.expect(
        Method::Get,
        "https://hqporner.com/hdporn/123-Some-Title.html",
        FixtureResponse::ok().text(
            r#"<html><body><a href="https://mydaddy.cc/video/abc">e</a>
            <a href="/actress/" class="x">ignored</a>
            <a href="/actress/anna" class="x">Anna</a>
            <h1 class="main-h1" style="line-height: 1em;">Main Title</h1></body></html>"#,
        ),
    );
    decrypt(
        "HqpornerCom",
        "https://hqporner.com/hdporn/123-Some-Title.html",
        &harness,
    )
    .await
    .expect("hqporner embed");
    let recorded = harness.recorded();
    assert_eq!(recorded[0].header("referer"), Some("https://hqporner.com/"));
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0]
            .properties
            .get("actress_name")
            .and_then(|v| v.as_str()),
        Some("Anna")
    );
    assert_eq!(
        links[0]
            .properties
            .get("decryptertitle")
            .and_then(|v| v.as_str()),
        Some("Main Title")
    );

    // No embed -> player.php fallback picks highest width mp4.
    let harness = CrawlHarness::new(PluginId::decrypter("HqpornerCom"));
    harness.expect(
        Method::Get,
        "https://hqpornerpro.com/some-title",
        FixtureResponse::ok().text(r#"<html><body>"/player/video.php?id=abcdef"</body></html>"#),
    );
    harness.expect(
        Method::Get,
        "https://hqpornerpro.com/player/video.php?id=abcdef",
        FixtureResponse::ok().text(
            r#"<html><body><div data-fluid-hd src='https://cdn.test/v/720.mp4'></div>
            <div data-fluid-hd src='https://cdn.test/v/1080.mp4'></div></body></html>"#,
        ),
    );
    decrypt(
        "HqpornerCom",
        "https://hqpornerpro.com/some-title",
        &harness,
    )
    .await
    .expect("hqporner direct fallback");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://cdn.test/v/1080.mp4");
    assert_eq!(links[0].name, "some title.mp4");
    harness.assert_all_consumed();
}

#[tokio::test]
async fn adlinkfly_configurable_subclasses_preserve_referer_and_replacements() {
    // Bestcash2020Com special referer + final link.
    let harness = CrawlHarness::new(PluginId::decrypter("Bestcash2020Com"));
    harness.expect(
        Method::Get,
        "https://bestcash2020.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt(
        "Bestcash2020Com",
        "https://bestcash2020.com/AbC123",
        &harness,
    )
    .await
    .expect("bestcash");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://final.test/file");
    assert_eq!(
        harness.recorded()[0].header("referer"),
        Some("https://ta.ta2deem7arbya.com/")
    );

    // LinkjustCom: http->https replacement + referer.
    let harness = CrawlHarness::new(PluginId::decrypter("LinkjustCom"));
    harness.expect(
        Method::Get,
        "https://linkjust.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt("LinkjustCom", "http://linkjust.com/AbC123", &harness)
        .await
        .expect("linkjust");
    let recorded = harness.recorded();
    assert_eq!(recorded[0].url.as_str(), "https://linkjust.com/AbC123");
    assert_eq!(recorded[0].header("referer"), Some("https://forexrw7.com"));

    // Loan2hostCom basic flow.
    let harness = CrawlHarness::new(PluginId::decrypter("Loan2hostCom"));
    harness.expect(
        Method::Get,
        "https://tei.ai/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt("Loan2hostCom", "https://tei.ai/AbC123", &harness)
        .await
        .expect("loan2host");
    assert_eq!(harness.links()[0].url, "https://final.test/file");

    // MightyScriptAdLinkFlyDefault: up4cash.com/s/ replacement + captcha skippable host.
    let harness = CrawlHarness::new(PluginId::decrypter("MightyScriptAdLinkFlyDefault"));
    harness.expect(
        Method::Get,
        "https://up4cash.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt(
        "MightyScriptAdLinkFlyDefault",
        "https://up4cash.com/s/AbC123",
        &harness,
    )
    .await
    .expect("mighty default");
    assert_eq!(
        harness.recorded()[0].url.as_str(),
        "https://up4cash.com/AbC123"
    );
    assert_eq!(harness.links()[0].url, "https://final.test/file");

    // MightyScriptAdLinkFlyDefault: captcha skippable host proceeds despite gate.
    let harness = CrawlHarness::new(PluginId::decrypter("MightyScriptAdLinkFlyDefault"));
    harness.expect(
        Method::Get,
        "https://safelinku.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_type":"recaptcha","reCAPTCHA_site_key":"k"};</script>
            <a href="https://final.test/file" class="btn">Get Link</a>
            <p>padding padding padding padding padding padding padding padding</p></body></html>"#,
        ),
    );
    decrypt(
        "MightyScriptAdLinkFlyDefault",
        "https://safelinku.com/AbC123",
        &harness,
    )
    .await
    .expect("captcha skippable");
    assert_eq!(harness.links()[0].url, "https://final.test/file");

    // ShortEs captcha gate maps to typed Captcha reason.
    let harness = CrawlHarness::new(PluginId::decrypter("ShortEs"));
    harness.expect(
        Method::Get,
        "https://short.es/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_type":"recaptcha","reCAPTCHA_site_key":"k"};</script>
            <form action="https://short.es/go" method="POST"><input name="action" value="x"><input name="g-recaptcha-response" value=""></form></body></html>"#,
        ),
    );
    let err = decrypt("ShortEs", "https://short.es/AbC123", &harness)
        .await
        .expect_err("captcha gate");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::Captcha)
    );

    // ShortJamboInk + ShortpayOrg special referers.
    for (id, url, referer) in [
        (
            "ShortJamboInk",
            "https://short-jambo.ink/AbC123",
            "https://crizyman.online/",
        ),
        (
            "ShortpayOrg",
            "https://shortpay.org/AbC123",
            "https://finance.onetimemali.com/",
        ),
    ] {
        let harness = CrawlHarness::new(PluginId::decrypter(id));
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(
                r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
                <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
            ),
        );
        decrypt(id, url, &harness).await.expect("adlink final");
        assert_eq!(harness.links()[0].url, "https://final.test/file");
        assert_eq!(harness.recorded()[0].header("referer"), Some(referer));
    }
}

#[tokio::test]
async fn adlinkfly_hooks_cover_custom_subclass_flows() {
    // AdshortCo: pre-crawl form submit with continue and techgeek referer.
    let harness = CrawlHarness::new(PluginId::decrypter("AdshortCo"));
    harness.expect(
        Method::Get,
        "https://adshort.co/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://adshort.co/step" method="POST">
            <input name="submit" value="continue"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://adshort.co/step",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt("AdshortCo", "https://adshort.co/AbC123", &harness)
        .await
        .expect("adshort");
    let recorded = harness.recorded();
    assert_eq!(
        recorded[0].header("referer"),
        Some("https://techgeek.digital/")
    );
    assert_eq!(recorded[1].url.as_str(), "https://adshort.co/step");
    assert_eq!(harness.links()[0].url, "https://final.test/file");
    harness.assert_all_consumed();

    // AdshortCo rejects lowercase content ids before any request.
    let harness = CrawlHarness::new(PluginId::decrypter("AdshortCo"));
    let err = decrypt("AdshortCo", "https://adshort.co/rates123", &harness)
        .await
        .expect_err("lowercase id");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );
    assert!(harness.recorded().is_empty());

    // ClicksflyCom: form0 action rewritten from url field; no alias -> final link.
    let harness = CrawlHarness::new(PluginId::decrypter("ClicksflyCom"));
    harness.expect(
        Method::Get,
        "https://clicksfly.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://clicksfly.com/placeholder" method="POST">
            <input name="url" value="https%3A%2F%2Fclicksfly.com%2Fstep2"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://clicksfly.com/step2",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt("ClicksflyCom", "https://clicksfly.com/AbC123", &harness)
        .await
        .expect("clicksfly");
    let recorded = harness.recorded();
    assert_eq!(recorded[0].header("referer"), Some("https://howifx.com/"));
    assert_eq!(recorded[1].url.as_str(), "https://clicksfly.com/step2");
    assert_eq!(harness.links()[0].url, "https://final.test/file");
    harness.assert_all_consumed();

    // ClicksflyCom alias form -> typed Captcha.
    let harness = CrawlHarness::new(PluginId::decrypter("ClicksflyCom"));
    harness.expect(
        Method::Get,
        "https://clicksfly.com/AbC124",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://clicksfly.com/placeholder" method="POST">
            <input name="url" value="https%3A%2F%2Fclicksfly.com%2Fstep2"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://clicksfly.com/step2",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://clicksfly.com/alias" method="POST">
            <input name="alias" value="1"></form></body></html>"#,
        ),
    );
    let err = decrypt("ClicksflyCom", "https://clicksfly.com/AbC124", &harness)
        .await
        .expect_err("alias captcha");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::Captcha)
    );

    // UiiIo: /full base64 url decoded without HTTP.
    let target = "https://target.test/secret-file";
    let encoded = base64::engine::general_purpose::STANDARD.encode(target);
    let url = format!("https://uii.io/full?api=abc123&url={encoded}&type=1");
    let harness = CrawlHarness::new(PluginId::decrypter("UiiIo"));
    decrypt("UiiIo", &url, &harness).await.expect("uiiio");
    assert!(harness.recorded().is_empty());
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, target);

    // ShrinkeMe: content_url host rewrite + themezon landing redirect chain.
    let harness = CrawlHarness::new(PluginId::decrypter("ShrinkeMe"));
    harness.expect(
        Method::Get,
        "https://shrinkme.click/AbC123",
        FixtureResponse::ok()
            .text(r#"<html><body>getRandomLink()+"?link" padding padding padding padding padding padding padding padding padding padding</body></html>"#),
    );
    harness.expect(
        Method::Get,
        "https://themezon.net/link.php?link=AbC123",
        FixtureResponse::ok()
            .text(r#"<html><body><script>window.location.href="https://themezon.net/page?id=1";</script></body></html>"#),
    );
    harness.expect(
        Method::Get,
        "https://themezon.net/page?id=1",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://themezon.net/form" method="POST">
            <input name="newwpsafelink" value="AbC123"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://themezon.net/form",
        FixtureResponse::ok()
            .text(r#"<html><body><a href="https://themezon.net/AbC123">go</a></body></html>"#),
    );
    harness.expect(
        Method::Get,
        "https://themezon.net/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>var app_vars = {"captcha_shortlink":"no","captcha_type":""};</script>
            <a href="https://final.test/file" class="btn">Get Link</a></body></html>"#,
        ),
    );
    decrypt("ShrinkeMe", "https://shrinke.me/AbC123", &harness)
        .await
        .expect("shrinke");
    assert_eq!(
        harness.recorded()[0].url.as_str(),
        "https://shrinkme.click/AbC123"
    );
    assert_eq!(
        harness.recorded()[0].header("referer"),
        Some("https://themezon.net/")
    );
    assert_eq!(harness.links()[0].url, "https://final.test/file");
    harness.assert_all_consumed();

    // ShrtflyVip: custom JSON pre-crawl returns final URL.
    let harness = CrawlHarness::new(PluginId::decrypter("ShrtflyVip"));
    harness.expect(
        Method::Get,
        "https://shrtfly.com/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://shrtfly.com/alias" method="POST">
            <input name="alias" value="1"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://shrtfly.com/alias",
        FixtureResponse::ok().text(r#"{"data":{"final":"https://shrtfly-final.test/file"}}"#),
    );
    decrypt("ShrtflyVip", "https://shrtfly.com/AbC123", &harness)
        .await
        .expect("shrtfly");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://shrtfly-final.test/file");
    harness.assert_all_consumed();

    // ShrtflyVip error JSON -> FileNotFound.
    let harness = CrawlHarness::new(PluginId::decrypter("ShrtflyVip"));
    harness.expect(
        Method::Get,
        "https://shrtfly.com/AbC124",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://shrtfly.com/alias" method="POST">
            <input name="alias" value="1"></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://shrtfly.com/alias",
        FixtureResponse::ok().text(r#"{"error":"gone"}"#),
    );
    let err = decrypt("ShrtflyVip", "https://shrtfly.com/AbC124", &harness)
        .await
        .expect_err("shrtfly error");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );
}

#[tokio::test]
async fn pastebin_configurable_subclasses_extract_links_and_metadata() {
    // LnkAcbIm text extraction + error-page marker.
    let harness = CrawlHarness::new(PluginId::decrypter("LnkAcbIm"));
    harness.expect(
        Method::Get,
        "https://lnk.acb.im/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><div class="base-block">https://a.test/one<footer></body></html>"#,
        ),
    );
    decrypt("LnkAcbIm", "https://lnk.acb.im/AbC123", &harness)
        .await
        .expect("lnk");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://a.test/one");

    let harness = CrawlHarness::new(PluginId::decrypter("LnkAcbIm"));
    harness.expect(
        Method::Get,
        "https://lnk.acb.im/AbC123",
        FixtureResponse::ok().text(r#"<div class="error-page">gone</div>"#),
    );
    let err = decrypt("LnkAcbIm", "https://lnk.acb.im/AbC123", &harness)
        .await
        .expect_err("error page");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // TextupFr title/author metadata + link.
    let harness = CrawlHarness::new(PluginId::decrypter("TextupFr"));
    harness.expect(
        Method::Get,
        "https://textup.fr/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><div id="text" class="standard bbcode"><h1>PasteTitle</h1></div>
            <div id="page-inner">https://b.test/two<div id="dialog-edit"></div>
            Auteur : <em>Alice</em></body></html>"#,
        ),
    );
    decrypt("TextupFr", "https://textup.fr/AbC123", &harness)
        .await
        .expect("textup");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://b.test/two");
    assert_eq!(
        links[0]
            .properties
            .get("explicitPackageName")
            .and_then(|v| v.as_str()),
        Some("PasteTitle")
    );

    // Anotepad fallback text + title + official direct download link.
    let harness = CrawlHarness::new(PluginId::decrypter("AnotepadComCrawler"));
    harness.expect(
        Method::Get,
        "https://anotepad.com/notes/abc123",
        FixtureResponse::ok().text(
            r#"<html><body><span class="note_title">Note Title</span>
            <div class="plaintext">https://c.test/three</div>
            <a href="/note/download/abc123?format=Text">Download</a></body></html>"#,
        ),
    );
    decrypt(
        "AnotepadComCrawler",
        "https://anotepad.com/notes/abc123",
        &harness,
    )
    .await
    .expect("anotepad");
    let links = harness.links();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].url, "https://c.test/three");
    assert_eq!(
        links[1].url,
        "https://anotepad.com/note/download/abc123?format=Text"
    );
    assert_eq!(links[1].name, "Note Title.txt");
    assert_eq!(links[1].availability, rd_core::Availability::Online);
}

#[tokio::test]
async fn pastebin_hooks_cover_parse2_pastebin_password_and_pastehill_flows() {
    // Paste2: highlighted lines joined into plaintext links.
    let harness = CrawlHarness::new(PluginId::decrypter("Paste2OrgCrawler"));
    harness.expect(
        Method::Get,
        "https://paste2.org/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><div class="desc"><p>A description</p></div><ol class="highlight code"><li id='line-1'><div>https://one.test/a</div></li><li id='line-2'><div>https://two.test/b</div></li></div></li></ol></body></html>"#,
        ),
    );
    decrypt("Paste2OrgCrawler", "https://paste2.org/AbC123", &harness)
        .await
        .expect("paste2");
    let links = harness.links();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].url, "https://one.test/a");
    assert_eq!(links[1].url, "https://two.test/b");

    // PastebinCom: textarea + title/username metadata + report marker.
    let harness = CrawlHarness::new(PluginId::decrypter("PastebinComCrawler"));
    harness.expect(
        Method::Get,
        "https://pastebin.com/abc123",
        FixtureResponse::ok().text(
            r#"<html><body><h1>My Paste</h1><a href="/message/compose?to=alice">msg</a>
            <textarea>https://p.test/one</textarea><a href="/report/abc123">r</a></body></html>"#,
        ),
    );
    decrypt(
        "PastebinComCrawler",
        "https://pastebin.com/raw/abc123",
        &harness,
    )
    .await
    .expect("pastebin com");
    let recorded = harness.recorded();
    assert_eq!(recorded[0].url.as_str(), "https://pastebin.com/abc123");
    assert_eq!(harness.links()[0].url, "https://p.test/one");

    // PastebinCom: wrong path without report marker -> FileNotFound.
    let harness = CrawlHarness::new(PluginId::decrypter("PastebinComCrawler"));
    harness.expect(
        Method::Get,
        "https://pastebin.com/tools",
        FixtureResponse::ok().text("<html><body>no paste here</body></html>"),
    );
    let err = decrypt("PastebinComCrawler", "https://pastebin.com/tools", &harness)
        .await
        .expect_err("invalid paste");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );

    // PastebinCom: password form requires crawler password; retry reason without it.
    let harness = CrawlHarness::new(PluginId::decrypter("PastebinComCrawler"));
    harness.expect(
        Method::Get,
        "https://pastebin.com/pw123",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://pastebin.com/pw123" method="POST">
            <div class="postpasswordverificationform-password"></div>
            <input name="PostPasswordVerificationForm[password]" value=""></form></body></html>"#,
        ),
    );
    let err = decrypt("PastebinComCrawler", "https://pastebin.com/pw123", &harness)
        .await
        .expect_err("password needed");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
    );

    let harness = CrawlHarness::new(PluginId::decrypter("PastebinComCrawler"));
    harness.expect(
        Method::Get,
        "https://pastebin.com/pw123",
        FixtureResponse::ok().text(
            r#"<html><body><form action="https://pastebin.com/pw123" method="POST">
            <div class="postpasswordverificationform-password"></div>
            <input name="PostPasswordVerificationForm[password]" value=""></form></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://pastebin.com/pw123",
        FixtureResponse::ok().text(
            r#"<html><body><h1>Secret</h1><textarea>https://secret.test/x</textarea>
            <a href="/report/pw123">r</a></body></html>"#,
        ),
    );
    let mut link = CryptedLink::new("https://pastebin.com/pw123");
    link.properties.insert(
        "crawlPassword".to_string(),
        serde_json::Value::String("hunter2".to_string()),
    );
    decrypt_link("PastebinComCrawler", link, &harness)
        .await
        .expect("password paste");
    assert_eq!(harness.links()[0].url, "https://secret.test/x");
    let recorded = harness.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[1].method, Method::Post);
    let posted = recorded[1]
        .body
        .as_deref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("");
    assert!(
        posted.contains("hunter2"),
        "password not submitted: {posted}"
    );
}

#[tokio::test]
async fn pastehill_and_justpasteit_hooks_cover_metadata_and_captcha() {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode("https://pastehill-text.test/one");
    let harness = CrawlHarness::new(PluginId::decrypter("PastehillCom"));
    harness.expect(
        Method::Get,
        "https://pastehill.com/abc123",
        FixtureResponse::ok().text(
            r#"<html><head><meta name="csrf-token" content="tok">
            <meta property="twitter:title" content="Hill Title"></head>
            <body><a href="/u/bob">bob</a><a href="/download/abc123">dl</a></body></html>"#,
        ),
    );
    harness.expect(
        Method::Post,
        "https://pastehill.com/get-paste",
        FixtureResponse::ok().text(&format!(r#"{{"content":"{encoded}"}}"#)),
    );
    decrypt("PastehillCom", "https://pastehill.com/abc123", &harness)
        .await
        .expect("pastehill");
    let links = harness.links();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].url, "https://pastehill-text.test/one");
    assert_eq!(links[1].url, "https://pastehill.com/download/abc123");
    assert_eq!(links[1].name, "Hill Title.txt");

    // Pastehill password form without password -> Password reason.
    let harness = CrawlHarness::new(PluginId::decrypter("PastehillCom"));
    harness.expect(
        Method::Get,
        "https://pastehill.com/pw123",
        FixtureResponse::ok().text(
            r#"<html><head><meta name="csrf-token" content="tok"></head>
            <body><form id="unlock_form"></form></body></html>"#,
        ),
    );
    let err = decrypt("PastehillCom", "https://pastehill.com/pw123", &harness)
        .await
        .expect_err("password needed");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
    );

    // JustPasteIt: article content + title; captcha gate -> UnsupportedCaptcha.
    let harness = CrawlHarness::new(PluginId::decrypter("JustPasteIt"));
    harness.expect(
        Method::Get,
        "https://justpaste.it/AbC123",
        FixtureResponse::ok().text(
            r#"<html><body><script>window.barOptions = {"createdText":"2023-04-20T19:02:54+00:00"};</script>
            <h1 class="articleFirstTitle">Article Title</h1>
            <div id="articleContent">https://jp.test/file</div></body></html>"#,
        ),
    );
    decrypt("JustPasteIt", "https://justpaste.it/AbC123", &harness)
        .await
        .expect("justpaste");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://jp.test/file");
    assert_eq!(
        links[0]
            .properties
            .get("explicitPackageName")
            .and_then(|v| v.as_str()),
        Some("Article Title")
    );

    let harness = CrawlHarness::new(PluginId::decrypter("JustPasteIt"));
    harness.expect(
        Method::Get,
        "https://justpaste.it/Cap123",
        FixtureResponse::ok().text(
            r#"<html><body><script>window.barOptions = {"isCaptchaRequired":true};</script></body></html>"#,
        ),
    );
    let err = decrypt("JustPasteIt", "https://justpaste.it/Cap123", &harness)
        .await
        .expect_err("captcha gate");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::UnsupportedCaptcha)
    );

    // JustPasteIt: lowercase id without digits -> FileNotFound (no HTTP expected).
    let harness = CrawlHarness::new(PluginId::decrypter("JustPasteIt"));
    let err = decrypt("JustPasteIt", "https://justpaste.it/about", &harness)
        .await
        .expect_err("invalid id");
    assert_eq!(
        error_kind(err),
        PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
    );
    assert!(harness.recorded().is_empty());
}
