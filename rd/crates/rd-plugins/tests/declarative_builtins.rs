//! Offline matcher and fixture tests for embedded declarative decrypter built-ins.

#[path = "../src/declarative_builtins.rs"]
mod declarative_builtins;

use declarative_builtins::builtin_decrypters;
use rd_core::PluginId;
use rd_http::Method;
use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
use rd_plugin_api::{CryptedLink, DecrypterPlugin, PluginManifest, PluginRegistryBuilder};
use url::Url;

struct Case {
    class: &'static str,
    input_url: &'static str,
    near_miss: &'static str,
    method: Method,
    request_url: &'static str,
    status: u16,
    location: Option<&'static str>,
    body: &'static str,
    expected_url: &'static str,
    expected_body: Option<&'static str>,
}

fn redirect_case(
    class: &'static str,
    input_url: &'static str,
    near_miss: &'static str,
    request_url: &'static str,
    target: &'static str,
) -> Case {
    Case {
        class,
        input_url,
        near_miss,
        method: Method::Get,
        request_url,
        status: 302,
        location: Some(target),
        body: "",
        expected_url: target,
        expected_body: None,
    }
}

fn cases() -> Vec<Case> {
    vec![
        redirect_case(
            "TinyurlCom",
            "https://tinyurl.com/abc123",
            "https://tinyurl.com/",
            "https://tinyurl.com/abc123",
            "https://target.example.test/file.bin",
        ),
        redirect_case(
            "GoogleShortURL",
            "http://goo.gl/abc123",
            "https://goo.gl/",
            "https://goo.gl/abc123",
            "https://drive.example.test/file",
        ),
        redirect_case(
            "GoogleShortURL2",
            "https://share.google/AbC123",
            "https://share.google/",
            "https://share.google/AbC123",
            "https://example.test/share",
        ),
        redirect_case(
            "TumblrComShorturls",
            "http://tmblr.co/ZxYz12",
            "https://tmblr.co/",
            "https://tmblr.co/ZxYz12",
            "https://blog.example.test/post/1",
        ),
        redirect_case(
            "FacebookVideoShortURLs",
            "http://fb.watch/abc_D-1/",
            "https://fb.watch/",
            "https://fb.watch/abc_D-1/",
            "https://www.facebook.com/watch/?v=123",
        ),
        redirect_case(
            "ArdMediathekRedirector",
            "http://www.ard.de/abc",
            "https://ard.de/abc",
            "https://www.ard.de/abc",
            "https://www.ardmediathek.de/video/x",
        ),
        redirect_case(
            "GigafileNuShorturlCrawler",
            "http://xgf.nu/AbC123",
            "https://xgf.nu/",
            "https://xgf.nu/AbC123",
            "https://gigafile.nu/abc",
        ),
        Case {
            class: "StayonlinePro",
            input_url: "https://stayonline.pro/l/abc123",
            near_miss: "https://stayonline.pro/x/abc123",
            method: Method::Post,
            request_url: "https://stayonline.pro/ajax/linkView.php",
            status: 200,
            location: None,
            body: r#"{"status":"ok","value":"https://cdn.stayonline.example/file.zip"}"#,
            expected_url: "https://cdn.stayonline.example/file.zip",
            expected_body: Some("id=abc123&ref="),
        },
        Case {
            class: "TopDocumentaryFilmsCom",
            input_url: "https://topdocumentaryfilms.com/demo-doc/",
            near_miss: "https://topdocumentaryfilms.com/tag",
            method: Method::Get,
            request_url: "https://topdocumentaryfilms.com/demo-doc/",
            status: 200,
            location: None,
            body: r#"<html><body><meta itemprop="embedUrl" content="https://player.example.test/embed/42?x=1&amp;y=2"></body></html>"#,
            expected_url: "https://player.example.test/embed/42?x=1&y=2",
            expected_body: None,
        },
        redirect_case(
            "ClickaCc",
            "https://clicka.cc/abc123",
            "https://clicka.cc/",
            "https://clicka.cc/abc123",
            "https://target.example.test/clicka",
        ),
        redirect_case(
            "DwnldNet",
            "http://dwnld.net/abcdef12",
            "https://dwnld.net/xyz",
            "https://dwnld.net/abcdef12",
            "https://target.example.test/dwnld",
        ),
        redirect_case(
            "MicrosoftComShorturlCrawler",
            "http://go.microsoft.com/fwlink/?linkid=12345",
            "https://go.microsoft.com/fwlink/?linkid=abc",
            "https://go.microsoft.com/fwlink/?linkid=12345",
            "https://download.example.test/setup.exe",
        ),
        redirect_case(
            "TeraboxUrlShortener",
            "http://terabox.fun/sl/AbCd1234",
            "https://terabox.fun/sl/short",
            "https://terabox.fun/sl/AbCd1234",
            "https://terabox.example/s/1",
        ),
        redirect_case(
            "ZDFMediathekShorturlsKurzZdf",
            "http://kurz.zdf.de/Rxpnz/",
            "https://kurz.zdf.de/",
            "https://kurz.zdf.de/Rxpnz/",
            "https://www.zdf.de/dokumentation/foo",
        ),
        redirect_case(
            "ZDFMediathekShorturlsMaithinkx",
            "http://maithinkx.de/folge13",
            "https://maithinkx.de/",
            "https://maithinkx.de/folge13",
            "https://www.zdf.de/show/maithinkx",
        ),
        redirect_case(
            "PinterestComShorturl",
            "https://pin.it/abc123",
            "https://pin.it/ABC",
            "https://pin.it/abc123",
            "https://www.pinterest.com/pin/123456/",
        ),
        redirect_case(
            "DeviantartShortlinks",
            "https://fav.me/dabc123",
            "https://fav.me/",
            "https://fav.me/dabc123",
            "https://www.deviantart.com/x/art/y",
        ),
        redirect_case(
            "NfileCc",
            "http://nfile.cc/AbC123",
            "https://nfile.cc/",
            "https://nfile.cc/AbC123",
            "https://cdn.nfile.example/file.zip",
        ),
    ]
}

fn manifest_for<'a>(
    plugins: &'a [(PluginManifest, std::sync::Arc<dyn DecrypterPlugin>)],
    id: &str,
) -> &'a PluginManifest {
    plugins
        .iter()
        .find(|(manifest, _)| manifest.id == id)
        .map(|(manifest, _)| manifest)
        .unwrap_or_else(|| panic!("missing builtin manifest {id}"))
}

#[test]
fn embedded_declarative_manifests_validate_with_legacy_ids() {
    let plugins = builtin_decrypters();
    assert_eq!(plugins.len(), cases().len());
    let mut builder = PluginRegistryBuilder::new();
    for (manifest, plugin) in &plugins {
        let validated = assert_manifest_valid(manifest);
        assert_eq!(manifest.id, format!("decrypter:{}", manifest.name));
        assert!(validated.url_patterns.len() <= 32);
        builder = builder
            .add_decrypter(manifest.clone(), plugin.clone())
            .expect("register builtin");
    }
    let registry = builder.build();
    assert!(registry.diagnostics().is_empty());
    for case in cases() {
        let id = format!("decrypter:{}", case.class);
        assert!(registry
            .decrypter_by_id(&PluginId::decrypter(case.class))
            .is_some());
        let manifest = manifest_for(&plugins, &id);
        let validated = assert_manifest_valid(manifest);
        let url = Url::parse(case.input_url).expect("valid url");
        assert!(
            validated.matches_url(&url),
            "{} should match {}",
            case.class,
            case.input_url
        );
        let near_miss = Url::parse(case.near_miss).expect("valid near miss url");
        assert!(
            !validated.matches_url(&near_miss),
            "{} should not match {}",
            case.class,
            case.near_miss
        );
        let chain = registry.decrypter_chain(&url);
        assert_eq!(chain.len(), 1, "{} chain", case.class);
        assert_eq!(chain[0].id().to_string(), id);
        assert!(
            registry.decrypter_chain(&near_miss).is_empty(),
            "{} near miss chain",
            case.class
        );
    }
}

#[tokio::test]
async fn embedded_declarative_decrypters_run_fixture_flows() {
    let plugins = builtin_decrypters();
    for case in cases() {
        let id = format!("decrypter:{}", case.class);
        let (_, plugin) = plugins
            .iter()
            .find(|(manifest, _)| manifest.id == id)
            .unwrap_or_else(|| panic!("missing builtin plugin {id}"));
        let harness = CrawlHarness::new(plugin.id().clone());
        let mut response = FixtureResponse::new(case.status);
        if let Some(location) = case.location {
            response = response.location(location);
        }
        if !case.body.is_empty() {
            response = response.text(case.body);
        }
        harness.expect(case.method.clone(), case.request_url, response);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(case.input_url), &mut cx)
            .await
            .unwrap_or_else(|err| panic!("{} decrypt failed: {err}", case.class));
        let links = harness.links();
        assert_eq!(links.len(), 1, "{} emitted link count", case.class);
        assert_eq!(
            links[0].url, case.expected_url,
            "{} emitted url",
            case.class
        );
        assert_eq!(
            links[0].plugin_id.to_string(),
            id,
            "{} emitted plugin",
            case.class
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1, "{} request count", case.class);
        assert_eq!(
            recorded[0].method.as_str(),
            case.method.as_str(),
            "{} method",
            case.class
        );
        assert_eq!(
            recorded[0].url.as_str(),
            case.request_url,
            "{} request url",
            case.class
        );
        if let Some(expected_body) = case.expected_body {
            assert_eq!(
                recorded[0].body.as_deref(),
                Some(expected_body.as_bytes()),
                "{} request body",
                case.class
            );
        }
        harness.assert_all_consumed();
    }
}
