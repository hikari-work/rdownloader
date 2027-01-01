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
    method: Option<Method>,
    request_url: Option<&'static str>,
    status: u16,
    location: Option<&'static str>,
    body: &'static str,
    follow_up_url: Option<&'static str>,
    expected_url: &'static str,
    expected_body: Option<&'static str>,
    expected_filename: Option<&'static str>,
    expected_properties: &'static [(&'static str, &'static str)],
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
        method: Some(Method::Get),
        request_url: Some(request_url),
        status: 302,
        location: Some(target),
        body: "",
        follow_up_url: None,
        expected_url: target,
        expected_body: None,
        expected_filename: None,
        expected_properties: &[],
    }
}

fn request_case(
    class: &'static str,
    input_url: &'static str,
    near_miss: &'static str,
    request_url: &'static str,
    status: u16,
    body: &'static str,
    expected_url: &'static str,
) -> Case {
    Case {
        class,
        input_url,
        near_miss,
        method: Some(Method::Get),
        request_url: Some(request_url),
        status,
        location: None,
        body,
        follow_up_url: None,
        expected_url,
        expected_body: None,
        expected_filename: None,
        expected_properties: &[],
    }
}

fn no_request_case(
    class: &'static str,
    input_url: &'static str,
    near_miss: &'static str,
    expected_url: &'static str,
) -> Case {
    Case {
        class,
        input_url,
        near_miss,
        method: None,
        request_url: None,
        status: 0,
        location: None,
        body: "",
        follow_up_url: None,
        expected_url,
        expected_body: None,
        expected_filename: None,
        expected_properties: &[],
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
            method: Some(Method::Post),
            request_url: Some("https://stayonline.pro/ajax/linkView.php"),
            status: 200,
            location: None,
            body: r#"{"status":"ok","value":"https://cdn.stayonline.example/file.zip"}"#,
            follow_up_url: None,
            expected_url: "https://cdn.stayonline.example/file.zip",
            expected_body: Some("id=abc123&ref="),
            expected_filename: None,
            expected_properties: &[],
        },
        Case {
            class: "TopDocumentaryFilmsCom",
            input_url: "https://topdocumentaryfilms.com/demo-doc/",
            near_miss: "https://topdocumentaryfilms.com/tag",
            method: Some(Method::Get),
            request_url: Some("https://topdocumentaryfilms.com/demo-doc/"),
            status: 200,
            location: None,
            body: r#"<html><body><meta itemprop="embedUrl" content="https://player.example.test/embed/42?x=1&amp;y=2"></body></html>"#,
            follow_up_url: None,
            expected_url: "https://player.example.test/embed/42?x=1&y=2",
            expected_body: None,
            expected_filename: None,
            expected_properties: &[],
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
        redirect_case(
            "TinyCc",
            "https://tiny.cc/abc123",
            "https://tiny.cc/",
            "https://tiny.cc/abc123",
            "https://target.example.test/tinycc",
        ),
        redirect_case(
            "Sex3ComCrawler",
            "http://www.sex3.com/go?vx=AbC123",
            "https://www.sex3.com/go?vx=",
            "https://www.sex3.com/go?vx=AbC123",
            "https://cdn.example.test/v.mp4",
        ),
        redirect_case(
            "XhamsterShorturls",
            "http://xh.video/x/AbC123",
            "https://xh.video/xy/AbC123",
            "https://xh.video/x/AbC123",
            "https://www.xhamster.example/videos/1",
        ),
        Case {
            class: "SwrMediathekDeDecrypter",
            input_url: "https://www.swrmediathek.de/player.htm?show=abc123-456",
            near_miss: "https://www.swrmediathek.de/player.htm?show=XYZ",
            method: Some(Method::Get),
            request_url: Some("https://www.swrmediathek.de/player.htm?show=abc123-456"),
            status: 302,
            location: Some("https://www.ardmediathek.de/video/demo"),
            body: "",
            follow_up_url: Some("https://www.ardmediathek.de/video/demo"),
            expected_url: "https://www.ardmediathek.de/video/demo",
            expected_body: None,
            expected_filename: None,
            expected_properties: &[],
        },
        request_case(
            "ClictuneCom",
            "https://clictune.com/abc123",
            "https://clictune.com/",
            "https://clictune.com/abc123",
            200,
            r#"<a href="/redirect/?url=https://cdn.example.test/embed/42.html">go</a>"#,
            "https://cdn.example.test/embed/42.html",
        ),
        request_case(
            "LinkinporkCom",
            "https://linkinpork.com/?s=abc123",
            "https://linkinpork.com/?t=abc123",
            "https://linkinpork.com/?s=abc123",
            200,
            r#"<a class="dwnl-btn" href="https://cdn.example.test/file.zip">Download</a>"#,
            "https://cdn.example.test/file.zip",
        ),
        request_case(
            "VideofloppyCom",
            "https://videofloppy.com/Video/abc-123",
            "https://videofloppy.com/Video/xyz",
            "https://videofloppy.com/Video/abc-123",
            200,
            r#"<iframe src="https://player.example.test/e//abc123"></iframe>"#,
            "https://player.example.test/e/abc123",
        ),
        Case {
            class: "GirlswithmuscleCom",
            input_url: "https://girlswithmuscle.com/12345",
            near_miss: "https://girlswithmuscle.com/abc",
            method: Some(Method::Get),
            request_url: Some("https://girlswithmuscle.com/12345/"),
            status: 200,
            location: None,
            body: r#"<html><head><title>Demo &amp; Title</title></head><body><a href="https://cdn.example.test/img/123.jpg">Link to full-size</a></body></html>"#,
            follow_up_url: None,
            expected_url: "https://cdn.example.test/img/123.jpg",
            expected_body: None,
            expected_filename: Some("12345 Demo & Title.jpg"),
            expected_properties: &[],
        },
        request_case(
            "PrntSc",
            "https://prnt.sc/abc123",
            "https://prnt.sc/gallery",
            "https://prnt.sc/abc123",
            200,
            r#"<meta name="twitter:image:src" content="https://i.imgur.example/abc.png">"#,
            "https://i.imgur.example/abc.png",
        ),
        no_request_case(
            "ReddxxxCom",
            "https://www.reddxxx.com/r/test/comments/1",
            "https://reddxxx.com/",
            "https://www.reddit.com/r/test/comments/1",
        ),
        no_request_case(
            "SexComShortsCrawler",
            "https://shorts.sex.com/stellasedona/video/oceans-are-cool",
            "https://shorts.sex.com/stellasedona/clip/oceans-are-cool",
            "https://www.sex.com/en/shorts/stellasedona/video/oceans-are-cool",
        ),
        Case {
            expected_filename: Some("demo-video.mp4"),
            ..no_request_case(
                "LezlezlezCom",
                "https://www.lezlezlez.com/mediaswf.php?type=vid&name=demo-video.flv",
                "https://www.lezlezlez.com/mediaswf.php?type=vid&name=demo-video.mp4",
                "https://www.lezlezlez.com/vidz/demo-video.mp4",
            )
        },
        no_request_case(
            "VimeoComDecrypterPlay",
            "https://player.vimeo.com/play/12345?s=67890_1_abc123",
            "https://player.vimeo.com/play/12345?s=abc",
            "https://vimeo.com/67890",
        ),
        no_request_case(
            "LinkboxToCrawlerShorturls",
            "https://www.lbx.to/f/AbC123",
            "https://lbx.to/x/AbC123",
            "https://www.linkbox.to/a/f/AbC123",
        ),
        no_request_case(
            "HooktubeCom",
            "https://www.hooktube.com/watch?v=dQw4w9WgXcQ",
            "https://hooktube.com/",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        ),
        no_request_case(
            "Invidious",
            "https://yewtu.be/watch?v=dQw4w9WgXcQ",
            "https://yewtu.be/embed/dQw4w9WgXcQ",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        ),
        Case {
            expected_filename: Some("Demo & Test.mp4"),
            expected_properties: &[
                ("PROPERTY_CUSTOM_HOST", "muenchen.tv"),
                ("requestType", "HEAD"),
            ],
            ..request_case(
                "GermanTVChannelMediathek",
                "https://muenchen.tv/mediathek/video/demo-sendung-01-02-2027",
                "https://muenchen.tv/mediathek/other/abc",
                "https://muenchen.tv/mediathek/video/demo-sendung-01-02-2027",
                200,
                r#"<html><head><script type="application/ld+json">{"contentUrl":"https://cdn.example.test/video.mp4","name":" Demo &amp; Test "}</script></head></html>"#,
                "https://cdn.example.test/video.mp4",
            )
        },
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
        if let (Some(method), Some(request_url)) = (case.method.clone(), case.request_url) {
            let mut response = FixtureResponse::new(case.status);
            if let Some(location) = case.location {
                response = response.location(location);
            }
            if !case.body.is_empty() {
                response = response.text(case.body);
            }
            harness.expect(method, request_url, response);
            if let Some(follow_up_url) = case.follow_up_url {
                harness.expect(
                    Method::Get,
                    follow_up_url,
                    FixtureResponse::new(200).text("<html>ok</html>"),
                );
            }
        }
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
        if let Some(expected_filename) = case.expected_filename {
            assert_eq!(
                links[0].name, expected_filename,
                "{} emitted filename",
                case.class
            );
        }
        for (key, value) in case.expected_properties {
            assert_eq!(
                links[0].properties.get(*key).and_then(|v| v.as_str()),
                Some(*value),
                "{} property {key}",
                case.class
            );
        }
        assert_eq!(
            links[0].plugin_id.to_string(),
            id,
            "{} emitted plugin",
            case.class
        );
        let mut expected_requests: Vec<(Method, &str)> = Vec::new();
        if let (Some(method), Some(request_url)) = (case.method.clone(), case.request_url) {
            expected_requests.push((method, request_url));
            if let Some(follow_up_url) = case.follow_up_url {
                expected_requests.push((Method::Get, follow_up_url));
            }
        }
        let recorded = harness.recorded();
        assert_eq!(
            recorded.len(),
            expected_requests.len(),
            "{} request count",
            case.class
        );
        for (index, (method, url)) in expected_requests.iter().enumerate() {
            assert_eq!(
                recorded[index].method.as_str(),
                method.as_str(),
                "{} request {index} method",
                case.class
            );
            assert_eq!(
                recorded[index].url.as_str(),
                *url,
                "{} request {index} url",
                case.class
            );
        }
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
