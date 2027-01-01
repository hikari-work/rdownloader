mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use common::{decrypter_manifest, host_manifest, write_plugin};
use rd_core::{Availability, DownloadLink, FixedClock, LinkId, PackageId, PluginId};
use rd_http::BrowserProfile;
use rd_plugin_api::testkit::{FixtureResponse, MockHttp, MockPluginContext, TEST_EPOCH_MS};
use rd_plugin_api::{
    CrawlContext, CryptedLink, MemoryPluginConfigStore, PluginEnvironment, PluginErrorKind,
    PluginFeatures,
};
use rd_plugin_decl::{
    DeclError, DslEngine, DslLimits, DslProgram, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
};
use serde_json::json;

const HOSTER_DSL: &str = r#"{
  "schema_version": 1,
  "steps": [
    {
      "op": "request",
      "method": "POST",
      "url": "https://example.com/login",
      "headers": { "Accept": "text/html" },
      "body": "user=${config.username}&pass=${config.password}"
    },
    {
      "op": "extract_regex",
      "pattern": "<input name=\"id\" value=\"([^\"]+)\"",
      "group": 1,
      "field": "id"
    },
    {
      "op": "extract_regex",
      "pattern": "<span class=\"name\">([^<]+)</span> <span class=\"size\">([0-9]+)</span>",
      "group": 1,
      "field": "meta"
    },
    { "op": "request", "url": "https://example.com/download/${id}" },
    { "op": "extract_regex", "pattern": "href=\"([^\"]+)\"", "group": 1, "field": "direct" },
    {
      "op": "regex_replace",
      "source": "${direct}",
      "pattern": "&amp;",
      "replacement": "&",
      "field": "final_url"
    },
    { "op": "set_property", "name": "file_id", "value": "${id}" }
  ],
  "output": {
    "url": "${final_url}",
    "filename": "${meta}",
    "size": "${meta:2}",
    "headers": { "Referer": "https://example.com/download/${id}" },
    "availability": "online"
  }
}"#;

const LOGIN_HTML: &str = r#"<html><body>
<input name="id" value="abc123">
<span class="name">report.bin</span> <span class="size">12345</span>
</body></html>"#;

const DOWNLOAD_PAGE_HTML: &str =
    r#"<a href="https://cdn.example.com/files/report.bin?token=a&amp;id=abc123">download</a>"#;

fn host_plugin_fixtures(mock: &MockPluginContext) {
    mock.expect(
        "POST",
        "https://example.com/login",
        FixtureResponse::ok().text(LOGIN_HTML),
    );
    mock.expect(
        "GET",
        "https://example.com/download/abc123",
        FixtureResponse::ok().text(DOWNLOAD_PAGE_HTML),
    );
}

#[tokio::test]
async fn declarative_hoster_flow_checks_and_resolves_direct_url() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = write_plugin(
        temp.path(),
        "hoster%3Aexample.com",
        &host_manifest("hoster:example.com", &["example.com"]),
        HOSTER_DSL,
    );
    let loaded = Arc::new(rd_plugin_decl::DeclarativePlugin::load(&dir).expect("load"));
    let host = loaded.host_plugin().expect("host plugin");
    assert_eq!(host.features(), PluginFeatures::empty());

    let mock = MockPluginContext::new(PluginId::hoster("example.com"))
        .env(PluginEnvironment::Download)
        .with_config_value("username", json!("alice"))
        .with_config_value("password", json!("s3cret"));
    host_plugin_fixtures(&mock);
    host_plugin_fixtures(&mock);
    let cx = mock.context();

    let mut link = DownloadLink::new(
        LinkId(1),
        PackageId(1),
        "https://example.com/f/abc123",
        PluginId::hoster("example.com"),
        TEST_EPOCH_MS,
    );

    let availability = host
        .check_link(&mut link, None, &cx)
        .await
        .expect("check_link");
    assert_eq!(availability, Availability::Online);
    assert_eq!(link.name, "report.bin");
    assert_eq!(link.size, Some(12345));

    let spec = host.handle_free(&mut link, &cx).await.expect("handle_free");
    assert_eq!(
        spec.url,
        "https://cdn.example.com/files/report.bin?token=a&id=abc123"
    );
    assert_eq!(spec.filename.as_deref(), Some("report.bin"));
    assert_eq!(spec.size, Some(12345));
    assert_eq!(
        spec.headers,
        vec![(
            "Referer".to_string(),
            "https://example.com/download/abc123".to_string()
        )]
    );
    assert_eq!(link.availability, Availability::Online);

    let recorded = mock.mock_http().recorded();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].method.as_str(), "POST");
    assert_eq!(
        recorded[0].body.as_deref(),
        Some(&b"user=alice&pass=s3cret"[..])
    );
    assert_eq!(recorded[0].header("accept"), Some("text/html"));
    assert_eq!(
        recorded[1].url.as_str(),
        "https://example.com/download/abc123"
    );
    mock.mock_http().assert_all_consumed();
}

#[tokio::test]
async fn declarative_hoster_maps_offline_availability_and_properties() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dsl = r#"{
      "steps": [
        { "op": "request", "url": "https://offline.example/f/${url}" },
        { "op": "extract_regex", "pattern": "status: ([a-z]+)", "group": 1, "field": "state" },
        { "op": "set_property", "name": "state", "value": "${state:1}" }
      ],
      "output": { "availability": "${state}" }
    }"#;
    let dir = write_plugin(
        temp.path(),
        "hoster%3Aoffline.example",
        &host_manifest("hoster:offline.example", &["offline.example"]),
        dsl,
    );
    let loaded = Arc::new(rd_plugin_decl::DeclarativePlugin::load(&dir).expect("load"));
    let host = loaded.host_plugin().expect("host plugin");

    let mock = MockPluginContext::new(PluginId::hoster("offline.example"))
        .env(PluginEnvironment::Download);
    mock.always(
        "GET",
        "https://offline.example/f/*",
        FixtureResponse::ok().text("status: offline"),
    );
    let cx = mock.context();
    let mut link = DownloadLink::new(
        LinkId(1),
        PackageId(1),
        "https://offline.example/f/x",
        PluginId::hoster("offline.example"),
        TEST_EPOCH_MS,
    );
    let availability = host.check_link(&mut link, None, &cx).await.expect("check");
    assert_eq!(availability, Availability::Offline);
    assert_eq!(link.availability, Availability::Offline);
    let err = host.handle_free(&mut link, &cx).await.expect_err("offline");
    assert_eq!(err.kind, PluginErrorKind::Offline);
}

#[tokio::test]
async fn declarative_decrypter_distributes_crawled_link() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dsl = r#"{
      "steps": [
        { "op": "request", "url": "${url}" },
        { "op": "extract_regex", "pattern": "data-href=\"([^\"]+)\"", "group": 1, "field": "target" },
        { "op": "set_property", "name": "from_folder", "value": "${name}" }
      ],
      "output": { "url": "${target}", "filename": "video.mp4" }
    }"#;
    let dir = write_plugin(
        temp.path(),
        "decrypter%3AExampleFolder",
        &decrypter_manifest(
            "decrypter:ExampleFolder",
            "1.0.0",
            &["https://folder\\.example\\.test/f/(\\d+)"],
        ),
        dsl,
    );
    let loaded = Arc::new(rd_plugin_decl::DeclarativePlugin::load(&dir).expect("load"));
    assert_eq!(loaded.kind(), rd_plugin_api::PluginKind::Decrypter);
    let decrypter = loaded.decrypter_plugin().expect("decrypter plugin");

    let http = MockHttp::new();
    http.expect(
        "GET",
        "https://folder.example.test/f/42",
        FixtureResponse::ok().text(r#"<div data-href="https://cdn.example.test/v.mp4"></div>"#),
    );
    let collected: Arc<Mutex<Vec<rd_core::CrawledLink>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_target = Arc::clone(&collected);
    let plugin_id = PluginId::decrypter("ExampleFolder");
    let mut cx = CrawlContext::new(
        plugin_id,
        http.client(),
        BrowserProfile::default(),
        Arc::new(MemoryPluginConfigStore::new()),
        FixedClock::shared(TEST_EPOCH_MS),
    )
    .with_sink(move |links| {
        sink_target.lock().expect("sink lock").extend(links);
    });
    let input = CryptedLink {
        name: Some("album".to_string()),
        ..CryptedLink::new("https://folder.example.test/f/42")
    };
    decrypter.decrypt(input, &mut cx).await.expect("decrypt");
    http.assert_all_consumed();
    let links = collected.lock().expect("collected lock");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://cdn.example.test/v.mp4");
    assert_eq!(links[0].name, "video.mp4");
    assert_eq!(
        links[0].properties.get("from_folder"),
        Some(&json!("album"))
    );
}

#[tokio::test]
async fn dsl_extract_json_and_form_submit_flow() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dsl = r#"{
      "steps": [
        { "op": "request", "url": "https://api.example.test/data" },
        { "op": "extract_json", "pointer": "/file/id", "field": "id" },
        { "op": "extract_json", "pointer": "/file/name", "field": "name" },
        { "op": "extract_json", "pointer": "/file/size", "field": "size" },
        { "op": "request", "url": "https://api.example.test/download/${id}" },
        {
          "op": "form_submit",
          "action": "/real/${id}",
          "fields": { "extra": "v" }
        },
        { "op": "extract_regex", "pattern": "href=\"([^\"]+)\"", "group": 1, "field": "media" }
      ],
      "output": {
        "url": "${media}",
        "filename": "${name}",
        "size": "${size}",
        "availability": "online"
      }
    }"#;
    let dir = write_plugin(
        temp.path(),
        "hoster%3Aapi.example.test",
        &host_manifest("hoster:api.example.test", &["api.example.test"]),
        dsl,
    );
    let loaded = Arc::new(rd_plugin_decl::DeclarativePlugin::load(&dir).expect("load"));
    let host = loaded.host_plugin().expect("host plugin");

    let mock = MockPluginContext::new(PluginId::hoster("api.example.test"))
        .env(PluginEnvironment::Download);
    mock.expect(
        "GET",
        "https://api.example.test/data",
        FixtureResponse::ok().text(r#"{"file":{"id":77,"name":"clip.bin","size":99}}"#),
    );
    mock.expect(
        "GET",
        "https://api.example.test/download/77",
        FixtureResponse::ok().text(
            r#"<form action="/real/77" method="post"><input type="hidden" name="t" value="tok"></form>"#,
        ),
    );
    mock.expect(
        "POST",
        "https://api.example.test/real/77",
        FixtureResponse::ok().text(r#"<a href="stream/index.m3u8">play</a>"#),
    );
    let cx = mock.context();
    let mut link = DownloadLink::new(
        LinkId(1),
        PackageId(1),
        "https://api.example.test/f/77",
        PluginId::hoster("api.example.test"),
        TEST_EPOCH_MS,
    );
    let spec = host.handle_free(&mut link, &cx).await.expect("handle");
    assert_eq!(spec.url, "https://api.example.test/real/stream/index.m3u8");
    assert_eq!(spec.filename.as_deref(), Some("clip.bin"));
    assert_eq!(spec.size, Some(99));

    let recorded = mock.mock_http().recorded();
    assert_eq!(recorded.len(), 3);
    let form_post = &recorded[2];
    assert_eq!(form_post.method.as_str(), "POST");
    assert_eq!(form_post.body.as_deref(), Some(&b"t=tok&extra=v"[..]));
    assert_eq!(
        form_post.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    mock.mock_http().assert_all_consumed();
}

#[tokio::test]
async fn dsl_follow_redirect_step_returns_final_page() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dsl = r#"{
      "steps": [
        { "op": "request", "url": "https://short.example.test/start", "follow_redirects": false },
        { "op": "follow_redirect", "max_hops": 5 },
        { "op": "extract_regex", "pattern": "<div id=\"file\">([^<]+)</div>", "group": 1, "field": "file" }
      ],
      "output": { "url": "${file}", "availability": "online" }
    }"#;
    let dir = write_plugin(
        temp.path(),
        "hoster%3Ashort.example.test",
        &host_manifest("hoster:short.example.test", &["short.example.test"]),
        dsl,
    );
    let loaded = Arc::new(rd_plugin_decl::DeclarativePlugin::load(&dir).expect("load"));
    let host = loaded.host_plugin().expect("host plugin");
    let mock = MockPluginContext::new(PluginId::hoster("short.example.test"))
        .env(PluginEnvironment::Download);
    mock.expect(
        "GET",
        "https://short.example.test/start",
        FixtureResponse::new(302).location("/hop"),
    );
    mock.expect(
        "GET",
        "https://short.example.test/hop",
        FixtureResponse::new(301).location("https://final.example.test/landing"),
    );
    mock.expect(
        "GET",
        "https://final.example.test/landing",
        FixtureResponse::ok().text(r#"<div id="file">https://cdn.example.test/v.mp4</div>"#),
    );
    let cx = mock.context();
    let mut link = DownloadLink::new(
        LinkId(1),
        PackageId(1),
        "https://short.example.test/f/abc",
        PluginId::hoster("short.example.test"),
        TEST_EPOCH_MS,
    );
    let spec = host.handle_free(&mut link, &cx).await.expect("handle");
    assert_eq!(spec.url, "https://cdn.example.test/v.mp4");
    assert_eq!(mock.mock_http().request_count(), 3);
    assert_eq!(
        mock.mock_http().recorded()[2].url.as_str(),
        "https://final.example.test/landing"
    );
    mock.mock_http().assert_all_consumed();
}

#[tokio::test]
async fn dsl_enforces_response_cap_and_reports_pattern_failures() {
    let program = DslProgram::parse_json(
        r#"{
          "steps": [ { "op": "request", "url": "https://big.example.test/page" } ],
          "output": { "url": "https://big.example.test/file" }
        }"#,
    )
    .expect("program");
    let mock = MockPluginContext::new(PluginId::hoster("big.example.test"));
    mock.expect(
        "GET",
        "https://big.example.test/page",
        FixtureResponse::ok().text(&"x".repeat(64)),
    );
    let cx = mock.context();
    let mut profile = BrowserProfile::default();
    let vars = BTreeMap::new();
    let limits = DslLimits {
        max_response_bytes: 16,
        ..DslLimits::default()
    };
    let err = DslEngine::execute_with_limits(&program, &cx, &mut profile, &vars, &limits)
        .await
        .expect_err("cap exceeded");
    assert_eq!(err, DeclError::ResponseTooLarge(16));

    let failing = DslProgram::parse_json(
        r#"{
          "steps": [ { "op": "extract_regex", "pattern": "hello", "field": "greeting" } ],
          "output": { "url": "${greeting}" }
        }"#,
    )
    .expect("program");
    let err = DslEngine::execute(&failing, &cx, &mut profile, &vars)
        .await
        .expect_err("pattern missing");
    assert!(matches!(err, DeclError::PatternNotFound(_)));
}

#[test]
fn dsl_limits_clamp_timeout() {
    let limits = DslLimits::default();
    assert_eq!(limits.clamp_timeout_ms(None), DEFAULT_TIMEOUT_MS);
    assert_eq!(limits.clamp_timeout_ms(Some(0)), MIN_TIMEOUT_MS);
    assert_eq!(limits.clamp_timeout_ms(Some(999_999)), MAX_TIMEOUT_MS);
    assert_eq!(limits.clamp_timeout_ms(Some(5_000)), 5_000);
}

#[tokio::test]
async fn dsl_reports_missing_variable_capture_and_json_pointer() {
    let mock = MockPluginContext::new(PluginId::hoster("err.example.test"));
    mock.always(
        "GET",
        "https://err.example.test/page",
        FixtureResponse::ok().text("<b>id=5</b>"),
    );
    mock.always(
        "GET",
        "https://err.example.test/json",
        FixtureResponse::ok().text(r#"{"a":{"b":1}}"#),
    );
    let cx = mock.context();
    let mut profile = BrowserProfile::default();
    let vars = BTreeMap::new();

    let missing_var =
        DslProgram::parse_json(r#"{"steps":[{"op":"set_property","name":"x","value":"${nope}"}]}"#)
            .expect("valid program");
    assert_eq!(
        DslEngine::execute(&missing_var, &cx, &mut profile, &vars)
            .await
            .expect_err("unknown var"),
        DeclError::UnknownVariable("nope".to_string())
    );

    let missing_capture = DslProgram::parse_json(
        r#"{
          "steps": [
            {"op":"request","url":"https://err.example.test/page"},
            {"op":"extract_regex","pattern":"id=([0-9]+)","group":0,"field":"full"},
            {"op":"extract_regex","pattern":"id=([0-9]+)","group":3,"field":"bad"}
          ]
        }"#,
    )
    .expect("valid program");
    let err = DslEngine::execute(&missing_capture, &cx, &mut profile, &vars)
        .await
        .expect_err("missing capture");
    assert!(matches!(err, DeclError::MissingCapture { group: 3, .. }));

    let missing_pointer = DslProgram::parse_json(
        r#"{
          "steps": [
            {"op":"request","url":"https://err.example.test/json"},
            {"op":"extract_json","pointer":"/a/c","field":"x"}
          ]
        }"#,
    )
    .expect("valid program");
    assert_eq!(
        DslEngine::execute(&missing_pointer, &cx, &mut profile, &vars)
            .await
            .expect_err("missing pointer"),
        DeclError::MissingJsonPointer("/a/c".to_string())
    );
}

#[tokio::test]
async fn dsl_step_budget_stops_execution() {
    let program = DslProgram::parse_json(
        r#"{
          "steps": [
            {"op":"set_property","name":"a","value":"1"},
            {"op":"set_property","name":"b","value":"2"}
          ],
          "output": { "url": "https://x.example.test/${b}" }
        }"#,
    )
    .expect("program");
    let mock = MockPluginContext::new(PluginId::hoster("x.example.test"));
    let cx = mock.context();
    let mut profile = BrowserProfile::default();
    let vars = BTreeMap::new();
    let limits = DslLimits {
        max_steps: 1,
        ..DslLimits::default()
    };
    let err = DslEngine::execute_with_limits(&program, &cx, &mut profile, &vars, &limits)
        .await
        .expect_err("budget");
    assert_eq!(err, DeclError::StepBudgetExceeded(1));
}
