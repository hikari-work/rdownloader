use rd_core::PluginId;
use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
use rd_plugin_api::{CryptedLink, PluginKind, PluginManifest};
use rd_plugin_decl::DeclarativePlugin;
use sha2::{Digest, Sha256};

const PROGRAM: &str = r#"{
  "schema_version": 1,
  "steps": [
    { "op": "request", "method": "GET", "url": "${url}", "follow_redirects": false },
    { "op": "extract_regex", "pattern": "href=\"([^\"]+)\"", "group": 1, "field": "target" }
  ],
  "output": { "url": "${target}" }
}"#;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest_json(kind: &str, sha256: &str) -> String {
    serde_json::json!({
        "id": "decrypter:EmbeddedExample",
        "type": "decrypter",
        "name": "EmbeddedExample",
        "version": "1.0.0",
        "api_version": 1,
        "entry": { "kind": kind, "file": "plugin.decl.json", "sha256": sha256 },
        "url_patterns": [r"https?://embedded\.example\.test/d/([a-z0-9]+)"]
    })
    .to_string()
}

#[test]
fn from_embedded_validates_manifest_and_program_without_files() {
    let program_sha = sha256_hex(PROGRAM.as_bytes());
    let manifest = manifest_json("declarative", &program_sha);
    let plugin = DeclarativePlugin::from_embedded(&manifest, PROGRAM).expect("embedded plugin");
    assert_eq!(plugin.id(), &PluginId::decrypter("EmbeddedExample"));
    assert_eq!(plugin.kind(), PluginKind::Decrypter);
    assert!(plugin.descriptor().is_active());
    let validated = PluginManifest::parse_json(&manifest)
        .expect("manifest parses")
        .validate()
        .expect("manifest validates");
    assert!(validated
        .matches_url(&url::Url::parse("https://embedded.example.test/d/abc123").expect("url")));
    assert!(!validated
        .matches_url(&url::Url::parse("https://embedded.example.test/other").expect("url")));
}

#[test]
fn from_embedded_rejects_sha_mismatch_and_non_declarative_entry() {
    let program_sha = sha256_hex(PROGRAM.as_bytes());
    let manifest = manifest_json("declarative", &program_sha);
    let tampered = PROGRAM.replace("href", "src");
    let err = DeclarativePlugin::from_embedded(&manifest, &tampered).expect_err("sha mismatch");
    assert!(err.message.contains("sha256"), "{}", err.message);

    let native = manifest_json("native", &program_sha);
    let err = DeclarativePlugin::from_embedded(&native, PROGRAM).expect_err("native entry");
    assert!(err.message.contains("entry.kind"), "{}", err.message);
}

#[tokio::test]
async fn from_embedded_decrypter_runs_fixture_flow() {
    let program_sha = sha256_hex(PROGRAM.as_bytes());
    let manifest = manifest_json("declarative", &program_sha);
    let loaded = std::sync::Arc::new(
        DeclarativePlugin::from_embedded(&manifest, PROGRAM).expect("embedded plugin"),
    );
    let decrypter = loaded.decrypter_plugin().expect("decrypter runtime");
    let harness = CrawlHarness::new(PluginId::decrypter("EmbeddedExample"));
    harness.expect(
        "GET",
        "https://embedded.example.test/d/abc123",
        FixtureResponse::ok().text(r#"<a href="https://cdn.example.test/file.bin">go</a>"#),
    );
    let mut cx = harness.context();
    decrypter
        .decrypt(
            CryptedLink::new("https://embedded.example.test/d/abc123"),
            &mut cx,
        )
        .await
        .expect("decrypt");
    let links = harness.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://cdn.example.test/file.bin");
    assert_eq!(links[0].plugin_id, PluginId::decrypter("EmbeddedExample"));
    harness.assert_all_consumed();
}
