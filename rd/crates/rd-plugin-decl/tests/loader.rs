mod common;

use common::{decrypter_manifest, host_manifest, sha256_hex, write_plugin};
use rd_core::PluginId;
use rd_plugin_api::{PluginKind, PluginRuntime, QuarantineReason};
use rd_plugin_decl::{
    load_plugins_dir, DeclError, DeclarativePlugin, DslProgram, LinkCrawlerRule, RuleType,
    MAX_STEPS,
};
use serde_json::json;
use std::fs;

const MINIMAL_DSL: &str = r#"{
  "steps": [
    { "op": "request", "url": "https://example.com/f/${url}" },
    { "op": "extract_regex", "pattern": "href=\"([^\"]+)\"", "group": 1, "field": "direct" }
  ],
  "output": { "url": "${direct}", "availability": "online" }
}"#;

#[test]
fn load_plugin_builds_descriptor_and_runtime() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = write_plugin(
        temp.path(),
        "hoster%3Aexample.com",
        &host_manifest("hoster:example.com", &["example.com"]),
        MINIMAL_DSL,
    );
    let plugin = DeclarativePlugin::load(&dir).expect("load");
    assert_eq!(plugin.id(), &PluginId::hoster("example.com"));
    assert_eq!(plugin.kind(), PluginKind::Host);
    let descriptor = plugin.descriptor();
    assert_eq!(descriptor.id, PluginId::hoster("example.com"));
    assert!(descriptor.quarantined.is_none());

    let loaded = rd_plugin_decl::LoadedDeclarative {
        plugin: std::sync::Arc::new(plugin),
    };
    assert!(matches!(loaded.runtime(), Some(PluginRuntime::Host(_))));
    assert_eq!(loaded.descriptor().kind, PluginKind::Host);
}

#[test]
fn load_plugins_dir_quarantines_invalid_plugins_and_continues() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    write_plugin(
        root,
        "hoster%3Aexample.com",
        &host_manifest("hoster:example.com", &["example.com"]),
        MINIMAL_DSL,
    );

    // Invalid JSON manifest.
    let bad_json = root.join("broken-json");
    fs::create_dir_all(&bad_json).expect("mkdir");
    fs::write(bad_json.join("manifest.json"), "{ not json").expect("write");

    // API version too new.
    let mut too_new = host_manifest("hoster:new.com", &["new.com"]);
    too_new["api_version"] = json!(2);
    write_plugin(root, "hoster%3Anew.com", &too_new, MINIMAL_DSL);

    // Entry sha256 mismatch (tampered entry after manifest written).
    let sha_dir = write_plugin(
        root,
        "hoster%3Asha.com",
        &host_manifest("hoster:sha.com", &["sha.com"]),
        MINIMAL_DSL,
    );
    fs::write(sha_dir.join("plugin.decl.json"), "{}").expect("tamper");

    // Path traversal in entry.file.
    let mut traversal = host_manifest("hoster:traversal.com", &["traversal.com"]);
    traversal["entry"]["file"] = json!("../evil.json");
    let traversal_dir = root.join("hoster%3Atraversal.com");
    fs::create_dir_all(&traversal_dir).expect("mkdir");
    fs::write(
        traversal_dir.join("manifest.json"),
        serde_json::to_string(&traversal).expect("serialize"),
    )
    .expect("write");

    // Non-declarative entry kind.
    let mut wasm = host_manifest("hoster:wasm.com", &["wasm.com"]);
    wasm["entry"]["kind"] = json!("wasm");
    write_plugin(root, "hoster%3Awasm.com", &wasm, MINIMAL_DSL);

    // Invalid DSL regex passes manifest validation but fails DSL validation.
    let bad_dsl =
        r#"{ "steps": [ { "op": "extract_regex", "pattern": "(", "group": 1, "field": "x" } ] }"#;
    write_plugin(
        root,
        "hoster%3Abaddsl.com",
        &host_manifest("hoster:baddsl.com", &["baddsl.com"]),
        bad_dsl,
    );

    // Directory without manifest.json.
    fs::create_dir_all(root.join("hoster%3Anomanifest.com")).expect("mkdir");

    // Hidden staging directory is ignored completely.
    fs::create_dir_all(root.join(".staging/whatever")).expect("mkdir");

    let (loaded, errors) = load_plugins_dir(root);
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id(), &PluginId::hoster("example.com"));

    let error_for = |dir: &str| {
        errors
            .iter()
            .find(|e| e.dir.ends_with(dir))
            .unwrap_or_else(|| panic!("missing error for {dir}"))
    };
    assert!(matches!(
        error_for("broken-json").reason,
        QuarantineReason::InvalidManifest(_)
    ));
    assert!(matches!(
        error_for("hoster%3Anew.com").reason,
        QuarantineReason::ApiTooNew
    ));
    let sha_error = error_for("hoster%3Asha.com");
    assert!(sha_error.message.contains("sha256"));
    let traversal_error = error_for("hoster%3Atraversal.com");
    assert!(matches!(
        traversal_error.reason,
        QuarantineReason::InvalidManifest(_)
    ));
    let wasm_error = error_for("hoster%3Awasm.com");
    assert!(wasm_error.message.contains("entry.kind"));
    let dsl_error = error_for("hoster%3Abaddsl.com");
    assert!(matches!(
        dsl_error.reason,
        QuarantineReason::InvalidManifest(_)
    ));
    assert!(dsl_error.message.contains("invalid regex"));
    assert!(errors
        .iter()
        .any(|e| e.dir.ends_with("hoster%3Anomanifest.com")));
    assert!(!errors
        .iter()
        .any(|e| e.dir.to_string_lossy().contains(".staging")));
    assert!(errors.iter().all(|e| !e.message.is_empty()));
}

#[test]
fn load_plugins_dir_keeps_highest_semver_for_duplicate_ids() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let mut older = decrypter_manifest("decrypter:ExampleFolder", "1.0.0", &["https://a\\.test/"]);
    older["name"] = json!("Older");
    write_plugin(
        root,
        "decrypter-a",
        &older,
        r#"{ "steps": [ { "op": "set_property", "name": "v", "value": "old" } ] }"#,
    );
    write_plugin(
        root,
        "decrypter-b",
        &decrypter_manifest("decrypter:ExampleFolder", "2.0.0", &["https://a\\.test/"]),
        r#"{ "steps": [ { "op": "set_property", "name": "v", "value": "new" } ] }"#,
    );
    let (loaded, errors) = load_plugins_dir(root);
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].plugin.manifest.version, "2.0.0");
    assert!(matches!(
        loaded[0].runtime(),
        Some(PluginRuntime::Decrypter(_))
    ));
    assert_eq!(errors.len(), 1);
    assert!(errors[0].message.contains("duplicate plugin id"));
    assert_eq!(
        errors[0].plugin_id.as_deref(),
        Some("decrypter:ExampleFolder")
    );
}

#[test]
fn load_rejects_symlink_escape_and_missing_entry() {
    let temp = tempfile::tempdir().expect("tempdir");
    let outside = temp.path().join("outside.decl.json");
    fs::write(&outside, MINIMAL_DSL).expect("write outside");
    let dir = temp.path().join("hoster%3Aescape.com");
    fs::create_dir_all(&dir).expect("mkdir");
    let mut manifest = host_manifest("hoster:escape.com", &["escape.com"]);
    manifest["entry"]["sha256"] = json!(sha256_hex(MINIMAL_DSL.as_bytes()));
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).expect("serialize"),
    )
    .expect("write manifest");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, dir.join("plugin.decl.json")).expect("symlink");
        let err = DeclarativePlugin::load(&dir).expect_err("symlink escape rejected");
        assert!(err.message.contains("escapes"), "message: {}", err.message);
    }
    #[cfg(not(unix))]
    {
        let err = DeclarativePlugin::load(&dir).expect_err("missing entry rejected");
        assert!(!err.message.is_empty());
    }
}

#[test]
fn dsl_program_validation_rejects_bad_documents() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();

    let too_many_steps: Vec<serde_json::Value> = (0..=MAX_STEPS)
        .map(|_| json!({ "op": "set_property", "name": "a", "value": "b" }))
        .collect();
    let dsl = json!({ "steps": too_many_steps }).to_string();
    let dir = write_plugin(
        root,
        "hoster%3Asteps.com",
        &host_manifest("hoster:steps.com", &["steps.com"]),
        &dsl,
    );
    let err = DeclarativePlugin::load(&dir).expect_err("too many steps");
    assert!(err.message.contains("too many steps"), "{}", err.message);

    assert!(matches!(
        DslProgram::parse_json(
            r#"{"schema_version":2,"steps":[{"op":"set_property","name":"a","value":"b"}]}"#
        ),
        Err(DeclError::InvalidProgram(_))
    ));
    assert!(matches!(
        DslProgram::parse_json(r#"{"steps":[]}"#),
        Err(DeclError::InvalidProgram(_))
    ));
    assert!(matches!(
        DslProgram::parse_json(
            r#"{"steps":[{"op":"request","url":"https://a.test/","body":"x","form":{"a":"b"}}]}"#
        ),
        Err(DeclError::InvalidProgram(_))
    ));
    assert!(matches!(
        DslProgram::parse_json(r#"{"steps":[{"op":"extract_regex","pattern":"(","field":"x"}]}"#),
        Err(DeclError::InvalidRegex(_))
    ));
    assert!(matches!(
        DslProgram::parse_json(r#"{"steps":[{"op":"extract_json","pointer":"a/b","field":"x"}]}"#),
        Err(DeclError::InvalidProgram(_))
    ));
    let huge = "x".repeat(rd_plugin_decl::MAX_TEMPLATE_BYTES + 1);
    let huge_dsl = json!({
        "steps": [ { "op": "set_property", "name": "k", "value": huge } ]
    })
    .to_string();
    assert!(matches!(
        DslProgram::parse_json(&huge_dsl),
        Err(DeclError::InvalidProgram(_))
    ));
    assert!(DslProgram::parse_json(MINIMAL_DSL).is_ok());
}

#[test]
fn crawler_rule_round_trips_wire_names() {
    let rule: LinkCrawlerRule = serde_json::from_value(json!({
        "id": 7,
        "rule_type": "FOLLOWREDIRECT",
        "pattern": "https://short\\.test/.*",
        "max_decrypt_depth": 0
    }))
    .expect("deserialize");
    assert_eq!(rule.rule_type, RuleType::FollowRedirect);
    assert_eq!(rule.rule_type.as_str(), "FOLLOWREDIRECT");
    assert_eq!(rule.max_decrypt_depth, 0);
    assert!(rule.enabled);
    let all = [
        (RuleType::Rewrite, "REWRITE"),
        (RuleType::SubmitForm, "SUBMITFORM"),
        (RuleType::DirectHttp, "DIRECTHTTP"),
        (RuleType::DeepDecrypt, "DEEPDECRYPT"),
        (RuleType::FollowRedirect, "FOLLOWREDIRECT"),
    ];
    for (kind, name) in all {
        let value = serde_json::to_value(kind).expect("serialize");
        assert_eq!(value, json!(name));
        let parsed: RuleType = serde_json::from_value(value).expect("deserialize");
        assert_eq!(parsed, kind);
    }
}
