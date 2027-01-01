#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn host_manifest(id: &str, hosts: &[&str]) -> Value {
    json!({
        "id": id,
        "type": "host",
        "name": "ExampleCom",
        "version": "1.0.0",
        "api_version": 1,
        "entry": { "kind": "declarative", "file": "plugin.decl.json", "sha256": "" },
        "hosts": hosts,
        "url_patterns": ["https?://example\\.com/f/([a-z0-9]+)"]
    })
}

pub fn decrypter_manifest(id: &str, version: &str, url_patterns: &[&str]) -> Value {
    json!({
        "id": id,
        "type": "decrypter",
        "name": "ExampleFolder",
        "version": version,
        "api_version": 1,
        "entry": { "kind": "declarative", "file": "plugin.decl.json", "sha256": "" },
        "url_patterns": url_patterns
    })
}

/// Write `manifest.json` + `plugin.decl.json`, filling `entry.sha256` from `dsl`.
pub fn write_plugin(root: &Path, dir_name: &str, manifest: &Value, dsl: &str) -> PathBuf {
    let dir = root.join(dir_name);
    fs::create_dir_all(&dir).expect("create plugin dir");
    let mut manifest = manifest.clone();
    manifest["entry"]["sha256"] = Value::String(sha256_hex(dsl.as_bytes()));
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    fs::write(dir.join("plugin.decl.json"), dsl).expect("write dsl");
    dir
}
