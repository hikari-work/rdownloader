//! Manifest validation for `xtask verify-manifests`.
//!
//! Checks `api_version == 1`, `id` format `<kind>:<name>` with globally unique ids, and
//! that every `url_patterns` regex compiles with the Rust `regex` crate.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::Value;
use thiserror::Error;

/// Errors that abort manifest verification before per-file validation.
#[derive(Debug, Error)]
pub enum ManifestError {
    /// Target path is neither a file nor a directory.
    #[error("manifest path is not a file or directory: {0}")]
    NotFound(PathBuf),
    /// Directory or file read failure.
    #[error("failed reading {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Outcome of validating a manifest file or directory tree.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ManifestReport {
    /// Manifests that passed every check.
    pub validated: usize,
    /// Non-manifest JSON files skipped (for example generated inventory files).
    pub skipped: usize,
    /// Human-readable validation issues; any entry makes the run fail.
    pub issues: Vec<String>,
}

impl ManifestReport {
    /// True when no manifest issue was found.
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Validates a manifest JSON file or every `.json` manifest under a directory.
pub fn verify_manifests(path: &Path) -> Result<ManifestReport, ManifestError> {
    let mut report = ManifestReport::default();
    let mut seen = BTreeMap::new();
    if path.is_file() {
        validate_file(path, &mut seen, &mut report)?;
        return Ok(report);
    }
    if !path.is_dir() {
        return Err(ManifestError::NotFound(path.to_path_buf()));
    }
    let mut files = Vec::new();
    collect_json_files(path, &mut files)?;
    files.sort();
    for file in files {
        let raw = fs::read_to_string(&file).map_err(|source| ManifestError::Read {
            path: file.clone(),
            source,
        })?;
        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(err) => {
                report
                    .issues
                    .push(format!("{}: invalid JSON: {err}", file.display()));
                continue;
            }
        };
        if is_inventory(&value) {
            report.skipped += 1;
            continue;
        }
        validate_value(&file, &value, &mut seen, &mut report);
    }
    Ok(report)
}

fn validate_file(
    path: &Path,
    seen: &mut BTreeMap<String, PathBuf>,
    report: &mut ManifestReport,
) -> Result<(), ManifestError> {
    let raw = fs::read_to_string(path).map_err(|source| ManifestError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let value: Value = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(err) => {
            report
                .issues
                .push(format!("{}: invalid JSON: {err}", path.display()));
            return Ok(());
        }
    };
    validate_value(path, &value, seen, report);
    Ok(())
}

fn validate_value(
    path: &Path,
    value: &Value,
    seen: &mut BTreeMap<String, PathBuf>,
    report: &mut ManifestReport,
) {
    let before = report.issues.len();
    let Some(object) = value.as_object() else {
        report.issues.push(format!(
            "{}: manifest root must be a JSON object",
            path.display()
        ));
        return;
    };
    match object.get("api_version").and_then(Value::as_u64) {
        Some(1) => {}
        Some(version) => report.issues.push(format!(
            "{}: api_version must be 1, found {version}",
            path.display()
        )),
        None => match object.get("api_version") {
            Some(other) => report.issues.push(format!(
                "{}: api_version must be 1, found {other}",
                path.display()
            )),
            None => report
                .issues
                .push(format!("{}: missing api_version", path.display())),
        },
    }
    match object.get("id").and_then(Value::as_str) {
        Some(id) => match validate_id(id) {
            Ok(()) => {
                if let Some(first) = seen.get(id) {
                    report.issues.push(format!(
                        "{}: duplicate id {id:?} (already declared in {})",
                        path.display(),
                        first.display()
                    ));
                } else {
                    seen.insert(id.to_string(), path.to_path_buf());
                }
            }
            Err(reason) => report
                .issues
                .push(format!("{}: invalid id {id:?}: {reason}", path.display())),
        },
        None => report
            .issues
            .push(format!("{}: missing or non-string id", path.display())),
    }
    if let Some(patterns) = object.get("url_patterns") {
        match patterns.as_array() {
            Some(list) => {
                for (index, pattern) in list.iter().enumerate() {
                    match pattern.as_str() {
                        Some(regex) => {
                            if let Err(err) = Regex::new(regex) {
                                report.issues.push(format!(
                                    "{}: url_patterns[{index}] does not compile: {err}",
                                    path.display()
                                ));
                            }
                        }
                        None => report.issues.push(format!(
                            "{}: url_patterns[{index}] is not a string",
                            path.display()
                        )),
                    }
                }
            }
            None => report.issues.push(format!(
                "{}: url_patterns must be an array of strings",
                path.display()
            )),
        }
    }
    if report.issues.len() == before {
        report.validated += 1;
    }
}

fn validate_id(id: &str) -> Result<(), &'static str> {
    let Some((kind, name)) = id.split_once(':') else {
        return Err("expected <kind>:<name>");
    };
    if !matches!(kind, "hoster" | "decrypter" | "container" | "captcha") {
        return Err("kind must be hoster, decrypter, container or captcha");
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("name must match [A-Za-z0-9._-]+");
    }
    Ok(())
}

fn is_inventory(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.get("counts").is_some_and(Value::is_object)
        && object.get("hosters").is_some_and(Value::is_array)
        && object.get("decrypters").is_some_and(Value::is_array)
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ManifestError> {
    let entries = fs::read_dir(dir).map_err(|source| ManifestError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| ManifestError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| ManifestError::Read {
            path: entry.path(),
            source,
        })?;
        children.push((entry.path(), file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, file_type) in children {
        if file_type.is_dir() {
            collect_json_files(&path, out)?;
        } else if file_type.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("json")
            && path.file_name().and_then(|n| n.to_str()) != Some("plugin.decl.json")
        {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"{
        "id": "hoster:example.com",
        "type": "host",
        "name": "ExampleCom",
        "version": "0.1.0",
        "api_version": 1,
        "entry": { "kind": "native" },
        "hosts": ["example.com"],
        "url_patterns": ["https?://(?:www\\.)?example\\.com/(?:file|f)/([a-z0-9]+)"]
    }"#;

    fn write(base: &Path, rel: &str, content: &str) {
        let path = base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn verify_one(name: &str, content: &str) -> ManifestReport {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), name, content);
        verify_manifests(dir.path()).unwrap()
    }

    #[test]
    fn accepts_valid_manifest() {
        let report = verify_one("manifest.json", VALID);
        assert!(report.is_valid(), "{:?}", report.issues);
        assert_eq!(report.validated, 1);
        assert_eq!(report.skipped, 0);
    }

    #[test]
    fn validates_nested_directory_and_skips_inventory_and_decl_files() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "hoster%3Aexample.com/manifest.json", VALID);
        let decrypter = VALID
            .replace("hoster:example.com", "decrypter:ExampleFolder")
            .replace(
                "url_patterns\": [\"https?://(?:www\\\\.)?example\\\\.com/(?:file|f)/([a-z0-9]+)\"",
                "url_patterns\": [\"https?://example\\\\.com/folder/([0-9]+)\"",
            );
        write(
            dir.path(),
            "decrypter%3AExampleFolder/manifest.json",
            &decrypter,
        );
        write(
            dir.path(),
            "hoster%3Aexample.com/plugin.decl.json",
            "not json at all",
        );
        write(
            dir.path(),
            "inventory.json",
            r#"{"generated_at":"2027-01-01T00:00:00Z","counts":{"hosters":0,"decrypters":0},"hosters":[],"decrypters":[]}"#,
        );
        let report = verify_manifests(dir.path()).unwrap();
        assert!(report.is_valid(), "{:?}", report.issues);
        assert_eq!(report.validated, 2);
        assert_eq!(report.skipped, 1);
    }

    #[test]
    fn rejects_api_version_mismatch_and_missing() {
        assert!(!verify_one(
            "manifest.json",
            &VALID.replace("\"api_version\": 1", "\"api_version\": 2")
        )
        .is_valid());
        assert!(!verify_one("manifest.json", &VALID.replace("\"api_version\": 1,", "")).is_valid());
        assert!(!verify_one(
            "manifest.json",
            &VALID.replace("\"api_version\": 1", "\"api_version\": \"1\"")
        )
        .is_valid());
    }

    #[test]
    fn rejects_bad_id_format() {
        for id in [
            "bad-id",
            "foo:bar",
            "hoster:",
            "hoster:bad name",
            "hoster:a:b",
            ":name",
        ] {
            let content = VALID.replace("hoster:example.com", id);
            assert!(
                !verify_one("manifest.json", &content).is_valid(),
                "id {id:?} should be rejected"
            );
        }
        let missing = VALID.replace("\"id\": \"hoster:example.com\",", "");
        assert!(!verify_one("manifest.json", &missing).is_valid());
    }

    #[test]
    fn rejects_uncompilable_or_malformed_regex() {
        let bad = VALID.replace(
            r#""url_patterns": ["https?://(?:www\\.)?example\\.com/(?:file|f)/([a-z0-9]+)"]"#,
            r#""url_patterns": ["("]"#,
        );
        let report = verify_one("manifest.json", &bad);
        assert!(!report.is_valid());
        assert!(report.issues[0].contains("url_patterns[0]"));
        let not_array = VALID.replace(
            r#""url_patterns": ["https?://(?:www\\.)?example\\.com/(?:file|f)/([a-z0-9]+)"]"#,
            r#""url_patterns": "https?://example.com""#,
        );
        assert!(!verify_one("manifest.json", &not_array).is_valid());
        let non_string = VALID.replace(
            r#""url_patterns": ["https?://(?:www\\.)?example\\.com/(?:file|f)/([a-z0-9]+)"]"#,
            r#""url_patterns": [42]"#,
        );
        assert!(!verify_one("manifest.json", &non_string).is_valid());
    }

    #[test]
    fn rejects_duplicate_ids_and_invalid_json_and_non_object() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a/manifest.json", VALID);
        write(dir.path(), "b/manifest.json", VALID);
        let report = verify_manifests(dir.path()).unwrap();
        assert!(!report.is_valid());
        assert!(report.issues.iter().any(|i| i.contains("duplicate id")));

        assert!(!verify_one("manifest.json", "{ not json").is_valid());
        assert!(!verify_one("manifest.json", "[]").is_valid());

        let single = tempfile::tempdir().unwrap();
        write(single.path(), "manifest.json", VALID);
        let report = verify_manifests(&single.path().join("manifest.json")).unwrap();
        assert!(report.is_valid());
        assert_eq!(report.validated, 1);
    }

    #[test]
    fn missing_path_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");
        assert!(matches!(
            verify_manifests(&missing),
            Err(ManifestError::NotFound(_))
        ));
    }
}
