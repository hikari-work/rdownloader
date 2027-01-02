//! Namespaced JSON file store: envelope parsing, legacy flat support,
//! unknown-key preservation, corrupt-file quarantine, and atomic writes.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::error::ConfigError;
use crate::paths::AppPaths;
use crate::registry;

/// On-disk schema version for namespace and plugin config files.
pub const SCHEMA_VERSION: u32 = 1;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Stored values and preserved unknown keys for one namespace.
#[derive(Debug, Clone, Default)]
pub(crate) struct NamespaceData {
    pub values: BTreeMap<String, Value>,
    pub unknown: BTreeMap<String, Value>,
}

/// Path of `<home>/cfg/<namespace>.json`.
#[must_use]
pub(crate) fn namespace_file(paths: &AppPaths, namespace: &str) -> PathBuf {
    paths.cfg_dir().join(format!("{namespace}.json"))
}

/// Reads a namespace file. Missing file yields empty data; corrupt files are
/// quarantined to `<file>.corrupt.<ts>` and yield empty data.
pub(crate) fn read_namespace(namespace: &str, path: &Path) -> Result<NamespaceData, ConfigError> {
    let Some(parsed) = read_json_or_quarantine(path)? else {
        return Ok(NamespaceData::default());
    };
    let Some(object) = parsed.as_object() else {
        quarantine(path, "top-level JSON is not an object")?;
        return Ok(NamespaceData::default());
    };
    let is_envelope = detect_envelope(object);
    let mut data = NamespaceData::default();
    if is_envelope {
        if let Some(version) = object.get("schema_version") {
            if version.as_u64() != Some(u64::from(SCHEMA_VERSION)) {
                quarantine(path, "unsupported schema_version")?;
                return Ok(NamespaceData::default());
            }
        }
        match object.get("values") {
            Some(Value::Object(values)) => {
                for (key, value) in values {
                    insert_known_or_unknown(namespace, &mut data, key, value.clone());
                }
            }
            Some(_) => {
                quarantine(path, "values is not an object")?;
                return Ok(NamespaceData::default());
            }
            None => {}
        }
        match object.get("unknown") {
            Some(Value::Object(unknown)) => {
                for (key, value) in unknown {
                    data.unknown.insert(key.clone(), value.clone());
                }
            }
            Some(_) => {
                quarantine(path, "unknown is not an object")?;
                return Ok(NamespaceData::default());
            }
            None => {}
        }
        for (key, value) in object {
            if !matches!(key.as_str(), "schema_version" | "values" | "unknown") {
                data.unknown.insert(key.clone(), value.clone());
            }
        }
    } else {
        // Legacy flat JSON object: keys at top level.
        for (key, value) in object {
            insert_known_or_unknown(namespace, &mut data, key, value.clone());
        }
    }
    Ok(data)
}

fn detect_envelope(object: &Map<String, Value>) -> bool {
    if object.contains_key("schema_version") {
        return true;
    }
    let only_envelope_keys = object
        .keys()
        .all(|k| matches!(k.as_str(), "values" | "unknown"));
    only_envelope_keys && (object.contains_key("values") || object.contains_key("unknown"))
}

fn insert_known_or_unknown(namespace: &str, data: &mut NamespaceData, key: &str, value: Value) {
    let Some(def) = registry::lookup(namespace, key) else {
        data.unknown.insert(key.to_owned(), value);
        return;
    };
    match def.validate_json(&value) {
        Ok(valid) => {
            data.values.insert(key.to_owned(), valid);
        }
        Err(err) => {
            tracing::warn!(
                namespace,
                key,
                "config value rejected ({err}); preserved as unknown"
            );
            data.unknown.insert(key.to_owned(), value);
        }
    }
}

/// Parses a JSON file; on parse failure quarantines the file and returns
/// `None`. Missing files also return `None` without quarantining.
pub(crate) fn read_json_or_quarantine(path: &Path) -> Result<Option<Value>, ConfigError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ConfigError::Io(err)),
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => Ok(Some(value)),
        Err(err) => {
            quarantine(path, &format!("unparseable JSON: {err}"))?;
            Ok(None)
        }
    }
}

/// Renames a corrupt file to `<file>.corrupt.<unix_ts>` without overwriting
/// existing quarantine files, logging one warning.
pub(crate) fn quarantine(path: &Path, reason: &str) -> Result<PathBuf, ConfigError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut target = parent.join(format!("{file_name}.corrupt.{ts}"));
    let mut counter = 1u32;
    while target.exists() {
        target = parent.join(format!("{file_name}.corrupt.{ts}.{counter}"));
        counter += 1;
    }
    fs::rename(path, &target)?;
    tracing::warn!(
        path = %path.display(),
        quarantined = %target.display(),
        "config file quarantined: {reason}"
    );
    Ok(target)
}

/// Renders a namespace file body. With `omit_defaults`, keys whose effective
/// value equals the registered default are omitted.
pub(crate) fn render_namespace(
    namespace: &str,
    data: &NamespaceData,
    omit_defaults: bool,
) -> Result<Vec<u8>, ConfigError> {
    let mut values = Map::new();
    for def in registry::keys_for_namespace(namespace) {
        let default = def.default_json();
        let stored = data.values.get(def.key());
        let effective = stored.cloned().unwrap_or_else(|| default.clone());
        if omit_defaults && effective == default {
            continue;
        }
        values.insert(def.key().to_owned(), effective);
    }
    for (key, value) in &data.values {
        if registry::lookup(namespace, key).is_none() {
            values.insert(key.clone(), value.clone());
        }
    }
    let unknown: Map<String, Value> = data
        .unknown
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let doc = json!({
        "schema_version": SCHEMA_VERSION,
        "values": Value::Object(values),
        "unknown": Value::Object(unknown),
    });
    Ok(serde_json::to_vec_pretty(&doc)?)
}

/// Writes a namespace file atomically (tmp + fsync + rename, mode 0600).
pub(crate) fn write_namespace(
    namespace: &str,
    path: &Path,
    data: &NamespaceData,
    omit_defaults: bool,
) -> Result<(), ConfigError> {
    let bytes = render_namespace(namespace, data, omit_defaults)?;
    atomic_write(path, &bytes)
}

/// Atomic tmp + fsync + rename write with mode 0600.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let parent = path.parent().ok_or_else(|| ConfigError::Invalid {
        key: "path".to_owned(),
        reason: format!("{} has no parent directory", path.display()),
    })?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            if let Err(err) = dir.sync_all() {
                tracing::warn!(dir = %parent.display(), %err, "config directory fsync failed");
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(ConfigError::Io)
}
