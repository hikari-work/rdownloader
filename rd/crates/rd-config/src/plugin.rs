//! Per-plugin configuration files under `<home>/cfg/plugins/`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::ConfigError;
use crate::paths::AppPaths;
use crate::store::{
    atomic_write, quarantine, read_json_or_quarantine, NamespaceData, SCHEMA_VERSION,
};

/// Encodes a plugin id into a safe file name: `<id with %3A>.json`.
///
/// `:` becomes `%3A`, `%` becomes `%25`, and any character outside
/// `[A-Za-z0-9._-]` is percent-encoded uppercase.
pub fn plugin_config_file_name(plugin_id: &str) -> Result<String, ConfigError> {
    if plugin_id.is_empty()
        || plugin_id == "."
        || plugin_id == ".."
        || plugin_id.contains('/')
        || plugin_id.contains('\\')
        || plugin_id.contains('\0')
    {
        return Err(ConfigError::Invalid {
            key: "plugin_id".to_owned(),
            reason: format!("invalid plugin id for config file: {plugin_id:?}"),
        });
    }
    let mut encoded = String::with_capacity(plugin_id.len() + 8);
    for byte in plugin_id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(format!("{encoded}.json"))
}

/// Per-plugin configuration store preserving unknown keys and unknown
/// top-level envelope keys. Writes are deferred until [`Self::flush`] or drop.
pub struct PluginConfigStore {
    plugin_id: String,
    path: PathBuf,
    data: NamespaceData,
    dirty: bool,
}

impl PluginConfigStore {
    /// Loads `<home>/cfg/plugins/<encoded-plugin-id>.json` (empty when missing).
    pub fn load(paths: &AppPaths, plugin_id: &str) -> Result<Self, ConfigError> {
        let file_name = plugin_config_file_name(plugin_id)?;
        let path = paths.plugin_config_dir().join(file_name);
        let data = read_plugin_file(&path)?;
        Ok(Self {
            plugin_id: plugin_id.to_owned(),
            path,
            data,
            dirty: false,
        })
    }

    /// Plugin id this store belongs to.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads a plugin value.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.data.values.get(key)
    }

    /// Sets a plugin value; unknown envelope keys are preserved.
    pub fn set(&mut self, key: impl Into<String>, value: Value) -> Result<(), ConfigError> {
        let key = key.into();
        if key.is_empty() {
            return Err(ConfigError::Invalid {
                key: "plugin_config".to_owned(),
                reason: "plugin config key must not be empty".to_owned(),
            });
        }
        self.data.values.insert(key, value);
        self.dirty = true;
        Ok(())
    }

    /// Removes a plugin value; returns whether it existed.
    pub fn remove(&mut self, key: &str) -> bool {
        let removed = self.data.values.remove(key).is_some();
        if removed {
            self.dirty = true;
        }
        removed
    }

    /// Keys preserved from the file that the plugin did not own.
    #[must_use]
    pub fn unknown(&self) -> &BTreeMap<String, Value> {
        &self.data.unknown
    }

    /// True when there are unsaved changes.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Writes the file atomically if dirty.
    pub fn flush(&mut self) -> Result<(), ConfigError> {
        if !self.dirty {
            return Ok(());
        }
        let mut values = Map::new();
        for (key, value) in &self.data.values {
            values.insert(key.clone(), value.clone());
        }
        let unknown: Map<String, Value> = self
            .data
            .unknown
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let doc = json!({
            "schema_version": SCHEMA_VERSION,
            "values": Value::Object(values),
            "unknown": Value::Object(unknown),
        });
        let bytes = serde_json::to_vec_pretty(&doc)?;
        atomic_write(&self.path, &bytes)?;
        self.dirty = false;
        Ok(())
    }
}

impl Drop for PluginConfigStore {
    fn drop(&mut self) {
        if self.dirty {
            if let Err(err) = self.flush() {
                tracing::warn!(
                    plugin = %self.plugin_id,
                    "plugin config flush on drop failed: {err}"
                );
            }
        }
    }
}

fn read_plugin_file(path: &Path) -> Result<NamespaceData, ConfigError> {
    let Some(parsed) = read_json_or_quarantine(path)? else {
        return Ok(NamespaceData::default());
    };
    let Some(object) = parsed.as_object() else {
        quarantine(path, "top-level JSON is not an object")?;
        return Ok(NamespaceData::default());
    };
    let only_envelope_keys = object
        .keys()
        .all(|k| matches!(k.as_str(), "values" | "unknown"));
    let is_envelope = object.contains_key("schema_version")
        || (only_envelope_keys
            && (object.contains_key("values") || object.contains_key("unknown")));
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
                    data.values.insert(key.clone(), value.clone());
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
        for (key, value) in object {
            data.values.insert(key.clone(), value.clone());
        }
    }
    Ok(data)
}

/// Removes a plugin config file if it exists (used by uninstall/tests).
pub fn remove_plugin_config(paths: &AppPaths, plugin_id: &str) -> Result<bool, ConfigError> {
    let path = paths
        .plugin_config_dir()
        .join(plugin_config_file_name(plugin_id)?);
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ConfigError::Io(err)),
    }
}
