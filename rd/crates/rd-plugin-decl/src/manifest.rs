//! Declarative plugin directory loader, validator and quarantine reporting.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rd_core::PluginId;
use rd_plugin_api::{
    DecrypterPlugin, EntryKind, HostPlugin, PluginDescriptor, PluginKind, PluginManifest,
    PluginRuntime, QuarantineReason, ValidatedManifest,
};
use semver::Version;
use sha2::{Digest, Sha256};

use crate::dsl::DslProgram;
use crate::plugin::{DeclarativeDecrypterPlugin, DeclarativeHostPlugin};

/// Manifest file name inside a plugin directory.
pub const MANIFEST_FILE_NAME: &str = "manifest.json";
/// Declarative DSL entry file name; `entry.file` must equal this.
pub const DECLARATIVE_ENTRY_FILE: &str = "plugin.decl.json";

/// A manifest or entry that failed validation; the plugin stays quarantined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeLoadError {
    /// Plugin directory that failed to load.
    pub dir: PathBuf,
    /// Raw manifest id when it could be parsed.
    pub plugin_id: Option<String>,
    /// Quarantine classification.
    pub reason: QuarantineReason,
    /// Human-readable failure detail.
    pub message: String,
}

impl fmt::Display for DeclarativeLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.plugin_id {
            Some(id) => write!(f, "{id}: {}", self.message),
            None => write!(f, "{}: {}", self.dir.display(), self.message),
        }
    }
}

impl std::error::Error for DeclarativeLoadError {}

/// Validated declarative plugin loaded from `<plugins_dir>/<plugin-id>/`.
#[derive(Debug, Clone)]
pub struct DeclarativePlugin {
    /// Plugin directory.
    pub dir: PathBuf,
    /// Raw validated manifest.
    pub manifest: PluginManifest,
    /// Compiled manifest patterns, kind and features.
    pub validated: ValidatedManifest,
    /// Parsed and validated DSL program.
    pub program: DslProgram,
}

impl DeclarativePlugin {
    /// Load and validate `<dir>/manifest.json` and `<dir>/plugin.decl.json`.
    pub fn load(dir: &Path) -> Result<Self, DeclarativeLoadError> {
        load_plugin(dir)
    }

    /// Build a declarative plugin from embedded manifest and program JSON.
    ///
    /// The manifest still declares `entry.kind = "declarative"`, `entry.file` and the sha256 of
    /// the program bytes, but nothing is read from disk.
    ///
    /// # Errors
    ///
    /// Returns a [`DeclarativeLoadError`] when the manifest, entry hash or DSL program fails
    /// validation.
    pub fn from_embedded(
        manifest_json: &str,
        program_json: &str,
    ) -> Result<Self, DeclarativeLoadError> {
        let dir = PathBuf::from("<embedded>");
        let manifest =
            PluginManifest::parse_json(manifest_json).map_err(|e| DeclarativeLoadError {
                dir: dir.clone(),
                plugin_id: None,
                reason: QuarantineReason::InvalidManifest(e.to_string()),
                message: e.to_string(),
            })?;
        let validated = validate_declarative_manifest(&manifest, &dir)?;
        finish_plugin(dir, manifest, validated, program_json.as_bytes())
    }

    /// Plugin identifier.
    pub fn id(&self) -> &PluginId {
        &self.validated.id
    }

    /// Plugin kind (`Host` or `Decrypter`).
    pub fn kind(&self) -> PluginKind {
        self.validated.kind
    }

    /// Registry descriptor for this plugin.
    pub fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor {
            id: self.validated.id.clone(),
            manifest: self.manifest.clone(),
            kind: self.validated.kind,
            enabled: true,
            quarantined: None,
        }
    }

    /// Build a [`HostPlugin`] when this is a host plugin.
    pub fn host_plugin(self: &Arc<Self>) -> Option<Arc<dyn HostPlugin>> {
        if self.kind() != PluginKind::Host {
            return None;
        }
        Some(Arc::new(DeclarativeHostPlugin::new(Arc::clone(self))))
    }

    /// Build a [`DecrypterPlugin`] when this is a decrypter plugin.
    pub fn decrypter_plugin(self: &Arc<Self>) -> Option<Arc<dyn DecrypterPlugin>> {
        if self.kind() != PluginKind::Decrypter {
            return None;
        }
        Some(Arc::new(DeclarativeDecrypterPlugin::new(Arc::clone(self))))
    }

    /// Runtime object matching the manifest kind.
    pub fn runtime(self: &Arc<Self>) -> Option<PluginRuntime> {
        match self.kind() {
            PluginKind::Host => self.host_plugin().map(PluginRuntime::Host),
            PluginKind::Decrypter => self.decrypter_plugin().map(PluginRuntime::Decrypter),
            PluginKind::Container | PluginKind::CaptchaSolver => None,
        }
    }
}

/// One successfully loaded declarative plugin.
#[derive(Debug, Clone)]
pub struct LoadedDeclarative {
    /// Loaded plugin descriptor and program.
    pub plugin: Arc<DeclarativePlugin>,
}

impl LoadedDeclarative {
    /// Plugin identifier.
    pub fn id(&self) -> &PluginId {
        self.plugin.id()
    }

    /// Registry descriptor.
    pub fn descriptor(&self) -> PluginDescriptor {
        self.plugin.descriptor()
    }

    /// Runtime object for the plugin kind.
    pub fn runtime(&self) -> Option<PluginRuntime> {
        self.plugin.runtime()
    }
}

/// Scan `<plugins_dir>/*/manifest.json`, quarantining invalid plugins and continuing.
///
/// Hidden directories (`.staging`, `.old`) and non-directory entries are ignored. Duplicate ids
/// keep the highest semver version; losers are reported as errors.
pub fn load_plugins_dir(plugins_dir: &Path) -> (Vec<LoadedDeclarative>, Vec<DeclarativeLoadError>) {
    let mut errors = Vec::new();
    let entries = match std::fs::read_dir(plugins_dir) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(DeclarativeLoadError {
                dir: plugins_dir.to_path_buf(),
                plugin_id: None,
                reason: QuarantineReason::InvalidManifest(
                    "plugins directory is not readable".to_string(),
                ),
                message: format!("{}: {e}", plugins_dir.display()),
            });
            return (Vec::new(), errors);
        }
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errors.push(DeclarativeLoadError {
                    dir: plugins_dir.to_path_buf(),
                    plugin_id: None,
                    reason: QuarantineReason::InvalidManifest(
                        "plugins directory entry is not readable".to_string(),
                    ),
                    message: e.to_string(),
                });
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();

    let mut loaded = Vec::new();
    for dir in dirs {
        if !dir.join(MANIFEST_FILE_NAME).is_file() {
            errors.push(DeclarativeLoadError {
                dir,
                plugin_id: None,
                reason: QuarantineReason::InvalidManifest("missing manifest.json".to_string()),
                message: "missing manifest.json".to_string(),
            });
            continue;
        }
        match DeclarativePlugin::load(&dir) {
            Ok(plugin) => loaded.push(LoadedDeclarative {
                plugin: Arc::new(plugin),
            }),
            Err(e) => errors.push(e),
        }
    }

    let mut best: BTreeMap<PluginId, LoadedDeclarative> = BTreeMap::new();
    for item in loaded {
        let id = item.id().clone();
        let version = version_of(&item.plugin);
        match best.get(&id) {
            Some(existing) => {
                let existing_version = version_of(&existing.plugin);
                if version > existing_version {
                    let rejected_version = existing_version.to_string();
                    let loser = best.insert(id, item);
                    if let Some(loser) = loser {
                        errors.push(duplicate_error(&loser.plugin, &rejected_version));
                    }
                } else {
                    errors.push(duplicate_error(&item.plugin, &version.to_string()));
                }
            }
            None => {
                best.insert(id, item);
            }
        }
    }
    (best.into_values().collect(), errors)
}

fn version_of(plugin: &DeclarativePlugin) -> Version {
    Version::parse(&plugin.manifest.version).unwrap_or_else(|_| Version::new(0, 0, 0))
}

fn duplicate_error(plugin: &DeclarativePlugin, version: &str) -> DeclarativeLoadError {
    let id = plugin.id().to_string();
    DeclarativeLoadError {
        dir: plugin.dir.clone(),
        plugin_id: Some(id),
        reason: QuarantineReason::InvalidManifest("duplicate plugin id".to_string()),
        message: format!("duplicate plugin id (version {version} rejected)"),
    }
}

fn validate_declarative_manifest(
    manifest: &PluginManifest,
    dir: &Path,
) -> Result<ValidatedManifest, DeclarativeLoadError> {
    let raw_id = manifest.id.clone();
    let error = |reason: QuarantineReason, message: String| DeclarativeLoadError {
        dir: dir.to_path_buf(),
        plugin_id: Some(raw_id.clone()),
        reason,
        message,
    };
    let validated = manifest
        .validate()
        .map_err(|e| error(QuarantineReason::from(&e), e.to_string()))?;
    if manifest.entry.kind != EntryKind::Declarative {
        return Err(error(
            QuarantineReason::InvalidManifest("entry.kind is not declarative".to_string()),
            format!(
                "entry.kind is {:?}, expected declarative",
                manifest.entry.kind
            ),
        ));
    }
    if !matches!(validated.kind, PluginKind::Host | PluginKind::Decrypter) {
        return Err(error(
            QuarantineReason::FeatureUnavailable,
            format!(
                "declarative plugin kind {:?} is not supported",
                validated.kind
            ),
        ));
    }
    let entry_file = manifest.entry.file.as_deref().unwrap_or_default();
    if entry_file != DECLARATIVE_ENTRY_FILE {
        return Err(error(
            QuarantineReason::InvalidManifest(format!(
                "entry.file must be {DECLARATIVE_ENTRY_FILE}"
            )),
            format!("entry.file {entry_file:?} is not {DECLARATIVE_ENTRY_FILE}"),
        ));
    }
    Ok(validated)
}

fn finish_plugin(
    dir: PathBuf,
    manifest: PluginManifest,
    validated: ValidatedManifest,
    bytes: &[u8],
) -> Result<DeclarativePlugin, DeclarativeLoadError> {
    let raw_id = manifest.id.clone();
    let error = |reason: QuarantineReason, message: String| DeclarativeLoadError {
        dir: dir.clone(),
        plugin_id: Some(raw_id.clone()),
        reason,
        message,
    };
    let expected = manifest.entry.sha256.clone().unwrap_or_default();
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(&expected) {
        return Err(error(
            QuarantineReason::InvalidManifest("entry sha256 mismatch".to_string()),
            format!("entry sha256 mismatch: expected {expected}, got {actual}"),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        error(
            QuarantineReason::InvalidManifest("entry file is not utf-8".to_string()),
            e.to_string(),
        )
    })?;
    let program = DslProgram::parse_json(text).map_err(|e| {
        error(
            QuarantineReason::InvalidManifest(e.to_string()),
            e.to_string(),
        )
    })?;
    Ok(DeclarativePlugin {
        dir,
        manifest,
        validated,
        program,
    })
}

fn load_plugin(dir: &Path) -> Result<DeclarativePlugin, DeclarativeLoadError> {
    let manifest_path = dir.join(MANIFEST_FILE_NAME);
    let manifest_text =
        std::fs::read_to_string(&manifest_path).map_err(|e| DeclarativeLoadError {
            dir: dir.to_path_buf(),
            plugin_id: None,
            reason: QuarantineReason::InvalidManifest("manifest is not readable".to_string()),
            message: format!("cannot read {}: {e}", manifest_path.display()),
        })?;
    let manifest =
        PluginManifest::parse_json(&manifest_text).map_err(|e| DeclarativeLoadError {
            dir: dir.to_path_buf(),
            plugin_id: None,
            reason: QuarantineReason::InvalidManifest(e.to_string()),
            message: e.to_string(),
        })?;
    let validated = validate_declarative_manifest(&manifest, dir)?;
    let raw_id = manifest.id.clone();
    let error = |reason: QuarantineReason, message: String| DeclarativeLoadError {
        dir: dir.to_path_buf(),
        plugin_id: Some(raw_id.clone()),
        reason,
        message,
    };
    let dir_canon = std::fs::canonicalize(dir).map_err(|e| {
        error(
            QuarantineReason::InvalidManifest("plugin directory is not readable".to_string()),
            format!("cannot canonicalize {}: {e}", dir.display()),
        )
    })?;
    let entry_path = dir.join(DECLARATIVE_ENTRY_FILE);
    let entry_canon = std::fs::canonicalize(&entry_path).map_err(|e| {
        error(
            QuarantineReason::InvalidManifest("entry file is not readable".to_string()),
            format!("cannot canonicalize {}: {e}", entry_path.display()),
        )
    })?;
    if !entry_canon.starts_with(&dir_canon) || entry_canon == dir_canon {
        return Err(error(
            QuarantineReason::InvalidManifest("entry file escapes plugin directory".to_string()),
            "entry file escapes plugin directory".to_string(),
        ));
    }
    let bytes = std::fs::read(&entry_canon).map_err(|e| {
        error(
            QuarantineReason::InvalidManifest("entry file is not readable".to_string()),
            format!("cannot read {}: {e}", entry_canon.display()),
        )
    })?;
    finish_plugin(dir.to_path_buf(), manifest, validated, &bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
