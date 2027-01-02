//! Manifest schema, feature parsing, and fail-closed validation.

use std::collections::BTreeMap;
use std::path::Path;

use rd_core::PluginId;
use regex::Regex;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{ConfigError, ConfigSchema};
use crate::features::PluginFeatures;

/// Maximum number of URL regexes per manifest.
pub const MAX_URL_PATTERNS: usize = 32;
/// Maximum byte length of a single URL regex.
pub const MAX_PATTERN_BYTES: usize = 4096;

/// Plugin taxonomy from the manifest `type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Host,
    Decrypter,
    Container,
    CaptchaSolver,
}

impl PluginKind {
    /// Registry sort class rank: hosters, decrypters, containers, captcha.
    pub fn rank(self) -> u8 {
        match self {
            Self::Host => 0,
            Self::Decrypter => 1,
            Self::Container => 2,
            Self::CaptchaSolver => 3,
        }
    }

    /// Required `PluginId` prefix for this kind.
    pub fn id_prefix(self) -> &'static str {
        match self {
            Self::Host => "hoster",
            Self::Decrypter => "decrypter",
            Self::Container => "container",
            Self::CaptchaSolver => "captcha",
        }
    }
}

/// How the plugin implementation is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Native,
    Declarative,
    Wasm,
}

/// Manifest `entry` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Plugin dependency requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDependency {
    pub id: String,
    pub version: String,
}

/// Raw plugin manifest as stored in `manifest.json` or built-in tables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: PluginKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub version: String,
    pub api_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_app_version: Option<String>,
    pub entry: ManifestEntry,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub url_patterns: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub features: PluginFeatures,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_schema: Option<Value>,
    #[serde(default)]
    pub dependencies: Vec<ManifestDependency>,
    /// Unknown top-level keys preserved for forward compatibility.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Manifest errors; every variant rejects the manifest (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest parse error: {0}")]
    Parse(String),
    #[error("missing field: {0}")]
    MissingField(&'static str),
    #[error("empty field: {0}")]
    EmptyField(&'static str),
    #[error("invalid plugin id: {0}")]
    InvalidId(String),
    #[error("unsupported api version: {0}")]
    ApiMismatch(u32),
    #[error("invalid semver version: {0}")]
    InvalidVersion(String),
    #[error("invalid min_app_version: {0}")]
    InvalidMinAppVersion(String),
    #[error("invalid entry: {0}")]
    InvalidEntry(String),
    #[error("path traversal in entry file: {0}")]
    PathTraversal(String),
    #[error("invalid sha256: {0}")]
    InvalidSha256(String),
    #[error("invalid host: {0}")]
    InvalidHost(String),
    #[error("hosts are not allowed for non-host plugins")]
    HostsNotAllowed,
    #[error("host plugin needs hosts or url patterns")]
    MissingHosts,
    #[error("decrypter plugin needs url patterns")]
    MissingUrlPatterns,
    #[error("too many url patterns: {0}")]
    TooManyUrlPatterns(usize),
    #[error("url pattern too long: {0} bytes")]
    PatternTooLong(usize),
    #[error("invalid url pattern: {0}")]
    InvalidRegex(String),
    #[error("invalid extension: {0}")]
    InvalidExtension(String),
    #[error("container plugin needs extensions")]
    MissingExtensions,
    #[error("invalid max_concurrent: {0}")]
    InvalidMaxConcurrent(u32),
    #[error("invalid config schema: {0}")]
    ConfigSchema(#[from] ConfigError),
    #[error("invalid dependency: {0}")]
    InvalidDependency(String),
}

/// Validated manifest plus compiled patterns and parsed schema.
#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub manifest: PluginManifest,
    pub id: PluginId,
    pub kind: PluginKind,
    pub features: PluginFeatures,
    pub hosts: Vec<String>,
    pub url_patterns: Vec<Regex>,
    pub config_schema: Option<ConfigSchema>,
}

impl ValidatedManifest {
    /// True when any compiled URL pattern matches `url`.
    pub fn matches_url(&self, url: &url::Url) -> bool {
        self.url_patterns
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
    }

    /// True when `host` matches an exact or `*.suffix` host entry.
    pub fn matches_host(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|pattern| host_matches_pattern(host, pattern))
    }
}

impl PluginManifest {
    /// Parse a manifest from JSON text, mapping serde failures to [`ManifestError::Parse`].
    pub fn parse_json(input: &str) -> Result<Self, ManifestError> {
        serde_json::from_str(input).map_err(|e| ManifestError::Parse(e.to_string()))
    }

    /// UI label, defaulting to `name`.
    pub fn display_name(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }

    /// Validate the manifest and compile its regexes and config schema.
    pub fn validate(&self) -> Result<ValidatedManifest, ManifestError> {
        if self.id.trim().is_empty() {
            return Err(ManifestError::EmptyField("id"));
        }
        let id =
            PluginId::parse(&self.id).map_err(|_| ManifestError::InvalidId(self.id.clone()))?;
        if id.kind() != self.kind.id_prefix() {
            return Err(ManifestError::InvalidId(format!(
                "id {} does not match type {:?}",
                self.id, self.kind
            )));
        }
        if self.kind == PluginKind::Host && id.name() != id.name().to_ascii_lowercase() {
            return Err(ManifestError::InvalidId(format!(
                "hoster id must be lowercase: {}",
                self.id
            )));
        }
        if self.name.trim().is_empty() {
            return Err(ManifestError::EmptyField("name"));
        }
        if self.version.trim().is_empty() {
            return Err(ManifestError::EmptyField("version"));
        }
        Version::parse(&self.version)
            .map_err(|_| ManifestError::InvalidVersion(self.version.clone()))?;
        if self.api_version != 1 {
            return Err(ManifestError::ApiMismatch(self.api_version));
        }
        if let Some(min) = &self.min_app_version {
            Version::parse(min).map_err(|_| ManifestError::InvalidMinAppVersion(min.clone()))?;
        }

        validate_entry(&self.entry)?;

        if self.kind != PluginKind::Host && !self.hosts.is_empty() {
            return Err(ManifestError::HostsNotAllowed);
        }
        for host in &self.hosts {
            validate_host(host)?;
        }

        if self.url_patterns.len() > MAX_URL_PATTERNS {
            return Err(ManifestError::TooManyUrlPatterns(self.url_patterns.len()));
        }
        let mut compiled = Vec::with_capacity(self.url_patterns.len());
        for pattern in &self.url_patterns {
            if pattern.is_empty() {
                return Err(ManifestError::InvalidRegex("empty pattern".to_string()));
            }
            if pattern.len() > MAX_PATTERN_BYTES {
                return Err(ManifestError::PatternTooLong(pattern.len()));
            }
            let regex =
                Regex::new(pattern).map_err(|e| ManifestError::InvalidRegex(e.to_string()))?;
            compiled.push(regex);
        }
        if self.kind == PluginKind::Host && self.hosts.is_empty() && self.url_patterns.is_empty() {
            return Err(ManifestError::MissingHosts);
        }
        if self.kind == PluginKind::Decrypter && self.url_patterns.is_empty() {
            return Err(ManifestError::MissingUrlPatterns);
        }

        for ext in &self.extensions {
            validate_extension(ext)?;
        }
        if self.kind == PluginKind::Container && self.extensions.is_empty() {
            return Err(ManifestError::MissingExtensions);
        }

        if let Some(max) = self.max_concurrent {
            if max == 0 {
                return Err(ManifestError::InvalidMaxConcurrent(0));
            }
        }

        let config_schema = match &self.config_schema {
            Some(value) => Some(ConfigSchema::from_value(value)?),
            None => None,
        };

        for dependency in &self.dependencies {
            PluginId::parse(&dependency.id)
                .map_err(|_| ManifestError::InvalidDependency(dependency.id.clone()))?;
            VersionReq::parse(&dependency.version)
                .map_err(|_| ManifestError::InvalidDependency(dependency.version.clone()))?;
        }

        Ok(ValidatedManifest {
            manifest: self.clone(),
            id,
            kind: self.kind,
            features: self.features,
            hosts: self.hosts.clone(),
            url_patterns: compiled,
            config_schema,
        })
    }
}

fn validate_entry(entry: &ManifestEntry) -> Result<(), ManifestError> {
    let external = matches!(entry.kind, EntryKind::Declarative | EntryKind::Wasm);
    if let Some(file) = &entry.file {
        validate_relative_path(file)?;
    } else if external {
        return Err(ManifestError::MissingField("entry.file"));
    }
    if let Some(sha) = &entry.sha256 {
        validate_sha256(sha)?;
    } else if external {
        return Err(ManifestError::MissingField("entry.sha256"));
    }
    Ok(())
}

fn validate_relative_path(file: &str) -> Result<(), ManifestError> {
    if file.is_empty() {
        return Err(ManifestError::EmptyField("entry.file"));
    }
    if file.contains('\0') {
        return Err(ManifestError::InvalidEntry(
            "entry.file contains NUL".to_string(),
        ));
    }
    if file.starts_with('/') || file.starts_with('\\') || file.contains(':') {
        return Err(ManifestError::PathTraversal(file.to_string()));
    }
    for segment in file.split(['/', '\\']) {
        if segment.is_empty() || segment == ".." {
            return Err(ManifestError::PathTraversal(file.to_string()));
        }
    }
    let path = Path::new(file);
    if path.is_absolute() {
        return Err(ManifestError::PathTraversal(file.to_string()));
    }
    Ok(())
}

fn validate_sha256(sha: &str) -> Result<(), ManifestError> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ManifestError::InvalidSha256(sha.to_string()));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), ManifestError> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(ManifestError::InvalidHost(host.to_string()));
    }
    if host != host.to_ascii_lowercase() {
        return Err(ManifestError::InvalidHost(host.to_string()));
    }
    let name = host.strip_prefix("*.").unwrap_or(host);
    if name.is_empty() {
        return Err(ManifestError::InvalidHost(host.to_string()));
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ManifestError::InvalidHost(host.to_string()));
        }
    }
    Ok(())
}

fn validate_extension(ext: &str) -> Result<(), ManifestError> {
    let rest = ext
        .strip_prefix('.')
        .ok_or_else(|| ManifestError::InvalidExtension(ext.to_string()))?;
    if rest.is_empty()
        || rest.len() > 32
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(ManifestError::InvalidExtension(ext.to_string()));
    }
    Ok(())
}

/// Match a concrete host against an exact or `*.suffix` manifest host pattern.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.len() > suffix.len() + 1
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            && host.ends_with(suffix)
    } else {
        host == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_json() -> String {
        serde_json::json!({
            "id": "hoster:example.com",
            "type": "host",
            "name": "ExampleCom",
            "display_name": "example.com",
            "version": "1.2.0",
            "api_version": 1,
            "min_app_version": "0.4.0",
            "entry": { "kind": "wasm", "file": "plugin.wasm", "sha256": "a".repeat(64) },
            "hosts": ["example.com", "*.example.com"],
            "url_patterns": ["https?://(?:www\\.)?example\\.com/(?:file|f)/([a-z0-9]+)"],
            "features": ["MULTIHOST", "PREMIUM"],
            "max_concurrent": 4,
            "config_schema": { "type": "object", "properties": {
                "api_key": { "type": "string", "default": "", "ui": "password", "group": "Account", "order": 10 }
            } },
            "dependencies": [{ "id": "decrypter:ExampleFolder", "version": ">=1.0.0" }],
            "future_key": { "nested": true }
        })
        .to_string()
    }

    #[test]
    fn valid_manifest_compiles_and_preserves_unknown_keys() {
        let manifest = PluginManifest::parse_json(&valid_json()).expect("parse");
        let validated = manifest.validate().expect("validate");
        assert_eq!(validated.id, PluginId::hoster("example.com"));
        assert_eq!(validated.kind, PluginKind::Host);
        assert_eq!(
            validated.features,
            PluginFeatures::MULTIHOST | PluginFeatures::PREMIUM
        );
        assert_eq!(validated.hosts, vec!["example.com", "*.example.com"]);
        assert_eq!(validated.url_patterns.len(), 1);
        assert!(validated.config_schema.is_some());
        assert_eq!(
            manifest.extra.get("future_key"),
            Some(&serde_json::json!({"nested": true}))
        );
        let round_trip = serde_json::to_value(&manifest).expect("serialize");
        assert_eq!(
            round_trip.get("future_key"),
            Some(&serde_json::json!({"nested": true}))
        );
        assert_eq!(validated.manifest.display_name(), "example.com");
    }

    #[test]
    fn rejects_bad_fields() {
        let base: Value = serde_json::from_str(&valid_json()).expect("base json");
        let mutate = |f: &dyn Fn(&mut Value)| -> ManifestError {
            let mut v = base.clone();
            f(&mut v);
            let manifest: PluginManifest = serde_json::from_value(v).expect("shape parses");
            manifest.validate().expect_err("must reject")
        };

        assert!(matches!(
            mutate(&|v| v["api_version"] = serde_json::json!(2)),
            ManifestError::ApiMismatch(2)
        ));
        assert!(matches!(
            mutate(&|v| v["id"] = serde_json::json!("hoster:Example.com")),
            ManifestError::InvalidId(_)
        ));
        assert!(matches!(
            mutate(&|v| v["url_patterns"] = serde_json::json!(["("])),
            ManifestError::InvalidRegex(_)
        ));
        assert!(matches!(
            mutate(&|v| v["entry"]["file"] = serde_json::json!("../escape.wasm")),
            ManifestError::PathTraversal(_)
        ));
        assert!(matches!(
            mutate(&|v| v["entry"]["sha256"] = serde_json::json!("abc")),
            ManifestError::InvalidSha256(_)
        ));
        assert!(matches!(
            mutate(&|v| v["entry"]["sha256"] = serde_json::json!("z".repeat(64))),
            ManifestError::InvalidSha256(_)
        ));
        assert!(matches!(
            mutate(&|v| v["url_patterns"] = serde_json::json!(vec!["a".to_string(); 33])),
            ManifestError::TooManyUrlPatterns(33)
        ));
        assert!(matches!(
            mutate(&|v| v["url_patterns"] = serde_json::json!(["a".repeat(4097)])),
            ManifestError::PatternTooLong(4097)
        ));
        assert!(matches!(
            mutate(&|v| v["hosts"] = serde_json::json!(["Example.com"])),
            ManifestError::InvalidHost(_)
        ));
        assert!(matches!(
            mutate(&|v| v["max_concurrent"] = serde_json::json!(0)),
            ManifestError::InvalidMaxConcurrent(0)
        ));
        assert!(matches!(
            mutate(
                &|v| v["config_schema"] = serde_json::json!({"type": "object", "properties": {"x": {"type": "string", "unknown": 1}}})
            ),
            ManifestError::ConfigSchema(_)
        ));
    }

    #[test]
    fn non_host_plugins_must_not_declare_hosts_and_need_patterns() {
        let mut v: Value = serde_json::from_str(&valid_json()).expect("base json");
        v["id"] = serde_json::json!("decrypter:ExampleFolder");
        v["type"] = serde_json::json!("decrypter");
        v["name"] = serde_json::json!("ExampleFolder");
        v["features"] = serde_json::json!([]);
        v["url_patterns"] = serde_json::json!(["https?://example\\.com/folder/"]);
        v["hosts"] = serde_json::json!(["example.com"]);
        let manifest: PluginManifest = serde_json::from_value(v.clone()).expect("shape");
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::HostsNotAllowed)
        ));

        v["hosts"] = serde_json::json!([]);
        v["url_patterns"] = serde_json::json!([]);
        let manifest: PluginManifest = serde_json::from_value(v.clone()).expect("shape");
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::MissingUrlPatterns)
        ));

        v["type"] = serde_json::json!("container");
        v["id"] = serde_json::json!("container:Example");
        v["extensions"] = serde_json::json!([]);
        let manifest: PluginManifest = serde_json::from_value(v.clone()).expect("shape");
        assert!(matches!(
            manifest.validate(),
            Err(ManifestError::MissingExtensions)
        ));
        v["extensions"] = serde_json::json!([".dlc"]);
        let manifest: PluginManifest = serde_json::from_value(v).expect("shape");
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn missing_required_fields_and_unknown_features_fail_closed() {
        let mut v: Value = serde_json::from_str(&valid_json()).expect("base json");
        v.as_object_mut().expect("object").remove("version");
        assert!(PluginManifest::parse_json(&v.to_string()).is_err());

        let mut v: Value = serde_json::from_str(&valid_json()).expect("base json");
        v["features"] = serde_json::json!(["MULTIHOST", "NOT_A_FEATURE"]);
        assert!(PluginManifest::parse_json(&v.to_string()).is_err());
    }

    #[test]
    fn host_pattern_wildcard_requires_subdomain() {
        assert!(host_matches_pattern("www.example.com", "*.example.com"));
        assert!(host_matches_pattern("a.b.example.com", "*.example.com"));
        assert!(!host_matches_pattern("example.com", "*.example.com"));
        assert!(!host_matches_pattern("badexample.com", "*.example.com"));
        assert!(host_matches_pattern("example.com", "example.com"));
    }
}
