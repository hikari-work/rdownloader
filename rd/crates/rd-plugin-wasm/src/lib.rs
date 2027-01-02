//! WASM plugin host policy and manifest validation (P1).
//!
//! The wasmtime runtime is intentionally not compiled by default; this crate owns the
//! validation, install and sandbox-capability rules that both the runtime host and CI use.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum WasmError {
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("path traversal rejected: {0}")]
    PathTraversal(String),
    #[error("sha256 mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("capability denied: {0}")]
    Denied(String),
    #[error("guest trapped: {0}")]
    Trapped(String),
    #[error("out of fuel")]
    OutOfFuel,
    #[error("wall-clock timeout exceeded")]
    Timeout,
    #[error("memory limit exceeded ({limit} bytes)")]
    MemoryLimit { limit: u64 },
    #[error("malformed component: {0}")]
    Malformed(String),
    #[error("wasm runtime unavailable: {0}")]
    RuntimeUnavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmExport {
    HostPlugin,
    Decrypter,
}

impl WasmExport {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::HostPlugin => "host-plugin@0.1.0",
            Self::Decrypter => "decrypter@0.1.0",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "host-plugin@0.1.0" => Some(Self::HostPlugin),
            "decrypter@0.1.0" => Some(Self::Decrypter),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmPluginKind {
    Host,
    Decrypter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCapabilities {
    /// Hostnames/patterns allowed for `http.request` (`*.example.com` suffix wildcard).
    #[serde(default)]
    pub http_hosts: Vec<String>,
    #[serde(default)]
    pub cookie_domains: Vec<String>,
    #[serde(default)]
    pub config_keys: Vec<String>,
    #[serde(default)]
    pub log: bool,
    #[serde(default)]
    pub crypto: bool,
    #[serde(default)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginManifest {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: WasmPluginKind,
    pub api_version: u32,
    pub entry_file: String,
    pub entry_sha256: String,
    pub export: String,
    #[serde(default)]
    pub capabilities: WasmCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWasmManifest {
    pub manifest: WasmPluginManifest,
    pub export: WasmExport,
    pub plugin_id: rd_core::PluginId,
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates a WASM manifest; rejects api version != 1, bad ids, unsafe entry paths,
/// unknown capabilities and undeclared http/cookie/config data.
pub fn validate_manifest(m: &WasmPluginManifest) -> Result<ValidatedWasmManifest, WasmError> {
    let plugin_id =
        rd_core::PluginId::parse(&m.id).map_err(|e| WasmError::InvalidManifest(e.to_string()))?;
    if m.api_version != 1 {
        return Err(WasmError::InvalidManifest(format!(
            "unsupported api_version {}",
            m.api_version
        )));
    }
    let kind_ok = match m.kind {
        WasmPluginKind::Host => plugin_id.kind() == "hoster",
        WasmPluginKind::Decrypter => plugin_id.kind() == "decrypter",
    };
    if !kind_ok {
        return Err(WasmError::InvalidManifest(
            "plugin id kind does not match manifest type".into(),
        ));
    }
    if !valid_sha256(&m.entry_sha256) {
        return Err(WasmError::InvalidManifest(
            "entry_sha256 must be 64 hex characters".into(),
        ));
    }
    let entry = Path::new(&m.entry_file);
    if entry.is_absolute()
        || m.entry_file.contains('\0')
        || entry
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(WasmError::PathTraversal(m.entry_file.clone()));
    }
    if !m.entry_file.ends_with(".wasm") {
        return Err(WasmError::InvalidManifest(
            "entry_file must be a .wasm component".into(),
        ));
    }
    let export = WasmExport::parse(&m.export).ok_or_else(|| {
        WasmError::InvalidManifest(format!("unsupported export interface: {}", m.export))
    })?;
    match (m.kind.clone(), export) {
        (WasmPluginKind::Host, WasmExport::HostPlugin)
        | (WasmPluginKind::Decrypter, WasmExport::Decrypter) => {}
        _ => {
            return Err(WasmError::InvalidManifest(
                "manifest type and export interface disagree".into(),
            ))
        }
    }
    for host in &m.capabilities.http_hosts {
        if host.trim().is_empty()
            || host.contains('/')
            || host.contains(':')
            || host.contains(char::is_whitespace)
        {
            return Err(WasmError::InvalidManifest(format!(
                "invalid http host capability: {host}"
            )));
        }
    }
    for domain in &m.capabilities.cookie_domains {
        if domain.trim().is_empty() || domain.contains('/') || domain.contains(char::is_whitespace)
        {
            return Err(WasmError::InvalidManifest(format!(
                "invalid cookie domain capability: {domain}"
            )));
        }
    }
    for key in &m.capabilities.config_keys {
        if key.trim().is_empty() || key.len() > 128 {
            return Err(WasmError::InvalidManifest(format!(
                "invalid config key capability: {key}"
            )));
        }
    }
    Ok(ValidatedWasmManifest {
        manifest: m.clone(),
        export,
        plugin_id,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPlugin {
    pub manifest: ValidatedWasmManifest,
    pub dir: PathBuf,
}

/// Installs a component directory under `<plugins_root>/<encoded-id>/` after verifying its hash.
pub fn install_component(
    plugins_root: &Path,
    manifest_json: &str,
    component_bytes: &[u8],
) -> Result<InstalledPlugin, WasmError> {
    let raw: WasmPluginManifest = serde_json::from_str(manifest_json)
        .map_err(|e| WasmError::InvalidManifest(e.to_string()))?;
    let validated = validate_manifest(&raw)?;
    let actual = sha256_hex(component_bytes);
    if !actual.eq_ignore_ascii_case(&validated.manifest.entry_sha256) {
        return Err(WasmError::HashMismatch {
            expected: validated.manifest.entry_sha256.clone(),
            actual,
        });
    }
    let dir_name = encoded_plugin_dir(&validated.plugin_id);
    let dir = plugins_root.join(&dir_name);
    std::fs::create_dir_all(&dir)?;
    rd_store_atomic_write(&dir.join("manifest.json"), manifest_json.as_bytes())?;
    rd_store_atomic_write(&dir.join(&validated.manifest.entry_file), component_bytes)?;
    Ok(InstalledPlugin {
        manifest: validated,
        dir,
    })
}

fn encoded_plugin_dir(id: &rd_core::PluginId) -> String {
    id.as_str().replace(':', "%3A")
}

fn rd_store_atomic_write(path: &Path, bytes: &[u8]) -> Result<(), WasmError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Lists installed component directories under `plugins_root` with valid manifests.
pub fn list_installed(plugins_root: &Path) -> Vec<InstalledPlugin> {
    let Ok(rd) = std::fs::read_dir(plugins_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let dir = entry.path();
        let manifest_path = dir.join("manifest.json");
        let Ok(text) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(raw) = serde_json::from_str::<WasmPluginManifest>(&text) else {
            continue;
        };
        let Ok(validated) = validate_manifest(&raw) else {
            continue;
        };
        let component = dir.join(&validated.manifest.entry_file);
        let Ok(bytes) = std::fs::read(&component) else {
            continue;
        };
        if sha256_hex(&bytes).eq_ignore_ascii_case(&validated.manifest.entry_sha256) {
            out.push(InstalledPlugin {
                manifest: validated,
                dir,
            });
        }
    }
    out.sort_by(|a, b| a.manifest.plugin_id.cmp(&b.manifest.plugin_id));
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLimits {
    /// Deterministic CPU fuel per invocation.
    pub fuel: u64,
    /// Wall-clock timeout in milliseconds.
    pub wall_timeout_ms: u64,
    /// Cap on linear memory bytes.
    pub memory_bytes: u64,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            fuel: 10_000_000,
            wall_timeout_ms: 60_000,
            memory_bytes: 128 * 1024 * 1024,
        }
    }
}

impl RuntimeLimits {
    pub fn wall_timeout(&self) -> Duration {
        Duration::from_millis(self.wall_timeout_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    Http,
    Cookie,
    Config,
    Crypto,
    Json,
    Log,
}

#[derive(Debug, Clone)]
pub struct CapabilityPolicy {
    plugin_id: rd_core::PluginId,
    caps: WasmCapabilities,
    max_response_bytes: usize,
    max_log_bytes: usize,
}

impl CapabilityPolicy {
    #[must_use]
    pub fn new(plugin_id: rd_core::PluginId, caps: WasmCapabilities) -> Self {
        Self {
            plugin_id,
            caps,
            max_response_bytes: 10 * 1024 * 1024,
            max_log_bytes: 64 * 1024,
        }
    }

    pub fn plugin_id(&self) -> &rd_core::PluginId {
        &self.plugin_id
    }

    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub fn max_log_bytes(&self) -> usize {
        self.max_log_bytes
    }

    pub fn allows_http_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.caps.http_hosts.iter().any(|pat| {
            let pat = pat.to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                host == suffix
                    || host
                        .strip_suffix(suffix)
                        .is_some_and(|rest| rest.ends_with('.'))
            } else {
                host == pat
            }
        })
    }

    pub fn allows_cookie_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_start_matches('.').to_ascii_lowercase();
        self.caps.cookie_domains.iter().any(|pat| {
            let pat = pat.trim_start_matches('.').to_ascii_lowercase();
            if let Some(suffix) = pat.strip_prefix("*.") {
                domain == suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|rest| rest.ends_with('.'))
            } else {
                domain == pat
                    || domain
                        .strip_suffix(&pat)
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        })
    }

    pub fn allows_config_key(&self, key: &str) -> bool {
        self.caps.config_keys.iter().any(|allowed| {
            allowed == key
                || allowed == "*"
                || allowed.strip_suffix(".*").is_some_and(|p| {
                    key.strip_prefix(p)
                        .is_some_and(|rest| rest.starts_with('.'))
                })
        })
    }

    pub fn allows_log(&self) -> bool {
        self.caps.log
    }

    pub fn check_http(&self, host: &str) -> Result<(), WasmError> {
        if self.caps.http_hosts.is_empty() {
            return Err(WasmError::Denied("http capability not declared".into()));
        }
        if self.allows_http_host(host) {
            Ok(())
        } else {
            Err(WasmError::Denied(format!("http host not allowed: {host}")))
        }
    }

    pub fn check_cookie(&self, domain: &str) -> Result<(), WasmError> {
        if self.allows_cookie_domain(domain) {
            Ok(())
        } else {
            Err(WasmError::Denied(format!(
                "cookie domain not allowed: {domain}"
            )))
        }
    }

    pub fn check_config(&self, key: &str) -> Result<(), WasmError> {
        if self.allows_config_key(key) {
            Ok(())
        } else {
            Err(WasmError::Denied(format!("config key not allowed: {key}")))
        }
    }

    pub fn check_log_size(&self, bytes: usize) -> Result<(), WasmError> {
        if !self.caps.log {
            return Err(WasmError::Denied("log capability not declared".into()));
        }
        if bytes > self.max_log_bytes {
            return Err(WasmError::Denied(format!(
                "log chunk exceeds {}-byte cap",
                self.max_log_bytes
            )));
        }
        Ok(())
    }

    pub fn check_response_size(&self, bytes: usize) -> Result<(), WasmError> {
        if bytes > self.max_response_bytes {
            return Err(WasmError::Denied(format!(
                "response exceeds {}-byte cap",
                self.max_response_bytes
            )));
        }
        Ok(())
    }
}

/// Host functions exposed to guests. No filesystem, process, environment, or clock imports exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCall {
    HttpRequest {
        url: String,
        method: String,
        body: Vec<u8>,
    },
    CookieRead {
        domain: String,
        name: String,
    },
    CookieWrite {
        domain: String,
        name: String,
        value: String,
    },
    ConfigGet {
        key: String,
    },
    ConfigSet {
        key: String,
        value: String,
    },
    CryptoHash {
        data: Vec<u8>,
    },
    JsonParse {
        input: String,
    },
    Log {
        level: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResponse {
    pub data: Vec<u8>,
}

/// Dispatches host calls under the capability policy. Network/cookie/config backends are
/// injected; this type performs no I/O itself.
pub trait HostBackend: Send + Sync {
    fn http(&self, url: &str, method: &str, body: &[u8]) -> Result<Vec<u8>, WasmError>;
    fn cookie_get(&self, domain: &str, name: &str) -> Result<Option<String>, WasmError>;
    fn cookie_set(&self, domain: &str, name: &str, value: &str) -> Result<(), WasmError>;
    fn config_get(
        &self,
        plugin: &rd_core::PluginId,
        key: &str,
    ) -> Result<Option<String>, WasmError>;
    fn config_set(
        &self,
        plugin: &rd_core::PluginId,
        key: &str,
        value: &str,
    ) -> Result<(), WasmError>;
}

pub struct HostDispatch<B: HostBackend> {
    policy: CapabilityPolicy,
    backend: B,
}

impl<B: HostBackend> HostDispatch<B> {
    #[must_use]
    pub fn new(policy: CapabilityPolicy, backend: B) -> Self {
        Self { policy, backend }
    }

    pub fn policy(&self) -> &CapabilityPolicy {
        &self.policy
    }

    pub fn call(&self, call: HostCall) -> Result<HostResponse, WasmError> {
        match call {
            HostCall::HttpRequest { url, method, body } => {
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err(WasmError::Denied("only http(s) URLs are allowed".into()));
                }
                let host =
                    url_host(&url).ok_or_else(|| WasmError::Denied("invalid URL host".into()))?;
                self.policy.check_http(host)?;
                let data = self.backend.http(&url, &method, &body)?;
                self.policy.check_response_size(data.len())?;
                Ok(HostResponse { data })
            }
            HostCall::CookieRead { domain, name } => {
                self.policy.check_cookie(&domain)?;
                let v = self.backend.cookie_get(&domain, &name)?;
                Ok(HostResponse {
                    data: v.unwrap_or_default().into_bytes(),
                })
            }
            HostCall::CookieWrite {
                domain,
                name,
                value,
            } => {
                self.policy.check_cookie(&domain)?;
                self.backend.cookie_set(&domain, &name, &value)?;
                Ok(HostResponse { data: Vec::new() })
            }
            HostCall::ConfigGet { key } => {
                self.policy.check_config(&key)?;
                let v = self.backend.config_get(self.policy.plugin_id(), &key)?;
                Ok(HostResponse {
                    data: v.unwrap_or_default().into_bytes(),
                })
            }
            HostCall::ConfigSet { key, value } => {
                self.policy.check_config(&key)?;
                self.backend
                    .config_set(self.policy.plugin_id(), &key, &value)?;
                Ok(HostResponse { data: Vec::new() })
            }
            HostCall::CryptoHash { data } => {
                if !self.policy.caps.crypto {
                    return Err(WasmError::Denied("crypto capability not declared".into()));
                }
                Ok(HostResponse {
                    data: sha256_hex(&data).into_bytes(),
                })
            }
            HostCall::JsonParse { input } => {
                if !self.policy.caps.json {
                    return Err(WasmError::Denied("json capability not declared".into()));
                }
                serde_json::from_str::<serde_json::Value>(&input)
                    .map_err(|e| WasmError::Malformed(e.to_string()))?;
                Ok(HostResponse {
                    data: input.into_bytes(),
                })
            }
            HostCall::Log { message, .. } => {
                self.policy.check_log_size(message.len())?;
                Ok(HostResponse { data: Vec::new() })
            }
        }
    }
}

fn url_host(url: &str) -> Option<&str> {
    let after = url.split_once("://")?.1;
    let authority = after.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = host.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Runtime host handle. The wasmtime engine is not compiled in this build; constructing a
/// guest call returns a structured `RuntimeUnavailable` error rather than faking execution.
#[derive(Debug, Default)]
pub struct WasmHost;

impl WasmHost {
    pub fn new() -> Self {
        Self
    }

    pub fn instantiate(
        &self,
        _manifest: &ValidatedWasmManifest,
        _limits: &RuntimeLimits,
    ) -> Result<(), WasmError> {
        Err(WasmError::RuntimeUnavailable(
            "wasmtime runtime not built (feature available in P1 release)".into(),
        ))
    }
}

impl fmt::Display for ValidatedWasmManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.plugin_id, self.export.wire_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest_json(id: &str, kind: &str, sha: &str, hosts: &[&str]) -> String {
        json!({
            "id": id,
            "type": kind,
            "api_version": 1,
            "entry_file": "plugin.wasm",
            "entry_sha256": sha,
            "export": if kind == "host" { "host-plugin@0.1.0" } else { "decrypter@0.1.0" },
            "capabilities": { "http_hosts": hosts, "cookie_domains": ["example.com"], "config_keys": ["api_key"], "log": true, "crypto": true, "json": true }
        })
        .to_string()
    }

    #[test]
    fn manifest_validation_accepts_and_rejects() {
        let sha = sha256_hex(b"wasm");
        let ok: WasmPluginManifest = serde_json::from_str(&manifest_json(
            "hoster:example.com",
            "host",
            &sha,
            &["example.com"],
        ))
        .unwrap();
        assert!(validate_manifest(&ok).is_ok());

        let mut bad = ok.clone();
        bad.api_version = 2;
        assert!(validate_manifest(&bad).is_err());

        let mut bad = ok.clone();
        bad.entry_sha256 = "zz".repeat(32);
        assert!(validate_manifest(&bad).is_err());

        let mut bad = ok.clone();
        bad.entry_file = "../evil.wasm".into();
        assert!(matches!(
            validate_manifest(&bad),
            Err(WasmError::PathTraversal(_))
        ));

        let mut bad = ok.clone();
        bad.kind = WasmPluginKind::Decrypter;
        assert!(validate_manifest(&bad).is_err());
    }

    #[test]
    fn install_rejects_bad_hash_and_installs_good() {
        let tmp = std::env::temp_dir().join(format!("rd-wasm-test-{}", std::process::id()));
        let root = tmp.join("plugins");
        let bytes = b"component-bytes";
        let sha = sha256_hex(bytes);
        let good = manifest_json("hoster:example.com", "host", &sha, &["example.com"]);
        let installed = install_component(&root, &good, bytes).unwrap();
        assert!(installed.dir.join("plugin.wasm").exists());
        let list = list_installed(&root);
        assert_eq!(list.len(), 1);

        let bad = manifest_json("hoster:other.com", "host", &"0".repeat(64), &["other.com"]);
        assert!(matches!(
            install_component(&root, &bad, bytes),
            Err(WasmError::HashMismatch { .. })
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[derive(Default)]
    struct TestBackend;
    impl HostBackend for TestBackend {
        fn http(&self, _url: &str, _method: &str, _body: &[u8]) -> Result<Vec<u8>, WasmError> {
            Ok(vec![1, 2, 3])
        }
        fn cookie_get(&self, _d: &str, _n: &str) -> Result<Option<String>, WasmError> {
            Ok(Some("v".into()))
        }
        fn cookie_set(&self, _d: &str, _n: &str, _v: &str) -> Result<(), WasmError> {
            Ok(())
        }
        fn config_get(
            &self,
            _p: &rd_core::PluginId,
            _k: &str,
        ) -> Result<Option<String>, WasmError> {
            Ok(None)
        }
        fn config_set(&self, _p: &rd_core::PluginId, _k: &str, _v: &str) -> Result<(), WasmError> {
            Ok(())
        }
    }

    #[test]
    fn policy_allows_declared_and_denies_undeclared() {
        let caps = WasmCapabilities {
            http_hosts: vec!["*.example.com".into(), "cdn.test".into()],
            cookie_domains: vec!["example.com".into()],
            config_keys: vec!["api_key".into()],
            log: true,
            crypto: false,
            json: true,
        };
        let policy = CapabilityPolicy::new(rd_core::PluginId::hoster("example.com"), caps);
        assert!(policy.allows_http_host("a.b.example.com"));
        assert!(policy.allows_http_host("example.com"));
        assert!(policy.allows_http_host("cdn.test"));
        assert!(!policy.allows_http_host("evil.com"));
        assert!(!policy.allows_http_host("notexample.com"));

        let dispatch = HostDispatch::new(policy, TestBackend);
        assert!(dispatch
            .call(HostCall::HttpRequest {
                url: "https://cdn.test/x".into(),
                method: "GET".into(),
                body: vec![]
            })
            .is_ok());
        assert!(matches!(
            dispatch.call(HostCall::HttpRequest {
                url: "https://evil.com/x".into(),
                method: "GET".into(),
                body: vec![]
            }),
            Err(WasmError::Denied(_))
        ));
        assert!(matches!(
            dispatch.call(HostCall::HttpRequest {
                url: "file:///etc/passwd".into(),
                method: "GET".into(),
                body: vec![]
            }),
            Err(WasmError::Denied(_))
        ));
        assert!(matches!(
            dispatch.call(HostCall::CookieRead {
                domain: "other.com".into(),
                name: "s".into()
            }),
            Err(WasmError::Denied(_))
        ));
        assert!(dispatch
            .call(HostCall::CookieRead {
                domain: "a.example.com".into(),
                name: "s".into()
            })
            .is_ok());
        assert!(matches!(
            dispatch.call(HostCall::ConfigSet {
                key: "other".into(),
                value: "1".into()
            }),
            Err(WasmError::Denied(_))
        ));
        assert!(matches!(
            dispatch.call(HostCall::CryptoHash { data: vec![1] }),
            Err(WasmError::Denied(_))
        ));
        assert!(matches!(
            dispatch.call(HostCall::Log {
                level: "info".into(),
                message: "x".repeat(70_000)
            }),
            Err(WasmError::Denied(_))
        ));
    }

    #[test]
    fn runtime_limits_defaults_and_host_reports_unavailable() {
        let limits = RuntimeLimits::default();
        assert_eq!(limits.wall_timeout(), Duration::from_secs(60));
        assert_eq!(limits.memory_bytes, 128 * 1024 * 1024);
        let host = WasmHost::new();
        let sha = sha256_hex(b"x");
        let raw: WasmPluginManifest =
            serde_json::from_str(&manifest_json("hoster:example.com", "host", &sha, &[])).unwrap();
        let valid = validate_manifest(&raw).unwrap();
        assert!(matches!(
            host.instantiate(&valid, &limits),
            Err(WasmError::RuntimeUnavailable(_))
        ));
    }
}
