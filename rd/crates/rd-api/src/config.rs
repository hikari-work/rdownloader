//! Configuration for the local RemoteAPI, MyJD device, and CNL2 listeners.

use std::collections::BTreeMap;
use std::fmt;

use rd_security::SecretString;
use serde::{Deserialize, Deserializer, Serialize};

/// Bit set of API scopes granted to a token or session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub struct AuthScopes(u8);

impl AuthScopes {
    /// Read access to downloads, linkgrabber, accounts, plugins.
    pub const READ: Self = Self(0b0001);
    /// Mutating access to downloads, linkgrabber, accounts.
    pub const WRITE: Self = Self(0b0010);
    /// Config read/write access.
    pub const CONFIG: Self = Self(0b0100);
    /// System restart/shutdown access.
    pub const SYSTEM: Self = Self(0b1000);
    /// No scopes.
    pub const NONE: Self = Self(0);
    /// Every scope.
    pub const ALL: Self = Self(0b1111);

    /// Builds a scope set from raw bits; unknown bits are dropped.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Raw bit value.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// True when every scope in `required` is granted.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Union of two scope sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Token bucket rate-limit settings.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Sustained requests per second per token/IP.
    pub per_second: f64,
    /// Maximum burst size.
    pub burst: f64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_second: 20.0,
            burst: 100.0,
        }
    }
}

/// CNL2 / FlashGot listener configuration (default enabled, localhost only).
#[derive(Deserialize)]
#[serde(default)]
pub struct Cnl2Config {
    /// Listener enabled (default true, localhost-only requires confirmation on unknown origins).
    pub enabled: bool,
    /// Bind host; `127.0.0.1` by default.
    pub host: String,
    /// Bind port; 9666 by default.
    pub port: u16,
    /// Reject non-loopback `Host` headers.
    pub localhost_only: bool,
    /// Origins allowed without user confirmation.
    pub allowed_origins: Vec<String>,
    /// Per-origin shared `jk` secret. Serialized configs omit secrets.
    #[serde(default, deserialize_with = "de_secret_map")]
    pub origin_secrets: BTreeMap<String, SecretString>,
    /// Device display name reported by `/jdcheckjson`.
    pub device_name: String,
}

impl Default for Cnl2Config {
    fn default() -> Self {
        Self {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 9666,
            localhost_only: true,
            allowed_origins: Vec::new(),
            origin_secrets: BTreeMap::new(),
            device_name: "RDownloader".to_owned(),
        }
    }
}

impl Clone for Cnl2Config {
    fn clone(&self) -> Self {
        Self {
            enabled: self.enabled,
            host: self.host.clone(),
            port: self.port,
            localhost_only: self.localhost_only,
            allowed_origins: self.allowed_origins.clone(),
            origin_secrets: self
                .origin_secrets
                .iter()
                .map(|(k, v)| (k.clone(), SecretString::new(v.expose_secret().to_owned())))
                .collect(),
            device_name: self.device_name.clone(),
        }
    }
}

impl fmt::Debug for Cnl2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cnl2Config")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("localhost_only", &self.localhost_only)
            .field("allowed_origins", &self.allowed_origins)
            .field(
                "origin_secrets",
                &format_args!("[redacted {}]", self.origin_secrets.len()),
            )
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Local RemoteAPI configuration (`cfg/api.json`).
#[derive(Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// `api.local_api_enabled`; disabled by default.
    pub enabled: bool,
    /// Bind host; loopback by default.
    pub host: String,
    /// Bind port; 3128 by default.
    pub port: u16,
    /// Per-install token; empty means every request is rejected.
    #[serde(default, deserialize_with = "de_secret")]
    pub token: SecretString,
    /// Scopes granted to the static token and sessions derived from it.
    pub token_scopes: AuthScopes,
    /// Reject non-loopback `Host` headers.
    pub localhost_only: bool,
    /// Explicit opt-in for non-loopback bind; also disables host loopback check.
    pub allow_remote: bool,
    /// Legacy basic-auth compatibility; still requires the configured token.
    pub legacy_auth: bool,
    /// JSONP `callback` support; disabled by default.
    pub jsonp_enabled: bool,
    /// CORS origin allowlist; empty by default.
    pub cors_allowlist: Vec<String>,
    /// Must be true to honor `*` in the CORS allowlist.
    pub cors_wildcard_acknowledged: bool,
    /// Session lifetime in seconds.
    pub session_ttl_secs: u64,
    /// Maximum request body size in bytes.
    pub body_limit_bytes: usize,
    /// Per-token/IP token bucket.
    pub rate_limit: RateLimitConfig,
    /// Device id reported by `myjd/deviceId` and CNL2; empty derives from token.
    pub device_id: String,
    /// CNL2 listener settings.
    pub cnl2: Cnl2Config,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".to_owned(),
            port: 3128,
            token: SecretString::default(),
            token_scopes: AuthScopes::ALL,
            localhost_only: true,
            allow_remote: false,
            legacy_auth: false,
            jsonp_enabled: false,
            cors_allowlist: Vec::new(),
            cors_wildcard_acknowledged: false,
            session_ttl_secs: 3600,
            body_limit_bytes: 1024 * 1024,
            rate_limit: RateLimitConfig::default(),
            device_id: String::new(),
            cnl2: Cnl2Config::default(),
        }
    }
}

impl ApiConfig {
    /// Enables the listener with the given per-install token.
    #[must_use]
    pub fn enabled_with_token(token: impl Into<SecretString>) -> Self {
        Self {
            enabled: true,
            token: token.into(),
            ..Self::default()
        }
    }

    /// Sets the per-install token.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<SecretString>) -> Self {
        self.token = token.into();
        self
    }

    /// Sets token/session scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: AuthScopes) -> Self {
        self.token_scopes = scopes;
        self
    }
}

impl Clone for ApiConfig {
    fn clone(&self) -> Self {
        let mut cloned = Self {
            enabled: self.enabled,
            host: self.host.clone(),
            port: self.port,
            token: SecretString::new(self.token.expose_secret().to_owned()),
            token_scopes: self.token_scopes,
            localhost_only: self.localhost_only,
            allow_remote: self.allow_remote,
            legacy_auth: self.legacy_auth,
            jsonp_enabled: self.jsonp_enabled,
            cors_allowlist: self.cors_allowlist.clone(),
            cors_wildcard_acknowledged: self.cors_wildcard_acknowledged,
            session_ttl_secs: self.session_ttl_secs,
            body_limit_bytes: self.body_limit_bytes,
            rate_limit: self.rate_limit,
            device_id: self.device_id.clone(),
            cnl2: self.cnl2.clone(),
        };
        cloned.token = SecretString::new(self.token.expose_secret().to_owned());
        cloned
    }
}

impl fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("token", &"[redacted]")
            .field("token_scopes", &self.token_scopes)
            .field("localhost_only", &self.localhost_only)
            .field("allow_remote", &self.allow_remote)
            .field("legacy_auth", &self.legacy_auth)
            .field("jsonp_enabled", &self.jsonp_enabled)
            .field("cors_allowlist", &self.cors_allowlist)
            .field(
                "cors_wildcard_acknowledged",
                &self.cors_wildcard_acknowledged,
            )
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("body_limit_bytes", &self.body_limit_bytes)
            .field("rate_limit", &self.rate_limit)
            .field("device_id", &self.device_id)
            .field("cnl2", &self.cnl2)
            .finish()
    }
}

/// MyJD client/device configuration; `Debug` redacts email and password.
pub struct MyJdConfig {
    /// Account email used to derive the login/device secret.
    pub email: SecretString,
    /// Account password.
    pub password: SecretString,
    /// Application key sent on `/my/connect`, `RD_<version>` by default.
    pub appkey: String,
    /// Cloud base URL; HTTPS only (SEC-14).
    pub server_url: String,
    /// Device name shown in MyJD clients.
    pub device_name: String,
}

impl Default for MyJdConfig {
    fn default() -> Self {
        Self {
            email: SecretString::default(),
            password: SecretString::default(),
            appkey: format!("RD_{}", rd_core::VERSION),
            server_url: "https://api.jdownloader.org".to_owned(),
            device_name: "RDownloader".to_owned(),
        }
    }
}

impl MyJdConfig {
    /// Validates that the cloud endpoint uses HTTPS (SEC-14); plaintext HTTP is rejected.
    ///
    /// # Errors
    /// Returns [`crate::error::ServerError::Config`] when `server_url` is not `https://`.
    pub fn validate(&self) -> Result<(), crate::error::ServerError> {
        if self.server_url.starts_with("https://") {
            Ok(())
        } else {
            Err(crate::error::ServerError::Config(
                "myjd server_url must use https".to_owned(),
            ))
        }
    }
}

impl Clone for MyJdConfig {
    fn clone(&self) -> Self {
        Self {
            email: SecretString::new(self.email.expose_secret().to_owned()),
            password: SecretString::new(self.password.expose_secret().to_owned()),
            appkey: self.appkey.clone(),
            server_url: self.server_url.clone(),
            device_name: self.device_name.clone(),
        }
    }
}

impl fmt::Debug for MyJdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MyJdConfig")
            .field("email", &"[redacted]")
            .field("password", &"[redacted]")
            .field("appkey", &self.appkey)
            .field("server_url", &self.server_url)
            .field("device_name", &self.device_name)
            .finish()
    }
}

fn de_secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretString, D::Error> {
    String::deserialize(deserializer).map(SecretString::new)
}

fn de_secret_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, SecretString>, D::Error> {
    let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(k, v)| (k, SecretString::new(v)))
        .collect())
}
