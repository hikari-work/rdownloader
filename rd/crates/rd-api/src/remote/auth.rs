//! Authentication, sessions, rate limiting, and Host/Origin validation.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use rd_security::SecretString;

use crate::config::ApiConfig;
use crate::error::ApiError;
use crate::myjd::crypto::constant_time_eq;

/// Validated caller identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthIdentity {
    /// Granted scopes.
    pub scopes: crate::config::AuthScopes,
    /// True when authenticated with the static token rather than a session.
    pub via_token: bool,
}

/// CORS decision for one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsDecision {
    /// No CORS headers.
    None,
    /// Echo this exact origin in `Access-Control-Allow-Origin`.
    Echo(String),
    /// Emit `*` (only when explicitly acknowledged in config; no credentials).
    Wildcard,
}

impl CorsDecision {
    /// Header value to emit, if any.
    #[must_use]
    pub fn header_value(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Echo(origin) => Some(origin),
            Self::Wildcard => Some("*"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SessionRecord {
    scopes: crate::config::AuthScopes,
    expires_at: Instant,
}

/// In-memory auth session store with idle-free absolute expiry.
pub struct SessionStore {
    sessions: Mutex<HashMap<String, SessionRecord>>,
    ttl: Duration,
}

impl SessionStore {
    /// Creates a store whose sessions expire `ttl` after issue.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    /// Session lifetime.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Issues a new random session id (64 hex chars) with the given scopes.
    #[must_use]
    pub fn issue(&self, scopes: crate::config::AuthScopes) -> String {
        let mut bytes = [0u8; 32];
        if OsRng.try_fill_bytes(&mut bytes).is_err() {
            panic!("os random unavailable for session id");
        }
        let sid = hex::encode(bytes);
        let now = Instant::now();
        let mut guard = self.sessions.lock().expect("session store lock poisoned");
        guard.retain(|_, record| now < record.expires_at);
        guard.insert(
            sid.clone(),
            SessionRecord {
                scopes,
                expires_at: now + self.ttl,
            },
        );
        sid
    }

    /// Returns the scopes of a live session, pruning expired entries.
    #[must_use]
    pub fn validate(&self, sid: &str) -> Option<crate::config::AuthScopes> {
        let now = Instant::now();
        let mut guard = self.sessions.lock().expect("session store lock poisoned");
        guard.retain(|_, record| now < record.expires_at);
        guard.get(sid).map(|record| record.scopes)
    }

    /// Drops one session.
    pub fn revoke(&self, sid: &str) {
        self.sessions
            .lock()
            .expect("session store lock poisoned")
            .remove(sid);
    }

    /// Drops every session (token rotation / shutdown).
    pub fn clear(&self) {
        self.sessions
            .lock()
            .expect("session store lock poisoned")
            .clear();
    }

    /// Number of live sessions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.sessions.lock().expect("session store lock poisoned");
        guard.retain(|_, record| now < record.expires_at);
        guard.len()
    }
}

/// Constant-time comparison of a supplied secret against the configured secret.
#[must_use]
pub fn secret_matches(configured: &SecretString, supplied: &str) -> bool {
    let expected = configured.expose_secret().as_bytes();
    !expected.is_empty() && constant_time_eq(expected, supplied.as_bytes())
}

/// Extracts a bearer token or basic-auth password from an Authorization header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentedCredential {
    /// `Authorization: Bearer <value>`.
    Bearer(String),
    /// `Authorization: Basic base64(user:pass)`; carries the password.
    BasicPassword(String),
}

/// Parses an Authorization header value.
#[must_use]
pub fn parse_authorization(value: &str) -> Option<PresentedCredential> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(PresentedCredential::Bearer(rest.to_owned()));
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (_user, password) = decoded.split_once(':')?;
        return Some(PresentedCredential::BasicPassword(password.to_owned()));
    }
    None
}

/// Extracts a named cookie value from a Cookie header.
#[must_use]
pub fn cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

/// Authenticates a request against the static token and live sessions.
///
/// Legacy compat mode still requires the configured token; the legacy
/// "any password except wron" rule is never accepted (SEC-42).
///
/// # Errors
/// Returns 401 when credentials are missing, invalid, or the token is unset.
pub fn authenticate(
    authorization: Option<&str>,
    cookie_header: Option<&str>,
    config: &ApiConfig,
    sessions: &SessionStore,
) -> Result<AuthIdentity, ApiError> {
    let presented = authorization.and_then(parse_authorization);
    if config.legacy_auth {
        let Some(PresentedCredential::BasicPassword(password)) = presented else {
            return Err(ApiError::unauthorized("basic credentials required"));
        };
        if secret_matches(&config.token, &password) {
            return Ok(AuthIdentity {
                scopes: config.token_scopes,
                via_token: true,
            });
        }
        return Err(ApiError::unauthorized("invalid token"));
    }
    match presented {
        Some(PresentedCredential::Bearer(value)) => {
            if secret_matches(&config.token, &value) {
                return Ok(AuthIdentity {
                    scopes: config.token_scopes,
                    via_token: true,
                });
            }
            if let Some(scopes) = sessions.validate(&value) {
                return Ok(AuthIdentity {
                    scopes,
                    via_token: false,
                });
            }
            Err(ApiError::unauthorized("invalid token"))
        }
        Some(PresentedCredential::BasicPassword(password)) => {
            if secret_matches(&config.token, &password) {
                return Ok(AuthIdentity {
                    scopes: config.token_scopes,
                    via_token: true,
                });
            }
            Err(ApiError::unauthorized("invalid token"))
        }
        None => {
            if let Some(cookie) = cookie_header {
                if let Some(sid) = cookie_value(cookie, "APISID") {
                    if let Some(scopes) = sessions.validate(&sid) {
                        return Ok(AuthIdentity {
                            scopes,
                            via_token: false,
                        });
                    }
                }
            }
            Err(ApiError::unauthorized("authentication required"))
        }
    }
}

/// Token-bucket rate limiter keyed by token or client identity.
pub struct RateLimiter {
    per_second: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    /// Creates a limiter with sustained `per_second` and maximum `burst`.
    #[must_use]
    pub fn new(per_second: f64, burst: f64) -> Self {
        Self {
            per_second: per_second.max(0.0),
            burst: burst.max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Consumes one token for `key`; false means the caller is over the limit.
    #[must_use]
    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.buckets.lock().expect("rate limiter lock poisoned");
        if guard.len() > 1024 {
            guard.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(60));
        }
        let bucket = guard.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_second).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn hostname_of(authority: &str) -> Option<String> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    let host = trimmed.split(':').next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// True when the authority names loopback (`127.0.0.1`, `localhost`, `[::1]`).
#[must_use]
pub fn is_loopback_authority(authority: &str) -> bool {
    matches!(
        hostname_of(authority).as_deref(),
        Some("127.0.0.1" | "localhost" | "::1")
    )
}

/// Validates the Host header: loopback unless `allow_remote` is set.
#[must_use]
pub fn host_allowed(host: &str, config: &ApiConfig) -> bool {
    if hostname_of(host).is_none() {
        return false;
    }
    config.allow_remote || is_loopback_authority(host)
}

/// True when an Origin header names a loopback http/https origin.
#[must_use]
pub fn is_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    is_loopback_authority(authority)
}

/// Evaluates an Origin header against the CORS allowlist and loopback rule.
///
/// # Errors
/// Returns 403 `ORIGIN_NOT_ALLOWED` when the origin is neither loopback nor allowlisted.
pub fn evaluate_origin(origin: &str, config: &ApiConfig) -> Result<CorsDecision, ApiError> {
    let origin = origin.trim();
    if config
        .cors_allowlist
        .iter()
        .any(|o| o.eq_ignore_ascii_case(origin))
    {
        return Ok(CorsDecision::Echo(origin.to_owned()));
    }
    if config.cors_wildcard_acknowledged && config.cors_allowlist.iter().any(|o| o == "*") {
        return Ok(CorsDecision::Wildcard);
    }
    if is_loopback_origin(origin) {
        return Ok(CorsDecision::Echo(origin.to_owned()));
    }
    Err(ApiError::forbidden(
        "ORIGIN_NOT_ALLOWED",
        "origin not allowed",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthScopes;

    #[test]
    fn session_store_expires_sessions() {
        let store = SessionStore::new(Duration::from_secs(60));
        let sid = store.issue(AuthScopes::READ);
        assert_eq!(store.validate(&sid), Some(AuthScopes::READ));
        assert_eq!(store.active_count(), 1);
        store.revoke(&sid);
        assert_eq!(store.validate(&sid), None);

        let expired = SessionStore::new(Duration::ZERO);
        let sid = expired.issue(AuthScopes::ALL);
        assert_eq!(expired.validate(&sid), None);
    }

    #[test]
    fn authorization_parsing_handles_bearer_and_basic() {
        assert_eq!(
            parse_authorization("Bearer abc"),
            Some(PresentedCredential::Bearer("abc".to_owned()))
        );
        let basic = base64::engine::general_purpose::STANDARD.encode("user:tok");
        assert_eq!(
            parse_authorization(&format!("Basic {basic}")),
            Some(PresentedCredential::BasicPassword("tok".to_owned()))
        );
        assert_eq!(parse_authorization("Digest x"), None);
        assert_eq!(parse_authorization("Basic !!!"), None);
    }

    #[test]
    fn host_validation_accepts_loopback_and_rejects_evil() {
        let config = ApiConfig::default();
        assert!(host_allowed("127.0.0.1:3128", &config));
        assert!(host_allowed("localhost:3128", &config));
        assert!(host_allowed("[::1]:3128", &config));
        assert!(!host_allowed("evil.com:3128", &config));
        assert!(!host_allowed("127.0.0.1.evil.com", &config));
        assert!(!host_allowed("", &config));
    }

    #[test]
    fn origin_evaluation_respects_allowlist_and_wildcard_ack() {
        let mut config = ApiConfig::default();
        assert!(matches!(
            evaluate_origin("http://127.0.0.1:5173", &config),
            Ok(CorsDecision::Echo(_))
        ));
        assert!(evaluate_origin("https://evil.example", &config).is_err());

        config.cors_allowlist = vec!["https://app.example".to_owned()];
        assert_eq!(
            evaluate_origin("https://app.example", &config),
            Ok(CorsDecision::Echo("https://app.example".to_owned()))
        );

        config.cors_allowlist = vec!["*".to_owned()];
        assert!(evaluate_origin("https://evil.example", &config).is_err());
        config.cors_wildcard_acknowledged = true;
        assert_eq!(
            evaluate_origin("https://evil.example", &config),
            Ok(CorsDecision::Wildcard)
        );
    }

    #[test]
    fn rate_limiter_blocks_after_burst() {
        let limiter = RateLimiter::new(0.001, 2.0);
        assert!(limiter.check("t"));
        assert!(limiter.check("t"));
        assert!(!limiter.check("t"));
        assert!(limiter.check("other"));
    }

    #[test]
    fn legacy_mode_still_requires_configured_token() {
        let mut config = ApiConfig::default().with_token("real-token");
        config.legacy_auth = true;
        let store = SessionStore::new(Duration::from_secs(60));
        let basic = |pw: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("anyuser:{pw}"))
            )
        };
        assert!(authenticate(Some(&basic("real-token")), None, &config, &store).is_ok());
        assert!(authenticate(Some(&basic("wron")), None, &config, &store).is_err());
        assert!(authenticate(Some(&basic("whatever")), None, &config, &store).is_err());
        assert!(authenticate(None, None, &config, &store).is_err());
        let no_token = ApiConfig {
            legacy_auth: true,
            ..ApiConfig::default()
        };
        assert!(authenticate(Some(&basic("")), None, &no_token, &store).is_err());
    }
}
