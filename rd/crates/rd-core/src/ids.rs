use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkId(pub u64);
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PackageId(pub u64);
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(pub u64);
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub u64);
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CaptchaId(pub u64);

macro_rules! id_display {
    ($($t:ty),*) => { $(impl fmt::Display for $t { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) } })* };
}
id_display!(LinkId, PackageId, AccountId, JobId, CaptchaId);

impl From<u64> for LinkId {
    fn from(v: u64) -> Self {
        Self(v)
    }
}
impl From<u64> for PackageId {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum IdError {
    #[error("invalid plugin id: {0}")]
    InvalidPluginId(String),
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PluginId(String);

impl PluginId {
    pub fn new(s: impl Into<String>) -> Result<Self, IdError> {
        let s = s.into();
        Self::parse(&s)
    }

    pub fn parse(s: &str) -> Result<Self, IdError> {
        let (kind, name) = s
            .split_once(':')
            .ok_or_else(|| IdError::InvalidPluginId(s.to_string()))?;
        if !matches!(kind, "hoster" | "decrypter" | "container" | "captcha") {
            return Err(IdError::InvalidPluginId(s.to_string()));
        }
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(IdError::InvalidPluginId(s.to_string()));
        }
        Ok(Self(s.to_string()))
    }

    pub fn hoster(host: &str) -> Self {
        let name: String = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let valid = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if valid {
            Self(format!("hoster:{name}"))
        } else {
            let cleaned: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            Self(format!("hoster:{cleaned}"))
        }
    }

    pub fn decrypter(name: &str) -> Self {
        Self(format!("decrypter:{name}"))
    }

    pub fn container(name: &str) -> Self {
        Self(format!("container:{name}"))
    }

    pub fn captcha(name: &str) -> Self {
        Self(format!("captcha:{name}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn kind(&self) -> &str {
        self.0.split_once(':').map(|(k, _)| k).unwrap_or("")
    }

    pub fn name(&self) -> &str {
        self.0.split_once(':').map(|(_, n)| n).unwrap_or(&self.0)
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PluginId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExtensionId(pub String);
#[derive(Debug, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SolverId(pub String);
#[derive(Debug, Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub String);
pub type CaptchaSolverId = SolverId;

impl ExtensionId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Display for ExtensionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl SolverId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Display for SolverId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic 64-bit ID source. Legacy `UniqueAlltimeID` semantics: ms-derived, never reused.
pub trait IdGen: Send + Sync {
    fn next(&self) -> u64;
    fn next_link(&self) -> LinkId {
        LinkId(self.next())
    }
    fn next_package(&self) -> PackageId {
        PackageId(self.next())
    }
    fn next_account(&self) -> AccountId {
        AccountId(self.next())
    }
    fn next_job(&self) -> JobId {
        JobId(self.next())
    }
    fn next_captcha(&self) -> CaptchaId {
        CaptchaId(self.next())
    }
}

impl IdGen for Arc<dyn IdGen> {
    fn next(&self) -> u64 {
        (**self).next()
    }
}

/// Deterministic sequential generator for tests and golden data.
pub struct SeqIdGen {
    next: AtomicU64,
    step: u64,
}

impl SeqIdGen {
    pub fn seeded(seed: u64) -> Self {
        Self {
            next: AtomicU64::new(seed),
            step: 1,
        }
    }
    pub fn at(seed: u64) -> Arc<Self> {
        Arc::new(Self::seeded(seed))
    }
}

impl IdGen for SeqIdGen {
    fn next(&self) -> u64 {
        self.next.fetch_add(self.step, Ordering::SeqCst)
    }
}

/// Production generator: `max(now_ms, last + 1)`; keeps IDs below 2^63 for SQLite.
pub struct TimeIdGen {
    last: AtomicU64,
    clock: Arc<dyn crate::clock::Clock>,
}

impl TimeIdGen {
    pub fn new(clock: Arc<dyn crate::clock::Clock>, high_water: u64) -> Self {
        let _ = clock.now_ms();
        Self {
            last: AtomicU64::new(high_water),
            clock,
        }
    }
}

impl IdGen for TimeIdGen {
    fn next(&self) -> u64 {
        let now = self.clock.now_ms().max(0) as u64;
        loop {
            let last = self.last.load(Ordering::SeqCst);
            let candidate = now.max(last + 1).min(i64::MAX as u64);
            if self
                .last
                .compare_exchange(last, candidate, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return candidate;
            }
        }
    }
}

/// Stable hash for dedupe keys (FNV-1a 64).
pub fn stable_hash(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    #[test]
    fn plugin_id_validation() {
        assert!(PluginId::parse("hoster:example.com").is_ok());
        assert!(PluginId::parse("decrypter:ExampleFolder").is_ok());
        assert!(PluginId::parse("container:DLC").is_ok());
        assert!(PluginId::parse("bogus:x").is_err());
        assert!(PluginId::parse("hoster:/etc/passwd").is_err());
        assert!(PluginId::parse("hoster:").is_err());
        assert_eq!(
            PluginId::hoster("Example.COM").as_str(),
            "hoster:example.com"
        );
    }

    #[test]
    fn seq_ids_increment() {
        let g = SeqIdGen::seeded(100);
        assert_eq!(g.next(), 100);
        assert_eq!(g.next_link(), LinkId(101));
        assert_eq!(g.next_package(), PackageId(102));
    }

    #[test]
    fn time_ids_never_collide() {
        let clock = Arc::new(FixedClock::new(1_000));
        let g = TimeIdGen::new(clock.clone(), 0);
        assert_eq!(g.next(), 1_000);
        assert_eq!(g.next(), 1_001);
        clock.advance_ms(500);
        assert_eq!(g.next(), 1_500);
    }
}
