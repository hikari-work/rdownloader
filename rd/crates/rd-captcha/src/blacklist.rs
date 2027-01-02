//! Captcha blacklist (hosts, hoster+package pairs, regex patterns, link/challenge scoped entries).

use rd_core::{host_from_url, CaptchaChallenge, CaptchaId, LinkId};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::props::{challenge_is_crawler, challenge_link_id, challenge_package};

/// Scope/source of a blacklist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BlacklistSource {
    /// Download list scope (applies to hoster/account challenges).
    Download,
    /// Crawler scope (applies to crawler-originated challenges).
    Crawler,
    /// Session-only entry (cleared when link/list state changes).
    Session,
}

/// What a blacklist entry matches.
#[derive(Debug, Clone)]
pub enum BlacklistMatcher {
    /// Host or origin host.
    Host(String),
    /// Hoster plus package name.
    HosterPackage {
        hoster: String,
        package: String,
    },
    /// Regular expression matched against hoster and site URL.
    Pattern {
        source: String,
        regex: Regex,
    },
    /// Every challenge in scope.
    All,
    Link(LinkId),
    /// A single challenge id (session scope).
    Challenge(CaptchaId),
}

impl PartialEq for BlacklistMatcher {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Host(a), Self::Host(b)) => a == b,
            (
                Self::HosterPackage {
                    hoster: a,
                    package: b,
                },
                Self::HosterPackage {
                    hoster: c,
                    package: d,
                },
            ) => a == c && b == d,
            (Self::Pattern { source: a, .. }, Self::Pattern { source: b, .. }) => a == b,
            (Self::All, Self::All) => true,
            (Self::Link(a), Self::Link(b)) => a == b,
            (Self::Challenge(a), Self::Challenge(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for BlacklistMatcher {}

/// One blacklist entry with its source scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlacklistEntry {
    pub source: BlacklistSource,
    pub matcher: BlacklistMatcher,
}

/// Error raised for an invalid blacklist pattern.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlacklistError {
    #[error("invalid blacklist pattern: {0}")]
    InvalidPattern(String),
}

impl BlacklistEntry {
    pub fn host(source: BlacklistSource, host: impl Into<String>) -> Self {
        Self {
            source,
            matcher: BlacklistMatcher::Host(host.into().trim().to_ascii_lowercase()),
        }
    }

    pub fn hoster_package(
        source: BlacklistSource,
        hoster: impl Into<String>,
        package: impl Into<String>,
    ) -> Self {
        Self {
            source,
            matcher: BlacklistMatcher::HosterPackage {
                hoster: hoster.into().to_ascii_lowercase(),
                package: package.into(),
            },
        }
    }

    /// Validated at construction.
    pub fn pattern(
        source: BlacklistSource,
        pattern: impl Into<String>,
    ) -> Result<Self, BlacklistError> {
        let pattern = pattern.into();
        let regex =
            Regex::new(&pattern).map_err(|e| BlacklistError::InvalidPattern(e.to_string()))?;
        Ok(Self {
            source,
            matcher: BlacklistMatcher::Pattern {
                source: pattern,
                regex,
            },
        })
    }

    pub fn all(source: BlacklistSource) -> Self {
        Self {
            source,
            matcher: BlacklistMatcher::All,
        }
    }

    pub fn link(source: BlacklistSource, link_id: LinkId) -> Self {
        Self {
            source,
            matcher: BlacklistMatcher::Link(link_id),
        }
    }

    pub fn challenge(source: BlacklistSource, challenge_id: CaptchaId) -> Self {
        Self {
            source,
            matcher: BlacklistMatcher::Challenge(challenge_id),
        }
    }

    /// Human-readable description for errors and logs.
    pub fn describe(&self) -> String {
        match &self.matcher {
            BlacklistMatcher::Host(h) => format!("host {h}"),
            BlacklistMatcher::HosterPackage { hoster, package } => {
                format!("hoster {hoster} package {package}")
            }
            BlacklistMatcher::Pattern { source, .. } => format!("pattern {source}"),
            BlacklistMatcher::All => "all captchas".to_owned(),
            BlacklistMatcher::Link(id) => format!("link {id}"),
            BlacklistMatcher::Challenge(id) => format!("challenge {id}"),
        }
    }

    /// True when the entry source scope covers `challenge`.
    pub fn scope_matches(&self, challenge: &CaptchaChallenge) -> bool {
        match self.source {
            BlacklistSource::Session => true,
            BlacklistSource::Download => !challenge_is_crawler(challenge),
            BlacklistSource::Crawler => challenge_is_crawler(challenge),
        }
    }

    /// True when the matcher fires for `challenge`.
    pub fn matches(&self, challenge: &CaptchaChallenge) -> bool {
        if !self.scope_matches(challenge) {
            return false;
        }
        match &self.matcher {
            BlacklistMatcher::Host(host) => {
                let host = host.to_ascii_lowercase();
                if challenge.hoster.eq_ignore_ascii_case(&host) {
                    return true;
                }
                challenge
                    .site_url
                    .as_deref()
                    .and_then(host_from_url)
                    .is_some_and(|h| h.eq_ignore_ascii_case(&host))
            }
            BlacklistMatcher::HosterPackage { hoster, package } => {
                challenge.hoster.eq_ignore_ascii_case(hoster)
                    && challenge_package(challenge).is_some_and(|p| p == package)
            }
            BlacklistMatcher::Pattern { regex, .. } => {
                regex.is_match(&challenge.hoster)
                    || challenge
                        .site_url
                        .as_deref()
                        .is_some_and(|u| regex.is_match(u))
                    || challenge_package(challenge).is_some_and(|p| regex.is_match(p))
            }
            BlacklistMatcher::All => true,
            BlacklistMatcher::Link(id) => challenge_link_id(challenge) == Some(*id),
            BlacklistMatcher::Challenge(id) => challenge.id == *id,
        }
    }
}

/// Mutable blacklist state.
#[derive(Debug, Clone, Default)]
pub struct BlacklistState {
    entries: Vec<BlacklistEntry>,
}

impl BlacklistState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<BlacklistEntry>) -> Self {
        Self { entries }
    }

    /// Add an entry (duplicates are kept; matching is order-sensitive but idempotent).
    pub fn add(&mut self, entry: BlacklistEntry) {
        if !self.entries.contains(&entry) {
            self.entries.push(entry);
        }
    }

    pub fn entries(&self) -> &[BlacklistEntry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remove every entry with the given source scope.
    pub fn remove_source(&mut self, source: BlacklistSource) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.source != source);
        before - self.entries.len()
    }

    /// Clear session-only entries (called when download/linkcollector state changes).
    pub fn clear_session(&mut self) -> usize {
        self.remove_source(BlacklistSource::Session)
    }

    /// First entry matching the challenge, if any.
    pub fn matches(&self, challenge: &CaptchaChallenge) -> Option<&BlacklistEntry> {
        self.entries.iter().find(|e| e.matches(challenge))
    }
}
