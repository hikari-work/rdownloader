//! Cross-service traits (contract §2/architecture §5.1). Engine and crawler never depend on
//! each other; they meet here.

use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::domain::*;
use crate::ids::*;
use crate::status::*;

#[derive(Debug, Clone, Default)]
pub struct PackagizerContext {
    pub origin: Option<LinkOrigin>,
    pub job_id: Option<JobId>,
    pub source_url: Option<String>,
    pub package_name: Option<String>,
    pub download_folder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackagizerOutcome {
    Unmatched,
    Applied { stop: bool },
}

pub trait PackagizerHook: Send + Sync {
    fn run_by_url(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome;
    fn run_by_file(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterDecision {
    pub rule_id: RuleId,
    pub rule_name: String,
}

pub trait LinkFilterHook: Send + Sync {
    fn drop_by_url(&self, link: &CrawledLink) -> Option<FilterDecision>;
    fn drop_by_file(&self, link: &CrawledLink) -> Option<FilterDecision>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountPermission {
    Ok,
    Disabled,
    TempDisabled,
    Impossible,
}

#[derive(Debug, Clone)]
pub struct AccountCacheEntry {
    pub account_id: AccountId,
    pub host: String,
    pub account_type: AccountType,
    pub permission: AccountPermission,
    pub traffic_left: Option<i64>,
    pub max_simultaneous_downloads: Option<u32>,
    pub concurrent_use_possible: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AccountCacheSnapshot {
    pub host: String,
    pub entries: Vec<AccountCacheEntry>,
    pub ordered_by_hoster_rule: bool,
}

#[async_trait]
pub trait AccountProvider: Send + Sync {
    async fn account_cache(&self, host: &str, plugin: &PluginId) -> AccountCacheSnapshot;
    async fn report_account_state(
        &self,
        id: AccountId,
        err: AccountError,
        info: Option<AccountInfoPatch>,
    );
}

pub struct ChallengeRequest {
    pub id: CaptchaId,
    pub hoster: String,
    pub challenge: CaptchaChallenge,
    pub timeout_ms: i64,
    pub login: bool,
    pub cancel: CancellationToken,
}

#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    #[error("cancelled")]
    Cancelled,
    #[error("timed out")]
    Timeout,
    #[error("skip requested")]
    Skipped,
    #[error("no solver available")]
    NoSolver,
    #[error("internal: {0}")]
    Internal(String),
}

pub type ChallengeAnswer = CaptchaAnswer;

#[async_trait]
pub trait ChallengeHandler: Send + Sync {
    async fn handle(
        &self,
        req: ChallengeRequest,
        cancel: CancellationToken,
    ) -> Result<ChallengeAnswer, ChallengeError>;
}

pub trait ReconnectRequester: Send + Sync {
    fn request_reconnect(&self, reason: &str) -> bool;
}

/// Minimal no-op hooks so services can be composed in tests without all peer services.
pub struct NoopPackagizer;
impl PackagizerHook for NoopPackagizer {
    fn run_by_url(&self, _link: &mut CrawledLink, _ctx: &PackagizerContext) -> PackagizerOutcome {
        PackagizerOutcome::Unmatched
    }
    fn run_by_file(&self, _link: &mut CrawledLink, _ctx: &PackagizerContext) -> PackagizerOutcome {
        PackagizerOutcome::Unmatched
    }
}

pub struct NoopLinkFilter;
impl LinkFilterHook for NoopLinkFilter {
    fn drop_by_url(&self, _link: &CrawledLink) -> Option<FilterDecision> {
        None
    }
    fn drop_by_file(&self, _link: &CrawledLink) -> Option<FilterDecision> {
        None
    }
}

pub struct EmptyAccountProvider;
#[async_trait]
impl AccountProvider for EmptyAccountProvider {
    async fn account_cache(&self, host: &str, _plugin: &PluginId) -> AccountCacheSnapshot {
        AccountCacheSnapshot {
            host: host.to_string(),
            entries: Vec::new(),
            ordered_by_hoster_rule: false,
        }
    }
    async fn report_account_state(
        &self,
        _id: AccountId,
        _err: AccountError,
        _info: Option<AccountInfoPatch>,
    ) {
    }
}

/// Backoff used by retry waits (testable; no sleeps in tests).
pub fn contract_retry_wait(
    result: CandidateResult,
    plugin_value_ms: Option<i64>,
) -> Option<Duration> {
    let ms = match result {
        CandidateResult::FileUnavailable => plugin_value_ms.unwrap_or(30 * 60 * 1000),
        CandidateResult::HosterUnavailable => plugin_value_ms.unwrap_or(60 * 60 * 1000),
        CandidateResult::IpBlocked => plugin_value_ms.unwrap_or(60 * 60 * 1000),
        CandidateResult::ConnectionIssues => plugin_value_ms.unwrap_or(15_000),
        _ => return None,
    };
    Some(Duration::from_millis(ms.max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_hooks_match_nothing() {
        let mut link =
            CrawledLink::new(LinkId(1), "https://e.test/a", PluginId::hoster("e.test"), 0);
        assert_eq!(
            NoopPackagizer.run_by_url(&mut link, &PackagizerContext::default()),
            PackagizerOutcome::Unmatched
        );
        assert!(NoopLinkFilter.drop_by_url(&link).is_none());
    }

    #[test]
    fn retry_waits_follow_contract_defaults() {
        assert_eq!(
            contract_retry_wait(CandidateResult::FileUnavailable, None),
            Some(Duration::from_secs(30 * 60))
        );
        assert_eq!(
            contract_retry_wait(CandidateResult::HosterUnavailable, None),
            Some(Duration::from_secs(60 * 60))
        );
        assert_eq!(
            contract_retry_wait(CandidateResult::IpBlocked, Some(5000)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(contract_retry_wait(CandidateResult::Retry, None), None);
    }
}
