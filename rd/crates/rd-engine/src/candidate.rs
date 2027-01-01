//! Candidate result classification and per-link retry history
//! (docs/rust-gpui/04-domain-model.md §6, 06-download-engine.md §4.2, §3.3).

use std::time::Duration;

use rd_core::{
    CandidateResult, FinalLinkState, LinkStatus, SkipReason, VALUE_LOCAL_IO_ERROR,
    VALUE_NETWORK_IO_ERROR, VALUE_PREMIUM_DISABLE, VALUE_PREMIUM_ONLY, VALUE_PREMIUM_TEMP_DISABLE,
};
use rd_http::{HttpError, NetworkKind};
use rd_plugin_api::{PluginError, PluginErrorKind, RetryReason};

use crate::checksum::ChecksumOutcome;

/// `NetworkIssuesTimeout` default (15 s).
pub const NETWORK_ISSUES_WAIT: Duration = Duration::from_secs(15);
/// `DownloadUnknownIOExceptionWaittime` / `WaittimeOnConnectionLoss` (5 min).
pub const CONNECTION_LOSS_WAIT: Duration = Duration::from_secs(5 * 60);
/// `DownloadTempUnavailableRetryWaittime` (30 min).
pub const TEMP_UNAVAILABLE_WAIT: Duration = Duration::from_secs(30 * 60);
/// `DownloadHostUnavailableRetryWaittime` (60 min).
pub const HOSTER_UNAVAILABLE_WAIT: Duration = Duration::from_secs(60 * 60);
/// `IP_BLOCKED` fallback wait (1 h).
pub const IP_BLOCKED_WAIT: Duration = Duration::from_secs(60 * 60);
/// `DownloadHashCheckFailedRetryWaittime` (5 min).
pub const HASH_RETRY_WAIT: Duration = Duration::from_secs(5 * 60);
/// Proxy connect wait (10 s) and proxy auth wait (30 s).
pub const PROXY_CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Proxy auth wait (30 s).
pub const PROXY_AUTH_WAIT: Duration = Duration::from_secs(30);
/// More than this many `RETRY` + `FAILED_INCOMPLETE` results escalate.
pub const RETRY_ESCALATION_THRESHOLD: u32 = 5;

fn plugin_wait(err: &PluginError, fallback: Duration) -> Duration {
    if let Some(wait) = err.wait {
        wait
    } else if err.value > 0 {
        Duration::from_millis(err.value as u64)
    } else {
        fallback
    }
}

/// Central plugin error → candidate result mapping (doc §4.2 table).
///
/// Returns the result and the wait before the candidate may be retried.
#[must_use]
pub fn classify_result(err: &PluginError) -> (CandidateResult, Option<Duration>) {
    use CandidateResult as R;
    use PluginErrorKind as K;
    match &err.kind {
        K::Offline | K::FileNotFound => (R::OfflineTrusted, None),
        K::Retry => match err.retry {
            Some(RetryReason::ConnectionLoss) => (
                R::ConnectionIssues,
                Some(err.wait.unwrap_or(CONNECTION_LOSS_WAIT)),
            ),
            Some(RetryReason::TempUnavailable) => (
                R::FileUnavailable,
                Some(plugin_wait(err, TEMP_UNAVAILABLE_WAIT)),
            ),
            Some(RetryReason::HosterUnavailable) => (
                R::HosterUnavailable,
                Some(plugin_wait(err, HOSTER_UNAVAILABLE_WAIT)),
            ),
            Some(RetryReason::HashCheckFailed) => (R::Failed, Some(HASH_RETRY_WAIT)),
            _ => (R::Retry, None),
        },
        K::CaptchaRequired => (R::Captcha, None),
        K::IpBlocked => (R::IpBlocked, Some(plugin_wait(err, IP_BLOCKED_WAIT))),
        K::TempUnavailable => (
            R::FileUnavailable,
            Some(plugin_wait(err, TEMP_UNAVAILABLE_WAIT)),
        ),
        K::HosterTempUnavailable => (
            R::HosterUnavailable,
            Some(plugin_wait(err, HOSTER_UNAVAILABLE_WAIT)),
        ),
        K::PremiumOnly => match err.value {
            VALUE_PREMIUM_ONLY => (R::AccountRequired, None),
            VALUE_PREMIUM_DISABLE => (R::AccountInvalid, None),
            VALUE_PREMIUM_TEMP_DISABLE => (R::AccountUnavailable, None),
            _ => (R::AccountError, None),
        },
        K::AccountRequired => (R::AccountRequired, None),
        K::AccountInvalid => (R::AccountInvalid, None),
        K::AlreadyExists => (R::FailedExists, None),
        K::DownloadIncomplete => {
            if err.value == VALUE_NETWORK_IO_ERROR {
                (R::ConnectionIssues, Some(NETWORK_ISSUES_WAIT))
            } else {
                (R::FailedIncomplete, None)
            }
        }
        K::DownloadFailed => {
            if err.value == VALUE_LOCAL_IO_ERROR {
                (R::Skipped, None)
            } else if err.value == VALUE_NETWORK_IO_ERROR {
                (R::ConnectionIssues, Some(NETWORK_ISSUES_WAIT))
            } else {
                (R::Failed, None)
            }
        }
        K::Fatal => (R::FatalError, None),
        K::PluginDefect => (R::PluginDefect, None),
        K::Skip(reason) => {
            if *reason == SkipReason::NoAccount {
                (R::AccountRequired, None)
            } else {
                (R::Skipped, None)
            }
        }
        K::ConditionalSkip(_) => (R::ConditionalSkipped, None),
        K::Decrypter(_) => (R::Skipped, None),
        K::Stopped => (R::Stopped, None),
    }
}

/// True when an HTTP failure means the machine is offline (no route/gateway/interface).
#[must_use]
pub fn is_offline_http_error(err: &HttpError) -> bool {
    match err {
        HttpError::Network(kind) => matches!(
            kind,
            NetworkKind::NoRoute | NetworkKind::NoGateway | NetworkKind::InterfaceDown
        ),
        HttpError::Timeout { .. } => false,
        _ => false,
    }
}

/// Maps transport failures to engine candidate results and retry waits.
#[must_use]
pub fn classify_http_error(err: &HttpError) -> (CandidateResult, Option<Duration>) {
    use CandidateResult as R;
    match err {
        HttpError::Timeout { .. }
        | HttpError::Connect { .. }
        | HttpError::Dns(_)
        | HttpError::Network(_) => (R::ConnectionIssues, Some(NETWORK_ISSUES_WAIT)),
        HttpError::Proxy(_) => (R::ConnectionIssues, Some(PROXY_CONNECT_WAIT)),
        HttpError::Auth(_) => (R::Failed, None),
        HttpError::Blocked { .. } => (R::IpBlocked, Some(IP_BLOCKED_WAIT)),
        HttpError::HttpStatus { status, .. } => match *status {
            404 | 410 => (R::OfflineTrusted, None),
            408 | 425 | 429 | 500..=599 => (R::Retry, None),
            _ => (R::Failed, None),
        },
        HttpError::IncompleteBody { .. } => (R::FailedIncomplete, None),
        HttpError::Cancelled => (R::Stopped, None),
        _ => (R::Failed, None),
    }
}

/// `LinkStatus` bits implied by a candidate result.
#[must_use]
pub fn status_for_result(result: CandidateResult) -> LinkStatus {
    use CandidateResult as R;
    match result {
        R::Finished | R::FinishedExists => LinkStatus::FINISHED,
        R::Retry | R::ConnectionIssues | R::Stopped => LinkStatus::ERROR_RETRY,
        R::Captcha => LinkStatus::ERROR_CAPTCHA,
        R::IpBlocked => LinkStatus::ERROR_IP_BLOCKED,
        R::FileUnavailable => LinkStatus::ERROR_TEMPORARILY_UNAVAILABLE,
        R::HosterUnavailable => LinkStatus::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE,
        R::AccountRequired | R::AccountInvalid | R::AccountUnavailable | R::AccountError => {
            LinkStatus::ERROR_PREMIUM
        }
        R::FailedIncomplete => LinkStatus::ERROR_DOWNLOAD_INCOMPLETE,
        R::Failed => LinkStatus::ERROR_DOWNLOAD_FAILED,
        R::FailedExists => LinkStatus::ERROR_ALREADYEXISTS,
        R::OfflineTrusted => LinkStatus::ERROR_FILE_NOT_FOUND,
        R::FatalError => LinkStatus::ERROR_FATAL,
        R::PluginDefect => LinkStatus::ERROR_PLUGIN_DEFECT,
        R::Skipped | R::ConditionalSkipped => LinkStatus::empty(),
    }
}

/// Terminal link state implied by a candidate result and optional checksum outcome.
#[must_use]
pub fn classify_final_state(
    result: &CandidateResult,
    checksum: Option<&ChecksumOutcome>,
) -> Option<FinalLinkState> {
    match result {
        CandidateResult::Finished => Some(match checksum {
            Some(ChecksumOutcome::Match(kind)) => FinalLinkState::FinishedChecksum(*kind),
            _ => FinalLinkState::Finished,
        }),
        CandidateResult::FinishedExists => Some(FinalLinkState::FinishedMirror),
        CandidateResult::Failed => Some(match checksum {
            Some(ChecksumOutcome::Mismatch { kind, .. }) => FinalLinkState::FailedChecksum(*kind),
            _ => FinalLinkState::Failed,
        }),
        CandidateResult::FailedExists => Some(FinalLinkState::FailedExists),
        CandidateResult::OfflineTrusted => Some(FinalLinkState::Offline),
        CandidateResult::FatalError => Some(FinalLinkState::FailedFatal),
        CandidateResult::PluginDefect => Some(FinalLinkState::PluginDefect),
        _ => None,
    }
}

/// One recorded candidate outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Classified outcome.
    pub result: CandidateResult,
    /// Requested wait after the attempt.
    pub wait: Option<Duration>,
    /// Absolute epoch-ms timestamp when the block expires, when timed.
    pub until_ms: Option<i64>,
    /// Record timestamp.
    pub timestamp_ms: i64,
    /// Optional diagnostic message.
    pub message: Option<String>,
}

impl HistoryEntry {
    fn to_public(&self) -> Self {
        Self {
            result: self.result,
            wait: self.wait,
            until_ms: self.until_ms,
            timestamp_ms: self.timestamp_ms,
            message: self.message.clone(),
        }
    }
}

/// Why a candidate is currently blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingOutcome {
    /// Blocking result.
    pub result: CandidateResult,
    /// Expiry timestamp; `None` means blocked forever.
    pub until_ms: Option<i64>,
    /// Remaining wait in ms for timed blocks.
    pub remaining_ms: Option<u64>,
}

/// Per-link candidate history with blocking and retry-escalation rules.
#[derive(Debug, Clone, Default)]
pub struct CandidateHistory {
    entries: Vec<HistoryEntry>,
    retry_streak: u32,
    blocked_forever: Option<CandidateResult>,
    escalated_until_ms: Option<i64>,
}

impl CandidateHistory {
    /// New empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an attempt outcome at `now_ms`.
    pub fn record(&mut self, result: CandidateResult, wait: Option<Duration>, now_ms: i64) {
        use CandidateResult as R;
        let wait_ms = wait.map(|w| w.as_millis() as u64);
        let until_ms = wait.map(|w| now_ms.saturating_add(w.as_millis() as i64));
        let entry = HistoryEntry {
            result,
            wait,
            until_ms,
            timestamp_ms: now_ms,
            message: None,
        };
        match result {
            R::PluginDefect | R::FatalError => {
                self.blocked_forever = Some(result);
            }
            R::AccountRequired => {
                self.blocked_forever = Some(result);
                self.entries.push(entry);
                return;
            }
            R::Finished
            | R::FinishedExists
            | R::Failed
            | R::FailedExists
            | R::OfflineTrusted
            | R::Skipped
            | R::Stopped => {
                self.entries.clear();
                self.retry_streak = 0;
                self.escalated_until_ms = None;
                if !matches!(result, R::PluginDefect | R::FatalError) {
                    self.blocked_forever = None;
                }
                return;
            }
            R::Retry | R::FailedIncomplete => {
                self.retry_streak += 1;
                self.entries.push(entry);
                if self.retry_streak > RETRY_ESCALATION_THRESHOLD {
                    self.retry_streak = 0;
                    let wait = TEMP_UNAVAILABLE_WAIT;
                    let until = now_ms.saturating_add(wait.as_millis() as i64);
                    self.escalated_until_ms = Some(until);
                    self.entries.push(HistoryEntry {
                        result: R::FileUnavailable,
                        wait: Some(wait),
                        until_ms: Some(until),
                        timestamp_ms: now_ms,
                        message: Some("retry escalation".to_string()),
                    });
                }
                return;
            }
            R::FileUnavailable | R::ConnectionIssues | R::HosterUnavailable => {
                // Resets the retry escalation counter (doc 06 §3.3).
                self.retry_streak = 0;
                self.entries.push(entry);
                return;
            }
            _ => {
                self.entries.push(entry);
                return;
            }
        }
        self.entries.push(entry);
        let _ = wait_ms;
    }

    /// True when `result` is a temporary timed block.
    #[must_use]
    fn is_timed_block(result: CandidateResult) -> bool {
        matches!(
            result,
            CandidateResult::FileUnavailable | CandidateResult::ConnectionIssues
        )
    }

    /// Current blocking outcome at `now_ms`, if any.
    #[must_use]
    pub fn blocking(&self, now_ms: i64) -> Option<BlockingOutcome> {
        if let Some(result) = self.blocked_forever {
            return Some(BlockingOutcome {
                result,
                until_ms: None,
                remaining_ms: None,
            });
        }
        let mut best: Option<i64> = None;
        for entry in &self.entries {
            if !Self::is_timed_block(entry.result) {
                continue;
            }
            let Some(until) = entry.until_ms else {
                continue;
            };
            if until > now_ms {
                best = Some(best.map_or(until, |b: i64| b.max(until)));
            }
        }
        if let Some(until) = self.escalated_until_ms {
            if until > now_ms {
                best = Some(best.map_or(until, |b| b.max(until)));
            }
        }
        best.map(|until| BlockingOutcome {
            result: CandidateResult::FileUnavailable,
            until_ms: Some(until),
            remaining_ms: Some((until - now_ms) as u64),
        })
    }

    /// True when the candidate is blocked at `now_ms`.
    #[must_use]
    pub fn is_blocked(&self, now_ms: i64) -> bool {
        self.blocking(now_ms).is_some()
    }

    /// Clear all history including permanent blocks.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.retry_streak = 0;
        self.blocked_forever = None;
        self.escalated_until_ms = None;
    }

    /// Number of consecutive `RETRY`/`FAILED_INCOMPLETE` outcomes since the last reset.
    #[must_use]
    pub fn retry_streak(&self) -> u32 {
        self.retry_streak
    }

    /// Recorded entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> Vec<HistoryEntry> {
        self.entries.iter().map(HistoryEntry::to_public).collect()
    }

    /// Permanent block result, if any.
    #[must_use]
    pub fn block_forever(&self) -> Option<CandidateResult> {
        self.blocked_forever
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{
        CandidateResult as R, HashKind, LinkStatus as L, SkipReason as S, VALUE_LOCAL_IO_ERROR,
        VALUE_NETWORK_IO_ERROR,
    };
    use rd_plugin_api::PluginError;

    fn wait_secs(w: Option<Duration>) -> Option<u64> {
        w.map(|d| d.as_secs())
    }

    #[test]
    fn classification_table_covers_every_row() {
        // (error, result, wait seconds)
        let cases: Vec<(PluginError, R, Option<u64>)> = vec![
            (PluginError::offline("x"), R::OfflineTrusted, None),
            (PluginError::file_not_found("x"), R::OfflineTrusted, None),
            (
                PluginError::new(PluginErrorKind::Retry, "x"),
                R::Retry,
                None,
            ),
            (
                PluginError::retry_with(RetryReason::ConnectionLoss, None, "x"),
                R::ConnectionIssues,
                Some(300),
            ),
            (
                PluginError::retry_with(RetryReason::TempUnavailable, None, "x"),
                R::FileUnavailable,
                Some(1800),
            ),
            (
                PluginError::retry_with(RetryReason::HosterUnavailable, None, "x"),
                R::HosterUnavailable,
                Some(3600),
            ),
            (PluginError::captcha_required("x"), R::Captcha, None),
            (PluginError::ip_blocked("x"), R::IpBlocked, Some(3600)),
            (
                PluginError::ip_blocked("x").with_value(5000),
                R::IpBlocked,
                Some(5),
            ),
            (
                PluginError::temp_unavailable("x"),
                R::FileUnavailable,
                Some(1800),
            ),
            (
                PluginError::temp_unavailable("x").with_value(7000),
                R::FileUnavailable,
                Some(7),
            ),
            (
                PluginError::hoster_temp_unavailable("x"),
                R::HosterUnavailable,
                Some(3600),
            ),
            (PluginError::premium_only("x"), R::AccountRequired, None),
            (
                PluginError::new(PluginErrorKind::PremiumOnly, "x").with_value(0),
                R::AccountUnavailable,
                None,
            ),
            (
                PluginError::new(PluginErrorKind::PremiumOnly, "x").with_value(1),
                R::AccountInvalid,
                None,
            ),
            (
                PluginError::new(PluginErrorKind::PremiumOnly, "x").with_value(99),
                R::AccountError,
                None,
            ),
            (PluginError::account_required("x"), R::AccountRequired, None),
            (PluginError::account_invalid("x"), R::AccountInvalid, None),
            (PluginError::already_exists("x"), R::FailedExists, None),
            (
                PluginError::download_incomplete("x"),
                R::FailedIncomplete,
                None,
            ),
            (
                PluginError::download_incomplete("x").with_value(VALUE_NETWORK_IO_ERROR),
                R::ConnectionIssues,
                Some(15),
            ),
            (PluginError::download_failed("x"), R::Failed, None),
            (
                PluginError::new(PluginErrorKind::DownloadFailed, "x")
                    .with_value(VALUE_LOCAL_IO_ERROR),
                R::Skipped,
                None,
            ),
            (
                PluginError::new(PluginErrorKind::DownloadFailed, "x")
                    .with_value(VALUE_NETWORK_IO_ERROR),
                R::ConnectionIssues,
                Some(15),
            ),
            (PluginError::fatal("x"), R::FatalError, None),
            (PluginError::defect("x"), R::PluginDefect, None),
            (PluginError::skipped(S::DiskFull), R::Skipped, None),
            (PluginError::skipped(S::NoAccount), R::AccountRequired, None),
            (
                PluginError::conditional_skip(rd_core::ConditionalSkipReason::MirrorLoading {
                    link_id: rd_core::LinkId(1),
                }),
                R::ConditionalSkipped,
                None,
            ),
            (
                PluginError::decrypter(rd_plugin_api::DecrypterRetryReason::Password, "x"),
                R::Skipped,
                None,
            ),
            (PluginError::stopped(), R::Stopped, None),
        ];
        for (err, expected, wait) in cases {
            let (result, actual_wait) = classify_result(&err);
            assert_eq!(result, expected, "kind {:?} value {}", err.kind, err.value);
            assert_eq!(
                wait_secs(actual_wait),
                wait,
                "kind {:?} value {}",
                err.kind,
                err.value
            );
        }
    }

    #[test]
    fn status_and_final_state_mapping_is_consistent() {
        assert_eq!(
            status_for_result(R::OfflineTrusted),
            L::ERROR_FILE_NOT_FOUND
        );
        assert_eq!(status_for_result(R::Failed), L::ERROR_DOWNLOAD_FAILED);
        assert_eq!(status_for_result(R::Skipped), L::empty());
        assert_eq!(status_for_result(R::Finished), L::FINISHED);
        assert_eq!(status_for_result(R::FatalError), L::ERROR_FATAL);
        assert_eq!(status_for_result(R::PluginDefect), L::ERROR_PLUGIN_DEFECT);
        assert_eq!(status_for_result(R::AccountRequired), L::ERROR_PREMIUM);
        assert_eq!(
            status_for_result(R::FileUnavailable),
            L::ERROR_TEMPORARILY_UNAVAILABLE
        );
        assert_eq!(
            status_for_result(R::HosterUnavailable),
            L::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE
        );
        assert_eq!(status_for_result(R::IpBlocked), L::ERROR_IP_BLOCKED);

        assert_eq!(
            classify_final_state(&R::Finished, None),
            Some(FinalLinkState::Finished)
        );
        assert_eq!(
            classify_final_state(
                &R::Finished,
                Some(&ChecksumOutcome::Match(HashKind::Sha256))
            ),
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        assert_eq!(
            classify_final_state(&R::Failed, None),
            Some(FinalLinkState::Failed)
        );
        assert_eq!(
            classify_final_state(
                &R::Failed,
                Some(&ChecksumOutcome::Mismatch {
                    kind: HashKind::Md5,
                    expected: "a".into(),
                    actual: "b".into()
                })
            ),
            Some(FinalLinkState::FailedChecksum(HashKind::Md5))
        );
        assert_eq!(
            classify_final_state(&R::FinishedExists, None),
            Some(FinalLinkState::FinishedMirror)
        );
        assert_eq!(
            classify_final_state(&R::FailedExists, None),
            Some(FinalLinkState::FailedExists)
        );
        assert_eq!(
            classify_final_state(&R::OfflineTrusted, None),
            Some(FinalLinkState::Offline)
        );
        assert_eq!(
            classify_final_state(&R::FatalError, None),
            Some(FinalLinkState::FailedFatal)
        );
        assert_eq!(
            classify_final_state(&R::PluginDefect, None),
            Some(FinalLinkState::PluginDefect)
        );
        assert_eq!(classify_final_state(&R::Retry, None), None);
        assert_eq!(classify_final_state(&R::Skipped, None), None);
        assert_eq!(classify_final_state(&R::Stopped, None), None);
    }

    #[test]
    fn http_error_helpers_classify_network_failures() {
        let err = HttpError::Timeout {
            phase: rd_http::TimeoutPhase::Read,
        };
        assert_eq!(classify_http_error(&err).0, R::ConnectionIssues);
        assert!(!is_offline_http_error(&err));
        let offline = HttpError::Network(NetworkKind::NoRoute);
        assert!(is_offline_http_error(&offline));
        assert_eq!(classify_http_error(&offline).0, R::ConnectionIssues);
        let url = url::Url::parse("https://e.test/x").unwrap();
        assert_eq!(
            classify_http_error(&HttpError::HttpStatus {
                status: 404,
                url: url.clone()
            })
            .0,
            R::OfflineTrusted
        );
        assert_eq!(
            classify_http_error(&HttpError::HttpStatus {
                status: 503,
                url: url.clone()
            })
            .0,
            R::Retry
        );
        assert_eq!(classify_http_error(&HttpError::Cancelled).0, R::Stopped);
        assert_eq!(
            classify_http_error(&HttpError::IncompleteBody {
                expected: 10,
                got: 4
            })
            .0,
            R::FailedIncomplete
        );
    }

    #[test]
    fn retry_streak_escalates_after_six_results_and_resets() {
        let mut h = CandidateHistory::new();
        let t0 = 1_000_000;
        for i in 0..5 {
            h.record(R::Retry, None, t0 + i);
            assert!(!h.is_blocked(t0 + i), "retry {i} must not block");
        }
        // 5 failed_incomplete + 1 retry = 6 combined -> escalate
        h.record(R::Retry, None, t0 + 10);
        let block = h.blocking(t0 + 10).expect("escalated block");
        assert_eq!(block.result, R::FileUnavailable);
        assert_eq!(block.remaining_ms, Some(30 * 60 * 1000));
        // still blocked just before expiry, free after
        assert!(h.is_blocked(t0 + 10 + 30 * 60 * 1000 - 1));
        assert!(!h.is_blocked(t0 + 10 + 30 * 60 * 1000));
    }

    #[test]
    fn retry_and_incomplete_combine_toward_escalation() {
        let mut h = CandidateHistory::new();
        for i in 0..3 {
            h.record(R::FailedIncomplete, None, i);
        }
        assert!(!h.is_blocked(10));
        for i in 3..6 {
            h.record(R::Retry, None, i);
        }
        assert_eq!(h.blocking(10).unwrap().result, R::FileUnavailable);
    }

    #[test]
    fn temporary_blocks_expire_and_non_wait_connection_issue_does_not_block() {
        let mut h = CandidateHistory::new();
        h.record(R::ConnectionIssues, None, 0);
        assert!(!h.is_blocked(0));
        let mut h = CandidateHistory::new();
        h.record(R::FileUnavailable, Some(TEMP_UNAVAILABLE_WAIT), 1000);
        assert!(h.is_blocked(2000));
        assert!(!h.is_blocked(1000 + 30 * 60 * 1000));
        let mut h = CandidateHistory::new();
        h.record(R::ConnectionIssues, Some(NETWORK_ISSUES_WAIT), 0);
        assert_eq!(h.blocking(1000).unwrap().remaining_ms, Some(14_000));
        assert!(!h.is_blocked(15_000));
    }

    #[test]
    fn permanent_blocks_and_streak_reset_rules() {
        let mut h = CandidateHistory::new();
        for result in [R::PluginDefect, R::FatalError, R::AccountRequired] {
            let mut h2 = CandidateHistory::new();
            h2.record(result, None, 0);
            let block = h2.blocking(i64::MAX / 2).expect("permanent block");
            assert_eq!(block.result, result);
            assert!(block.until_ms.is_none());
            h.record(R::Retry, None, 0);
        }
        // FILE_UNAVAILABLE / CONNECTION_ISSUES / HOSTER_UNAVAILABLE reset the streak
        for reset in [
            R::FileUnavailable,
            R::ConnectionIssues,
            R::HosterUnavailable,
        ] {
            let mut h = CandidateHistory::new();
            for i in 0..5 {
                h.record(R::Retry, None, i);
            }
            h.record(reset, None, 6);
            assert_eq!(h.retry_streak(), 0, "{reset:?} should reset");
            h.record(R::Retry, None, 7);
            assert!(!h.is_blocked(8), "{reset:?} must prevent escalation");
        }
        // terminal results clear history
        let mut h = CandidateHistory::new();
        h.record(R::Retry, None, 0);
        h.record(R::Finished, None, 1);
        assert!(h.entries().is_empty());
        assert!(!h.is_blocked(2));
        h.record(R::PluginDefect, None, 3);
        h.record(R::Stopped, None, 4);
        assert!(!h.is_blocked(5));
    }

    #[test]
    fn wait_values_prefer_plugin_wait_then_value_then_default() {
        let err = PluginError::temp_unavailable("x")
            .with_wait(Duration::from_secs(42))
            .with_value(1000);
        assert_eq!(classify_result(&err).1, Some(Duration::from_secs(42)));
        let err = PluginError::hoster_temp_unavailable("x").with_value(9000);
        assert_eq!(classify_result(&err).1, Some(Duration::from_secs(9)));
    }
}
