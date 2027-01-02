//! Account check plugin boundary and refresh policy helpers
//! (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §4).

use std::collections::BTreeMap;

use async_trait::async_trait;
use rd_core::{AccountError, AccountType};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::account::Account;
use crate::info::AccountInfo;

/// Result of one account check executed by a host plugin adapter.
#[derive(Debug, Clone, Default)]
pub struct CheckOutcome {
    /// Fresh account info when the check fetched it.
    pub info: Option<AccountInfo>,
    /// Explicit error reported by the plugin (`None`/`AccountError::None` = healthy).
    pub error: Option<AccountError>,
    pub error_string: Option<String>,
    /// Relative timeout for `TempDisabled`; `<= 0` uses the 5 min default.
    pub timeout_ms: i64,
    /// Account type reported by the plugin.
    pub account_type: Option<AccountType>,
    /// Account properties reported by the plugin.
    pub properties: BTreeMap<String, Value>,
}

impl CheckOutcome {
    /// Successful check with fresh info.
    pub fn info(info: AccountInfo) -> Self {
        Self {
            info: Some(info),
            ..Self::default()
        }
    }

    /// Failed check with an account error.
    pub fn failed(error: AccountError, message: Option<String>, timeout_ms: i64) -> Self {
        Self {
            info: None,
            error: Some(error),
            error_string: message,
            timeout_ms,
            ..Self::default()
        }
    }

    /// Info plus an explicit error (e.g. fetched info but logins invalid).
    pub fn info_with_error(
        info: AccountInfo,
        error: AccountError,
        message: Option<String>,
        timeout_ms: i64,
    ) -> Self {
        Self {
            info: Some(info),
            error: Some(error),
            error_string: message,
            timeout_ms,
            ..Self::default()
        }
    }
}

/// Account check adapter implemented by the host around `rd-plugin-api`.
#[async_trait]
pub trait AccountCheckerPlugin: Send + Sync {
    /// Runs one account check; must observe `cancel` at network boundaries.
    async fn check_account(&self, account: &Account, cancel: CancellationToken) -> CheckOutcome;

    /// False when no plugin is assigned for the hoster.
    fn plugin_exists(&self, _hoster: &str) -> bool {
        true
    }

    /// True for permanently offline plugins (their usage rules are removed).
    fn is_offline_plugin(&self, _hoster: &str) -> bool {
        false
    }
}

/// Legacy `AccountChecker.State`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckState {
    Waiting,
    Running,
    Checked,
    Abort,
}

impl CheckState {
    /// Event payload string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "WAITING",
            Self::Running => "RUNNING",
            Self::Checked => "CHECKED",
            Self::Abort => "ABORT",
        }
    }
}

/// Decides whether a refresh request enqueues a check; disabled accounts never check and
/// `force` bypasses every guard, including elapsed `TempDisabled` and refresh timeout.
pub fn should_enqueue(account: &Account, force: bool, now_ms: i64) -> bool {
    if !account.enabled {
        return false;
    }
    if force {
        return true;
    }
    let was_temp_disabled = account.error == Some(AccountError::TempDisabled);
    let resolved = account.resolved_error(now_ms);
    if was_temp_disabled && resolved.is_none() {
        return true;
    }
    match resolved {
        Some(AccountError::Invalid | AccountError::Expired | AccountError::TempDisabled) => false,
        _ => account.last_update <= 0 || account.refresh_timeout_reached(now_ms),
    }
}

/// Auto-refresh sweep candidate: enabled, valid, and refresh timeout reached.
pub fn auto_refresh_due(account: &Account, now_ms: i64) -> bool {
    account.enabled && account.is_valid_at(now_ms) && account.refresh_timeout_reached(now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Account, DEFAULT_REFRESH_TIMEOUT_MS, DEFAULT_TEMP_DISABLE_MS};
    use rd_core::AccountId;

    fn account() -> Account {
        Account::new(AccountId(1), "host.test", "u", "p", 0)
    }

    #[test]
    fn fresh_account_enqueues_and_fresh_check_skips_non_forced() {
        let mut a = account();
        let now = 1_000_000;
        assert!(should_enqueue(&a, false, now));
        a.last_update = now;
        assert!(!should_enqueue(&a, false, now + 1000));
        assert!(should_enqueue(&a, true, now + 1000));
        assert!(should_enqueue(&a, false, now + DEFAULT_REFRESH_TIMEOUT_MS));
    }

    #[test]
    fn invalid_expired_skip_unless_forced() {
        let mut a = account();
        let now = 1_000_000;
        a.set_error(AccountError::Invalid, 0, None, now);
        a.last_update = now - DEFAULT_REFRESH_TIMEOUT_MS * 2;
        assert!(!should_enqueue(&a, false, now));
        assert!(should_enqueue(&a, true, now));

        a.set_error(AccountError::Expired, 0, None, now);
        assert!(!should_enqueue(&a, false, now));
        assert!(should_enqueue(&a, true, now));

        // PluginError retries after refresh timeout only.
        let mut b = account();
        b.set_error(AccountError::PluginError, 0, None, now);
        b.last_update = now;
        assert!(!should_enqueue(&b, false, now + 1000));
        assert!(should_enqueue(&b, false, now + DEFAULT_REFRESH_TIMEOUT_MS));
    }

    #[test]
    fn temp_disabled_skips_while_active_and_rechecks_after_timeout() {
        let mut a = account();
        let now = 1_000_000;
        a.last_update = now;
        a.set_error(AccountError::TempDisabled, 0, Some("wait".into()), now);
        assert!(!should_enqueue(&a, false, now + 1));
        assert!(should_enqueue(&a, true, now + 1));
        // After the 5 min temp-disable timeout the account auto-rechecks despite refresh timeout.
        assert!(should_enqueue(&a, false, now + DEFAULT_TEMP_DISABLE_MS));
    }

    #[test]
    fn disabled_never_enqueues_even_when_forced() {
        let mut a = account();
        a.enabled = false;
        assert!(!should_enqueue(&a, false, 0));
        assert!(!should_enqueue(&a, true, 0));
    }

    #[test]
    fn auto_refresh_sweep_requires_enabled_valid_and_timeout_reached() {
        let mut a = account();
        let now = 1_000_000;
        assert!(auto_refresh_due(&a, now)); // never checked: last_update = 0 counts as reached
        a.last_update = now;
        assert!(!auto_refresh_due(&a, now + 1000));
        assert!(auto_refresh_due(&a, now + DEFAULT_REFRESH_TIMEOUT_MS));
        a.enabled = false;
        assert!(!auto_refresh_due(&a, now + DEFAULT_REFRESH_TIMEOUT_MS));
        a.enabled = true;
        a.set_error(AccountError::Invalid, 0, None, now);
        assert!(!auto_refresh_due(&a, now + DEFAULT_REFRESH_TIMEOUT_MS));
    }
}
