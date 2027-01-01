//! Runtime account model (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §2, §4).

use std::collections::BTreeMap;

use rd_core::{AccountError, AccountId, AccountType, PluginId};
use rd_security::SecretString;
use serde_json::{json, Value};

use crate::info::{AccountInfo, TRAFFIC_MAX_UNSET};

/// Default refresh timeout: 30 min.
pub const DEFAULT_REFRESH_TIMEOUT_MS: i64 = 30 * 60 * 1000;
/// Minimum refresh timeout: 5 min.
pub const MIN_REFRESH_TIMEOUT_MS: i64 = 5 * 60 * 1000;
/// Default temp-disable timeout on errors: 5 min (contract §6).
pub const DEFAULT_TEMP_DISABLE_MS: i64 = 5 * 60 * 1000;
/// `accounts.temp_disable_on_error_timeout_minutes` default (min 1).
pub const DEFAULT_TEMP_DISABLE_ON_ERROR_MINUTES: u32 = 5;
/// Legacy fallback key `general.account_temporarily_disabled_default_timeout_ms` (60 min).
pub const GENERAL_TEMP_DISABLED_DEFAULT_TIMEOUT_MS: i64 = 60 * 60 * 1000;
/// Auto-refresh scheduler first run delay: 1 min.
pub const AUTO_REFRESH_INITIAL_DELAY_MS: i64 = 60 * 1000;
/// Auto-refresh scheduler interval: 5 min.
pub const AUTO_REFRESH_INTERVAL_MS: i64 = 5 * 60 * 1000;

/// Property key for per-account refresh timeout override.
pub const PROPERTY_REFRESH_TIMEOUT: &str = "PROPERTY_REFRESH_TIMEOUT";
/// Property key for stored account type.
pub const PROPERTY_ACCOUNT_TYPE: &str = "ACCOUNT_TYPE";
/// Property key for last valid premium expiry.
pub const PROPERTY_VALID_UNTIL: &str = "VALID_UNTIL";

/// Parses a legacy account type string (case-insensitive).
pub fn parse_account_type(raw: &str) -> Option<AccountType> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "FREE" => Some(AccountType::Free),
        "PREMIUM" => Some(AccountType::Premium),
        "LIFETIME" => Some(AccountType::Lifetime),
        "UNKNOWN" => Some(AccountType::Unknown),
        _ => None,
    }
}

/// Display label for account type default status text.
pub fn account_type_label(t: AccountType) -> &'static str {
    match t {
        AccountType::Free => "Free",
        AccountType::Premium => "Premium",
        AccountType::Lifetime => "Lifetime",
        AccountType::Unknown => "Unknown",
    }
}

/// An account entry in the registry.
#[derive(Debug)]
pub struct Account {
    pub id: AccountId,
    pub hoster: String,
    pub plugin_id: Option<PluginId>,
    pub user: String,
    pub pass: SecretString,
    pub enabled: bool,
    pub active: bool,
    pub concurrent_use_possible: bool,
    pub max_downloads: i32,
    pub account_type: AccountType,
    pub error: Option<AccountError>,
    pub error_string: Option<String>,
    pub tmp_disabled_timeout: i64,
    pub refresh_timeout_ms: Option<i64>,
    pub info: Option<AccountInfo>,
    pub properties: BTreeMap<String, Value>,
    pub hoster_history: Vec<String>,
    pub checking: bool,
    pub last_update: i64,
    pub created: i64,
    pub modified: i64,
}

impl Clone for Account {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            hoster: self.hoster.clone(),
            plugin_id: self.plugin_id.clone(),
            user: self.user.clone(),
            pass: SecretString::new(self.pass.expose_secret().to_owned()),
            enabled: self.enabled,
            active: self.active,
            concurrent_use_possible: self.concurrent_use_possible,
            max_downloads: self.max_downloads,
            account_type: self.account_type,
            error: self.error,
            error_string: self.error_string.clone(),
            tmp_disabled_timeout: self.tmp_disabled_timeout,
            refresh_timeout_ms: self.refresh_timeout_ms,
            info: self.info.clone(),
            properties: self.properties.clone(),
            hoster_history: self.hoster_history.clone(),
            checking: self.checking,
            last_update: self.last_update,
            created: self.created,
            modified: self.modified,
        }
    }
}

impl Account {
    /// Creates an enabled account; hoster is lowercased, user/pass trimmed.
    pub fn new(
        id: AccountId,
        hoster: impl Into<String>,
        user: impl Into<String>,
        pass: impl Into<String>,
        now_ms: i64,
    ) -> Self {
        Self {
            id,
            hoster: hoster.into().trim().to_ascii_lowercase(),
            plugin_id: None,
            user: user.into().trim().to_string(),
            pass: SecretString::new(pass.into().trim().to_string()),
            enabled: true,
            active: false,
            concurrent_use_possible: true,
            max_downloads: 0,
            account_type: AccountType::Unknown,
            error: None,
            error_string: None,
            tmp_disabled_timeout: -1,
            refresh_timeout_ms: None,
            info: None,
            properties: BTreeMap::new(),
            hoster_history: Vec::new(),
            checking: false,
            last_update: 0,
            created: now_ms,
            modified: now_ms,
        }
    }

    /// Sets the plugin id assigned to this account.
    pub fn with_plugin_id(mut self, plugin_id: PluginId) -> Self {
        self.plugin_id = Some(plugin_id);
        self
    }

    /// Sets the stored account type and mirrors it into `ACCOUNT_TYPE`.
    pub fn set_account_type(&mut self, account_type: AccountType) {
        self.account_type = account_type;
        self.properties.insert(
            PROPERTY_ACCOUNT_TYPE.to_string(),
            json!(format!("{account_type:?}")),
        );
    }

    /// Effective account type: stored field/property, else derived from `AccountInfo`.
    pub fn type_at(&self, now_ms: i64) -> AccountType {
        if self.account_type != AccountType::Unknown {
            return self.account_type;
        }
        if let Some(t) = self
            .properties
            .get(PROPERTY_ACCOUNT_TYPE)
            .and_then(|v| v.as_str())
            .and_then(parse_account_type)
        {
            if t != AccountType::Unknown {
                return t;
            }
        }
        self.info
            .as_ref()
            .map(|i| i.derived_type(now_ms))
            .unwrap_or(AccountType::Unknown)
    }

    /// Read-only error resolution: `TempDisabled` resolves to `None` once its timeout elapsed.
    pub fn resolved_error(&self, now_ms: i64) -> Option<AccountError> {
        match self.error {
            Some(AccountError::TempDisabled) => {
                if self.tmp_disabled_timeout < 0 || now_ms < self.tmp_disabled_timeout {
                    Some(AccountError::TempDisabled)
                } else {
                    None
                }
            }
            other => other,
        }
    }

    /// Lazily clears an elapsed `TempDisabled` timeout. Returns `(resolved error, changed)`.
    pub fn resolve_error(&mut self, now_ms: i64) -> (Option<AccountError>, bool) {
        if self.error == Some(AccountError::TempDisabled)
            && (self.tmp_disabled_timeout < 0 || now_ms >= self.tmp_disabled_timeout)
        {
            self.error = None;
            self.error_string = None;
            self.tmp_disabled_timeout = -1;
            self.modified = now_ms;
            return (None, true);
        }
        (self.resolved_error(now_ms), false)
    }

    /// Valid for selection: no error or `TempDisabled` (active or elapsed).
    pub fn is_valid_at(&self, now_ms: i64) -> bool {
        !matches!(
            self.resolved_error(now_ms),
            Some(AccountError::Invalid | AccountError::Expired | AccountError::PluginError)
        )
    }

    /// True while an active `TempDisabled` timeout is running.
    pub fn is_temp_disabled(&self, now_ms: i64) -> bool {
        self.resolved_error(now_ms) == Some(AccountError::TempDisabled)
    }

    /// True when the error or info marks the account expired.
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        self.resolved_error(now_ms) == Some(AccountError::Expired)
            || self.info.as_ref().is_some_and(|i| i.is_expired(now_ms))
    }

    /// Stores a new `AccountInfo` on a successful check.
    pub fn set_account_info(&mut self, mut info: AccountInfo, now_ms: i64) {
        info.last_valid_until = self.info.as_ref().map(|i| i.valid_until).unwrap_or(-1);
        let multihost = std::mem::take(&mut info.multihost);
        info.set_multihost(multihost);
        let existing_type = self.type_at(now_ms);
        let effective = if existing_type != AccountType::Unknown {
            existing_type
        } else {
            info.derived_type(now_ms)
        };
        if info.status.is_none() {
            info.status = Some(format!("{} Account", account_type_label(effective)));
        }
        if effective.is_premium() && !info.is_expired(now_ms) && info.valid_until > 0 {
            self.properties
                .insert(PROPERTY_VALID_UNTIL.to_string(), json!(info.valid_until));
        }
        self.info = Some(info);
        self.last_update = now_ms;
        self.modified = now_ms;
    }

    /// Last valid premium expiry stored in `VALID_UNTIL`.
    pub fn valid_premium_until(&self) -> Option<i64> {
        self.properties
            .get(PROPERTY_VALID_UNTIL)
            .and_then(|v| v.as_i64())
            .filter(|v| *v > 0)
    }

    /// Applies an error transition. Returns `true` when the error value changed.
    pub fn set_error(
        &mut self,
        error: AccountError,
        timeout_ms: i64,
        error_string: Option<String>,
        now_ms: i64,
    ) -> bool {
        let new_error = if error == AccountError::None {
            None
        } else {
            Some(error)
        };
        let new_string = if new_error.is_none() {
            None
        } else {
            error_string
        };
        let same_error = self.error == new_error;
        let same_string = self.error_string == new_string;
        if same_error && (new_error.is_none() || same_string) {
            if new_error == Some(AccountError::TempDisabled) {
                // Re-setting TempDisabled applies the new timeout even when the error is unchanged.
                let timeout = if timeout_ms > 0 {
                    timeout_ms
                } else {
                    DEFAULT_TEMP_DISABLE_MS
                };
                self.tmp_disabled_timeout = now_ms.saturating_add(timeout);
            }
            return false;
        }
        if new_error == Some(AccountError::TempDisabled) {
            let timeout = if timeout_ms > 0 {
                timeout_ms
            } else {
                DEFAULT_TEMP_DISABLE_MS
            };
            self.tmp_disabled_timeout = now_ms.saturating_add(timeout);
        } else {
            self.tmp_disabled_timeout = -1;
        }
        self.error = new_error;
        self.error_string = new_string;
        self.modified = now_ms;
        true
    }

    /// Sets `TempDisabled` with an absolute deadline (epoch ms).
    pub fn set_temp_disabled_until(
        &mut self,
        until_ms: i64,
        error_string: Option<String>,
        now_ms: i64,
    ) -> bool {
        let changed = self.error != Some(AccountError::TempDisabled)
            || self.tmp_disabled_timeout != until_ms
            || self.error_string != error_string;
        self.error = Some(AccountError::TempDisabled);
        self.error_string = error_string;
        self.tmp_disabled_timeout = until_ms;
        self.modified = now_ms;
        changed
    }

    /// Toggles `enabled`. Enabling a previously invalid/expired account resets `last_update`
    /// and returns `true` when the caller must force a re-check.
    pub fn set_enabled(&mut self, enabled: bool, now_ms: i64) -> bool {
        if self.enabled == enabled {
            return false;
        }
        self.enabled = enabled;
        self.modified = now_ms;
        if !enabled {
            self.active = false;
            return false;
        }
        let invalid = matches!(
            self.resolved_error(now_ms),
            Some(AccountError::Invalid | AccountError::Expired)
        ) || self.info.as_ref().is_some_and(|i| i.is_expired(now_ms));
        if invalid {
            self.last_update = 0;
            true
        } else {
            false
        }
    }

    /// Updates credentials; returns `true` when user or password changed. On change the
    /// account info, update time and properties are reset.
    pub fn set_credentials(
        &mut self,
        user: Option<String>,
        pass: Option<SecretString>,
        now_ms: i64,
    ) -> bool {
        let new_user = user.map(|u| u.trim().to_string());
        let new_pass = pass.map(|p| SecretString::new(p.expose_secret().trim().to_string()));
        let user_changed = new_user.as_deref().is_some_and(|u| u != self.user);
        let pass_changed = new_pass
            .as_ref()
            .is_some_and(|p| p.expose_secret() != self.pass.expose_secret());
        if !user_changed && !pass_changed {
            return false;
        }
        if let Some(u) = new_user {
            if user_changed {
                self.user = u;
            }
        }
        if let Some(p) = new_pass {
            if pass_changed {
                self.pass = p;
            }
        }
        self.info = None;
        self.last_update = 0;
        self.checking = false;
        self.properties.clear();
        self.modified = now_ms;
        true
    }

    /// Effective refresh timeout in ms (default 30 min, min 5 min, shrunk to remaining validity).
    pub fn get_refresh_timeout(&self, now_ms: i64) -> i64 {
        let from_property = self
            .properties
            .get(PROPERTY_REFRESH_TIMEOUT)
            .and_then(|v| v.as_i64());
        let configured = self
            .refresh_timeout_ms
            .or(from_property)
            .unwrap_or(DEFAULT_REFRESH_TIMEOUT_MS);
        let base = if configured <= 0 {
            DEFAULT_REFRESH_TIMEOUT_MS
        } else {
            configured
        };
        let timeout = base.max(MIN_REFRESH_TIMEOUT_MS);
        let Some(info) = &self.info else {
            return timeout;
        };
        if info.is_expired(now_ms) || info.valid_until < 0 {
            return timeout;
        }
        let remaining = (info.valid_until - now_ms).max(0);
        timeout.min(remaining)
    }

    /// True when the account was never checked or its refresh timeout elapsed.
    pub fn refresh_timeout_reached(&self, now_ms: i64) -> bool {
        self.last_update <= 0 || now_ms - self.last_update >= self.get_refresh_timeout(now_ms)
    }

    /// Applies the out-of-traffic gate: `traffic_left <= 0` (non-special, non-unlimited)
    /// temp-disables the account until `traffic_reset_time` when in the future, else 5 min.
    /// Clears a temp disable when traffic is restored.
    pub fn update_traffic(&mut self, now_ms: i64) -> bool {
        let out_of_traffic = self.info.as_ref().is_some_and(|i| i.is_out_of_traffic());
        if out_of_traffic {
            let reset = self
                .info
                .as_ref()
                .map(|i| i.traffic_reset_time)
                .unwrap_or(-1);
            let until = if reset > now_ms {
                reset
            } else {
                now_ms.saturating_add(DEFAULT_TEMP_DISABLE_MS)
            };
            return self.set_temp_disabled_until(
                until,
                Some("no traffic left".to_string()),
                now_ms,
            );
        }
        if self.error == Some(AccountError::TempDisabled) {
            return self.set_error(AccountError::None, 0, None, now_ms);
        }
        false
    }

    /// Max simultaneous downloads mapped for the cross-service cache snapshot.
    pub fn max_simultaneous_downloads(&self) -> Option<u32> {
        if self.max_downloads >= 1 {
            Some(self.max_downloads as u32)
        } else {
            None
        }
    }

    /// Builds the simplified cross-service `rd_core::Account` snapshot.
    pub fn to_core_account(&self, now_ms: i64) -> rd_core::Account {
        let resolved = self.resolved_error(now_ms);
        let info = self.info.as_ref();
        let core_info = rd_core::AccountInfo {
            hoster: self.hoster.clone(),
            account_type: self.type_at(now_ms),
            valid: self.is_valid_at(now_ms),
            error: resolved.unwrap_or(AccountError::None),
            error_string: self.error_string.clone(),
            status_string: info.and_then(|i| i.status.clone()),
            traffic_left: info.and_then(|i| i.traffic_left),
            traffic_max: info.and_then(|i| {
                (!i.is_unlimited_traffic() || i.traffic_max != TRAFFIC_MAX_UNSET)
                    .then(|| i.get_traffic_max())
            }),
            traffic_refill: info.is_some_and(|i| i.traffic_refill),
            traffic_reset_time: info.map(|i| i.traffic_reset_time).filter(|t| *t >= 0),
            valid_until: info.map(|i| i.valid_until),
            tmp_disabled_until: (self.error == Some(AccountError::TempDisabled)
                && self.tmp_disabled_timeout >= 0)
                .then_some(self.tmp_disabled_timeout),
            max_simultaneous_downloads: self.max_simultaneous_downloads(),
            concurrent_use_possible: self.concurrent_use_possible,
            account_balance: info.map(|i| i.balance).filter(|b| *b >= 0.0),
            balance_currency: info.and_then(|i| i.currency.clone()),
            supported_hosts: info
                .map(|i| i.working_multihost_hosts())
                .unwrap_or_default(),
            last_checked: (self.last_update > 0).then_some(self.last_update),
        };
        rd_core::Account {
            id: self.id,
            hoster: self.hoster.clone(),
            username: self.user.clone(),
            enabled: self.enabled,
            info: core_info,
            properties: self.properties.clone(),
            created: self.created,
            modified: self.modified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{MultiHostHost, MultiHostHostStatus};
    use rd_core::FixedClock;

    fn acc(id: u64) -> Account {
        Account::new(AccountId(id), "Host.Test", " alice ", " secret ", 1_000)
    }

    #[test]
    fn constructor_trims_and_lowercases() {
        let a = acc(1);
        assert_eq!(a.hoster, "host.test");
        assert_eq!(a.user, "alice");
        assert_eq!(a.pass.expose_secret(), "secret");
        assert!(format!("{a:?}").contains("[redacted]"));
        assert!(!format!("{a:?}").contains("secret"));
        assert!(a.enabled);
        assert!(a.concurrent_use_possible);
        assert_eq!(a.tmp_disabled_timeout, -1);
    }

    #[test]
    fn set_error_temp_disable_and_clear() {
        let mut a = acc(1);
        let now = 10_000;
        assert!(a.set_error(AccountError::Invalid, 0, Some("bad".into()), now));
        assert_eq!(a.error, Some(AccountError::Invalid));
        assert_eq!(a.tmp_disabled_timeout, -1);
        assert!(!a.set_error(AccountError::Invalid, 0, Some("bad".into()), now));

        assert!(a.set_error(AccountError::TempDisabled, 0, Some("wait".into()), now));
        assert_eq!(a.tmp_disabled_timeout, now + DEFAULT_TEMP_DISABLE_MS);
        assert_eq!(a.resolved_error(now + 1), Some(AccountError::TempDisabled));
        assert_eq!(a.resolved_error(now + DEFAULT_TEMP_DISABLE_MS), None);

        // Re-setting TempDisabled with a new timeout applies it even though the error is unchanged.
        assert!(!a.set_error(AccountError::TempDisabled, 60_000, Some("wait".into()), now));
        assert_eq!(a.tmp_disabled_timeout, now + 60_000);

        // Non-TempDisabled clears the timeout.
        assert!(a.set_error(AccountError::Expired, 0, None, now));
        assert_eq!(a.tmp_disabled_timeout, -1);
        assert_eq!(a.error_string, None);

        // Lazy clear mutates and reports changed.
        assert!(a.set_error(AccountError::TempDisabled, 5_000, None, now));
        let (err, changed) = a.resolve_error(now + 5_000);
        assert_eq!(err, None);
        assert!(changed);
        assert_eq!(a.error, None);
        assert_eq!(a.tmp_disabled_timeout, -1);
        assert!(!a.resolve_error(now + 6_000).1);
    }

    #[test]
    fn validity_and_type_derivation() {
        let mut a = acc(1);
        let now = 50_000;
        assert!(a.is_valid_at(now));
        assert_eq!(a.type_at(now), AccountType::Unknown);

        let mut info = AccountInfo::default();
        info.valid_until = 100_000;
        a.set_account_info(info, now);
        assert_eq!(a.type_at(now), AccountType::Premium);
        assert_eq!(
            a.info.as_ref().unwrap().status.as_deref(),
            Some("Premium Account")
        );
        assert_eq!(a.valid_premium_until(), Some(100_000));

        // Another info keeps previous valid_until as last_valid_until.
        let mut expired = AccountInfo::default();
        expired.valid_until = 0;
        a.set_account_info(expired, now);
        assert!(a.is_expired_at(now));
        let latest = a.info.as_ref().unwrap();
        assert_eq!(latest.last_valid_until, 100_000);
        assert!(latest.is_expired(now));
        assert_eq!(a.valid_premium_until(), Some(100_000));

        // Lifetime is premium too.
        let mut b = acc(2);
        b.set_account_type(AccountType::Lifetime);
        let mut info = AccountInfo::default();
        info.valid_until = 200_000;
        b.set_account_info(info, now);
        assert_eq!(b.type_at(now), AccountType::Lifetime);
        assert_eq!(b.valid_premium_until(), Some(200_000));
    }

    #[test]
    fn refresh_timeout_default_floor_and_validity_shrink() {
        let mut a = acc(1);
        let now = 1_000_000;
        assert_eq!(a.get_refresh_timeout(now), DEFAULT_REFRESH_TIMEOUT_MS);
        a.refresh_timeout_ms = Some(60_000);
        assert_eq!(a.get_refresh_timeout(now), MIN_REFRESH_TIMEOUT_MS);
        a.refresh_timeout_ms = Some(-1);
        assert_eq!(a.get_refresh_timeout(now), DEFAULT_REFRESH_TIMEOUT_MS);
        a.refresh_timeout_ms = None;
        a.properties
            .insert(PROPERTY_REFRESH_TIMEOUT.to_string(), json!(20 * 60 * 1000));
        assert_eq!(a.get_refresh_timeout(now), 20 * 60 * 1000);

        // Remaining validity shrinks the timeout.
        let mut a = acc(2);
        let mut info = AccountInfo::default();
        info.valid_until = now + 60_000;
        a.set_account_info(info, now);
        assert_eq!(a.get_refresh_timeout(now), 60_000);
        assert!(!a.refresh_timeout_reached(now + 1_000));
        // Remaining validity shrinks the timeout to zero at expiry.
        assert!(a.refresh_timeout_reached(now + 60_000));
    }

    #[test]
    fn traffic_gate_temp_disables_until_reset_or_default() {
        let now = 10_000_000;
        // unlimited: never disabled
        let mut a = acc(1);
        let mut info = AccountInfo::default();
        info.traffic_left = None;
        a.set_account_info(info, now);
        assert!(!a.update_traffic(now));
        assert_eq!(a.error, None);

        // 0 traffic with future reset -> disabled until reset
        let mut a = acc(2);
        let mut info = AccountInfo::default();
        info.traffic_left = Some(0);
        info.traffic_reset_time = now + 60_000;
        a.set_account_info(info, now);
        assert!(a.update_traffic(now));
        assert_eq!(a.error, Some(AccountError::TempDisabled));
        assert_eq!(a.tmp_disabled_timeout, now + 60_000);
        assert!(a.is_temp_disabled(now));
        assert!(a.is_valid_at(now));

        // 0 traffic with past/unknown reset -> 5 min default
        let mut b = acc(3);
        let mut info = AccountInfo::default();
        info.traffic_left = Some(0);
        info.traffic_reset_time = now - 1;
        b.set_account_info(info, now);
        assert!(b.update_traffic(now));
        assert_eq!(b.tmp_disabled_timeout, now + DEFAULT_TEMP_DISABLE_MS);

        // negative (overdrawn) -> same gate
        let mut c = acc(4);
        let mut info = AccountInfo::default();
        info.traffic_left = Some(-100);
        c.set_account_info(info, now);
        assert!(c.update_traffic(now));
        assert_eq!(c.error, Some(AccountError::TempDisabled));

        // special traffic ignores empty traffic
        let mut d = acc(5);
        let mut info = AccountInfo::default();
        info.traffic_left = Some(0);
        info.special_traffic = true;
        d.set_account_info(info, now);
        assert!(!d.update_traffic(now));
        assert_eq!(d.error, None);

        // traffic restored clears temp disable
        let mut info = AccountInfo::default();
        info.traffic_left = Some(500);
        b.set_account_info(info, now + 1);
        assert!(b.update_traffic(now + 1));
        assert_eq!(b.error, None);
    }

    #[test]
    fn enabled_toggle_resets_update_time_only_when_invalid() {
        let mut a = acc(1);
        let now = 5_000;
        a.last_update = now;
        assert!(!a.set_enabled(false, now));
        assert!(!a.enabled);
        assert!(!a.set_enabled(true, now));
        assert!(a.enabled);

        a.last_update = now;
        a.set_error(AccountError::Expired, 0, None, now);
        assert!(!a.set_enabled(false, now));
        assert!(a.set_enabled(true, now));
        assert_eq!(a.last_update, 0);
        assert!(!a.set_enabled(true, now));
    }

    #[test]
    fn credentials_change_resets_info() {
        let mut a = acc(1);
        let mut info = AccountInfo::default();
        info.valid_until = 99_000;
        a.set_account_info(info, 10);
        a.properties.insert("k".into(), json!(1));
        assert!(!a.set_credentials(Some("alice".into()), Some(SecretString::from("secret")), 20));
        assert!(a.info.is_some());
        assert!(a.set_credentials(Some("bob".into()), None, 20));
        assert_eq!(a.user, "bob");
        assert!(a.info.is_none());
        assert_eq!(a.last_update, 0);
        assert!(a.properties.is_empty());
    }

    #[test]
    fn core_snapshot_conversion() {
        let mut a = acc(1);
        let now = 10_000;
        let mut info = AccountInfo::default();
        info.traffic_left = Some(123);
        info.valid_until = now + 100_000;
        info.multihost = vec![MultiHostHost::new(
            "m.test",
            vec!["host.test".into()],
            MultiHostHostStatus::Working,
        )];
        a.set_account_info(info, now);
        a.max_downloads = 3;
        let core = a.to_core_account(now);
        assert_eq!(core.id, AccountId(1));
        assert_eq!(core.info.account_type, AccountType::Premium);
        assert!(core.info.valid);
        assert_eq!(core.info.traffic_left, Some(123));
        assert_eq!(core.info.supported_hosts, vec!["host.test".to_string()]);
        assert_eq!(core.info.max_simultaneous_downloads, Some(3));
        assert_eq!(core.info.last_checked, Some(now));
        let _ = FixedClock::new(now);
    }
}
