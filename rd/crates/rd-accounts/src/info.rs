//! Plugin-produced account snapshot (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §3).

use rd_core::{AccountInfoPatch, AccountType};
use serde::{Deserialize, Serialize};

/// `traffic_max` value when no explicit maximum was reported.
pub const TRAFFIC_MAX_UNSET: i64 = -1;
/// `traffic_reset_time` value when the reset timestamp is unknown.
pub const TRAFFIC_RESET_UNKNOWN: i64 = -1;
/// `valid_until` value meaning "never expires".
pub const VALID_UNTIL_NEVER: i64 = -1;
/// `balance` value when no balance was reported.
pub const BALANCE_UNSET: f64 = -1.0;
/// Maximum `unavailable_until` duration (5 min, legacy `MultiHostHost.MAX_UNAVAILABLE_TIME`).
pub const MAX_UNAVAILABLE_MS: i64 = 5 * 60 * 1000;

/// Legacy `MultiHostHost.MultihosterHostStatus`. Only `Working`/`WorkingUnstable` enter
/// the multihost host cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MultiHostHostStatus {
    Working,
    WorkingUnstable,
    DeactivatedJdownloader,
    DeactivatedJdownloaderUnsupported,
    DeactivatedJdownloaderNotAllowedByOriginalPlugin,
    DeactivatedMultihost,
    DeactivatedMultihostNotForThisAccountType,
    /// Unknown/missing status; never registered in the host cache.
    #[default]
    Unknown,
}

impl MultiHostHostStatus {
    /// True for `Working` and `WorkingUnstable`, the only statuses that count as supported.
    pub fn is_working(self) -> bool {
        matches!(self, Self::Working | Self::WorkingUnstable)
    }
}

/// One multihost entry reported by a multihost plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiHostHost {
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub status: MultiHostHostStatus,
    #[serde(default)]
    pub status_text: Option<String>,
    #[serde(default)]
    pub unavailable_status_text: Option<String>,
    #[serde(default)]
    pub unavailable_until: Option<i64>,
    #[serde(default)]
    pub is_unlimited_traffic: Option<bool>,
    #[serde(default)]
    pub is_unlimited_links: Option<bool>,
    #[serde(default)]
    pub traffic_left: Option<i64>,
    #[serde(default)]
    pub traffic_max: Option<i64>,
    #[serde(default)]
    pub links_left: Option<i64>,
    #[serde(default)]
    pub links_max: Option<i64>,
    #[serde(default)]
    pub traffic_calculation_factor_percent: Option<i16>,
    #[serde(default)]
    pub max_chunks: Option<i32>,
    #[serde(default)]
    pub max_downloads: Option<i32>,
    #[serde(default)]
    pub resume: Option<bool>,
}

impl MultiHostHost {
    /// Creates an entry for `name` supporting the given domains.
    pub fn new(name: impl Into<String>, domains: Vec<String>, status: MultiHostHostStatus) -> Self {
        let name = name.into();
        let domains = if domains.is_empty() {
            vec![name.clone()]
        } else {
            domains
        };
        Self {
            name,
            domains,
            enabled: None,
            status,
            status_text: None,
            unavailable_status_text: None,
            unavailable_until: None,
            is_unlimited_traffic: None,
            is_unlimited_links: None,
            traffic_left: None,
            traffic_max: None,
            links_left: None,
            links_max: None,
            traffic_calculation_factor_percent: None,
            max_chunks: None,
            max_downloads: None,
            resume: None,
        }
    }

    /// All lowercase domains this entry covers; includes `name` as fallback.
    pub fn host_domains(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .domains
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        if out.is_empty() {
            let n = self
                .name
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !n.is_empty() {
                out.push(n);
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Sets `unavailable_until` as `now + duration_ms`, clamped to 5 minutes.
    pub fn set_unavailable_duration(&mut self, now_ms: i64, duration_ms: i64) {
        let clamped = duration_ms.clamp(0, MAX_UNAVAILABLE_MS);
        self.unavailable_until = Some(now_ms.saturating_add(clamped));
    }

    /// `enabled` overridden by the account property `multihost_<domain>_enabled`.
    pub fn is_enabled_for_domain(
        &self,
        account_properties: &std::collections::BTreeMap<String, serde_json::Value>,
        domain: &str,
    ) -> bool {
        let key = format!("multihost_{}_enabled", domain.to_ascii_lowercase());
        if let Some(v) = account_properties.get(&key).and_then(|v| v.as_bool()) {
            return v;
        }
        self.enabled.unwrap_or(true)
    }

    /// True when this entry counts as working and its domain is enabled for the account.
    pub fn is_supported_for(
        &self,
        account_properties: &std::collections::BTreeMap<String, serde_json::Value>,
        domain: &str,
    ) -> bool {
        self.status.is_working() && self.is_enabled_for_domain(account_properties, domain)
    }
}

fn default_traffic_max() -> i64 {
    TRAFFIC_MAX_UNSET
}
fn default_minus_one() -> i64 {
    -1
}
fn default_true() -> bool {
    true
}
fn default_balance() -> f64 {
    BALANCE_UNSET
}

/// Account check result. `traffic_left = None` means unlimited traffic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountInfo {
    /// `None` = unlimited traffic; negative = overdrawn; `Some(0)` = empty.
    #[serde(default)]
    pub traffic_left: Option<i64>,
    /// Explicit traffic maximum (`-1` unset).
    #[serde(default = "default_traffic_max")]
    pub traffic_max: i64,
    /// Epoch ms when traffic refills (`-1` unknown).
    #[serde(default = "default_minus_one")]
    pub traffic_reset_time: i64,
    /// Periodic traffic refill expected.
    #[serde(default = "default_true")]
    pub traffic_refill: bool,
    /// Traffic ignored for downloads (zero traffic does not temp-disable).
    #[serde(default)]
    pub special_traffic: bool,
    /// `-1` never, `0` expired, other negative expired, positive epoch ms.
    #[serde(default = "default_minus_one")]
    pub valid_until: i64,
    #[serde(default = "default_minus_one")]
    pub last_valid_until: i64,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default = "default_balance")]
    pub balance: f64,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default = "default_minus_one")]
    pub files_num: i64,
    #[serde(default = "default_minus_one")]
    pub premium_points: i64,
    #[serde(default = "default_minus_one")]
    pub used_space: i64,
    #[serde(default)]
    pub create_time: i64,
    #[serde(default)]
    pub multihost: Vec<MultiHostHost>,
}

impl Default for AccountInfo {
    fn default() -> Self {
        Self {
            traffic_left: None,
            traffic_max: TRAFFIC_MAX_UNSET,
            traffic_reset_time: TRAFFIC_RESET_UNKNOWN,
            traffic_refill: true,
            special_traffic: false,
            valid_until: VALID_UNTIL_NEVER,
            last_valid_until: VALID_UNTIL_NEVER,
            status: None,
            balance: BALANCE_UNSET,
            currency: None,
            files_num: -1,
            premium_points: -1,
            used_space: -1,
            create_time: 0,
            multihost: Vec::new(),
        }
    }
}

impl AccountInfo {
    /// `None` traffic means unlimited.
    pub fn is_unlimited_traffic(&self) -> bool {
        self.traffic_left.is_none()
    }

    /// Numeric traffic left; returns `0` when unlimited. Check `is_unlimited_traffic()` first.
    pub fn traffic_left(&self) -> i64 {
        self.traffic_left.unwrap_or(0)
    }

    /// `max(traffic_left, traffic_max)`; may be `-1` when unset and overdrawn.
    pub fn get_traffic_max(&self) -> i64 {
        self.traffic_left().max(self.traffic_max)
    }

    /// True when traffic is tracked and exhausted (`<= 0`), ignoring special traffic.
    pub fn is_out_of_traffic(&self) -> bool {
        !self.special_traffic && !self.is_unlimited_traffic() && self.traffic_left() <= 0
    }

    /// `-1` never expires; `0` or any other negative is expired; positive expires at `< now`.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        let v = self.valid_until;
        if v == VALID_UNTIL_NEVER {
            false
        } else if v <= 0 {
            true
        } else {
            v < now_ms
        }
    }

    /// Traffic refill expected.
    pub fn is_traffic_refill(&self) -> bool {
        self.traffic_refill
    }

    /// Special traffic flag.
    pub fn is_special_traffic(&self) -> bool {
        self.special_traffic
    }

    /// Sets `traffic_left` (`None` = unlimited).
    pub fn set_traffic_left(&mut self, traffic_left: Option<i64>) {
        self.traffic_left = traffic_left;
    }

    /// Sets explicit traffic max, clamping to `>= 0`.
    pub fn set_traffic_max(&mut self, traffic_max: i64) {
        self.traffic_max = traffic_max.max(0);
    }

    /// Sets `traffic_reset_time`, logging (without failing) when it is in the past.
    pub fn set_traffic_reset_time(&mut self, timestamp: i64, now_ms: i64) {
        if timestamp != TRAFFIC_RESET_UNKNOWN && timestamp < now_ms {
            tracing::info!(timestamp, "account traffic reset time is in the past");
        }
        self.traffic_reset_time = timestamp;
    }

    /// Server-clock variant of `set_traffic_reset_time`; `-1` or missing server time stores raw.
    pub fn set_traffic_reset_time_server_time(
        &mut self,
        timestamp: i64,
        server_time_ms: Option<i64>,
        now_ms: i64,
    ) -> bool {
        match (timestamp, server_time_ms) {
            (TRAFFIC_RESET_UNKNOWN, _) | (_, None) => {
                self.set_traffic_reset_time(timestamp, now_ms);
                false
            }
            (ts, Some(server)) if server <= 0 => {
                self.set_traffic_reset_time(ts, now_ms);
                false
            }
            (ts, Some(server)) => {
                self.set_traffic_reset_time(
                    ts.saturating_add(now_ms.saturating_sub(server)),
                    now_ms,
                );
                true
            }
        }
    }

    /// Sets `valid_until` (`-1` never).
    pub fn set_valid_until(&mut self, valid_until: i64) {
        self.valid_until = valid_until;
    }

    /// Server-clock variant of `set_valid_until`. `-1` stays `-1`; `<= 0` stores raw.
    /// Without an HTTP `Date` (`None`/`<= 0`) the raw value is stored and `false` returned.
    pub fn set_valid_until_server_time(
        &mut self,
        valid_until: i64,
        server_time_ms: Option<i64>,
        now_ms: i64,
    ) -> bool {
        if valid_until <= 0 {
            self.valid_until = valid_until;
            return valid_until == VALID_UNTIL_NEVER;
        }
        match server_time_ms {
            Some(server) if server > 0 => {
                self.valid_until = valid_until.saturating_add(now_ms.saturating_sub(server));
                true
            }
            _ => {
                self.valid_until = valid_until;
                false
            }
        }
    }

    /// Stores the previous expiry timestamp.
    pub fn set_last_valid_until(&mut self, last_valid_until: i64) {
        self.last_valid_until = last_valid_until;
    }

    /// Sets the captcha-solver balance, clamping to `>= 0`; `None` resets to unset.
    pub fn set_balance(&mut self, balance: Option<f64>) {
        self.balance = match balance {
            Some(v) if v.is_finite() => v.max(0.0),
            _ => BALANCE_UNSET,
        };
    }

    /// Sets the ISO 4217 currency for `balance`.
    pub fn set_currency(&mut self, currency: Option<String>) {
        self.currency = currency;
    }

    /// Human-readable balance: `"12.50 EUR"` or `"12.5 Credits"` when currency is unknown.
    pub fn formatted_balance(&self) -> Option<String> {
        if !self.balance.is_finite() || self.balance < 0.0 {
            return None;
        }
        match &self.currency {
            Some(currency) if !currency.is_empty() => {
                Some(format!("{:.2} {}", self.balance, currency))
            }
            _ => {
                let s = format!("{:.2}", self.balance);
                let trimmed = s.trim_end_matches('0').trim_end_matches('.');
                Some(format!("{trimmed} Credits"))
            }
        }
    }

    /// Sets uploaded file count, clamping to `>= 0`.
    pub fn set_files_num(&mut self, files_num: i64) {
        self.files_num = files_num.max(0);
    }

    /// Sets premium points, clamping to `>= 0`.
    pub fn set_premium_points(&mut self, premium_points: i64) {
        self.premium_points = premium_points.max(0);
    }

    /// Sets used upload space in bytes, clamping to `>= 0`.
    pub fn set_used_space(&mut self, used_space: i64) {
        self.used_space = used_space.max(0);
    }

    /// Replaces the multihost list, sorted case-insensitively by `name`.
    pub fn set_multihost(&mut self, mut multihost: Vec<MultiHostHost>) {
        multihost.sort_by_key(|m| m.name.to_ascii_lowercase());
        self.multihost = multihost;
    }

    /// Hosts that count as supported: entries with `Working`/`WorkingUnstable` status.
    pub fn working_multihost_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for entry in &self.multihost {
            if entry.status.is_working() {
                out.extend(entry.host_domains());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Applies a cross-service `rd_core::AccountInfoPatch` (triple-state options).
    pub fn apply_core_patch(&mut self, patch: &AccountInfoPatch) {
        if let Some(v) = patch.traffic_left {
            self.traffic_left = v;
        }
        if let Some(v) = patch.traffic_max {
            self.traffic_max = v.unwrap_or(TRAFFIC_MAX_UNSET);
        }
        if let Some(v) = patch.valid_until {
            self.valid_until = v.unwrap_or(VALID_UNTIL_NEVER);
        }
        // `patch.tmp_disabled_until` is account-level state and is applied by the manager.
        if let Some(status) = &patch.status_string {
            self.status = Some(status.clone());
        }
        if let Some(hosts) = &patch.supported_hosts {
            let entries = hosts
                .iter()
                .map(|h| {
                    MultiHostHost::new(h.clone(), vec![h.clone()], MultiHostHostStatus::Working)
                })
                .collect();
            self.set_multihost(entries);
        }
    }

    /// Derives the default account type from this info when stored type is unknown.
    pub fn derived_type(&self, now_ms: i64) -> AccountType {
        if !self.is_expired(now_ms) && self.valid_until > 0 {
            AccountType::Premium
        } else {
            AccountType::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(traffic_left: Option<i64>) -> AccountInfo {
        AccountInfo {
            traffic_left,
            ..AccountInfo::default()
        }
    }

    #[test]
    fn unlimited_traffic_is_none_not_zero() {
        let i = info(None);
        assert!(i.is_unlimited_traffic());
        assert_eq!(i.traffic_left(), 0);
        assert!(!i.is_out_of_traffic());
        assert_eq!(i.get_traffic_max(), 0);
    }

    #[test]
    fn zero_and_negative_traffic_are_out_of_traffic() {
        let zero = info(Some(0));
        assert!(!zero.is_unlimited_traffic());
        assert!(zero.is_out_of_traffic());

        let negative = info(Some(-50));
        assert!(negative.is_out_of_traffic());
        // traffic_max unset (-1) and overdrawn -> get_traffic_max may be -1.
        assert_eq!(negative.get_traffic_max(), -1);

        let with_max = AccountInfo {
            traffic_max: 100,
            ..info(Some(-50))
        };
        assert_eq!(with_max.get_traffic_max(), 100);

        let special = AccountInfo {
            special_traffic: true,
            ..info(Some(0))
        };
        assert!(!special.is_out_of_traffic());
    }

    #[test]
    fn valid_until_semantics() {
        let now = 1_000_000;
        assert!(!AccountInfo {
            valid_until: -1,
            ..info(None)
        }
        .is_expired(now));
        assert!(AccountInfo {
            valid_until: 0,
            ..info(None)
        }
        .is_expired(now));
        assert!(AccountInfo {
            valid_until: -5,
            ..info(None)
        }
        .is_expired(now));
        assert!(AccountInfo {
            valid_until: now - 1,
            ..info(None)
        }
        .is_expired(now));
        assert!(!AccountInfo {
            valid_until: now + 1,
            ..info(None)
        }
        .is_expired(now));
    }

    #[test]
    fn server_clock_correction() {
        let now = 2_000_000i64;
        let mut i = AccountInfo::default();
        // server is 10s behind local clock
        assert!(i.set_valid_until_server_time(1_000_000, Some(now - 10_000), now));
        assert_eq!(i.valid_until, 1_010_000);
        // no HTTP Date: raw value stored, returns false
        assert!(!i.set_valid_until_server_time(1_000_000, None, now));
        assert_eq!(i.valid_until, 1_000_000);
        // -1 stays never
        assert!(i.set_valid_until_server_time(-1, None, now));
        assert_eq!(i.valid_until, -1);

        let mut i = AccountInfo::default();
        assert!(i.set_traffic_reset_time_server_time(3_000_000, Some(now - 5_000), now));
        assert_eq!(i.traffic_reset_time, 3_005_000);
        assert!(!i.set_traffic_reset_time_server_time(-1, Some(now - 5_000), now));
        assert_eq!(i.traffic_reset_time, -1);
    }

    #[test]
    fn setters_clamp_and_format() {
        let mut i = AccountInfo::default();
        assert_eq!(i.formatted_balance(), None);
        i.set_balance(Some(-3.0));
        assert_eq!(i.balance, 0.0);
        assert_eq!(i.formatted_balance().as_deref(), Some("0 Credits"));
        i.set_balance(Some(12.5));
        assert_eq!(i.formatted_balance().as_deref(), Some("12.5 Credits"));
        i.set_currency(Some("EUR".into()));
        assert_eq!(i.formatted_balance().as_deref(), Some("12.50 EUR"));
        i.set_files_num(-4);
        assert_eq!(i.files_num, 0);
        i.set_premium_points(-1);
        assert_eq!(i.premium_points, 0);
        i.set_used_space(-7);
        assert_eq!(i.used_space, 0);
        i.set_traffic_max(-5);
        assert_eq!(i.traffic_max, 0);
    }

    #[test]
    fn multihost_sorted_and_working_filtered() {
        let mut i = AccountInfo::default();
        let mut a = MultiHostHost::new("Zeta.test", vec![], MultiHostHostStatus::WorkingUnstable);
        a.set_unavailable_duration(1_000, 999_999);
        assert_eq!(a.unavailable_until, Some(1_000 + MAX_UNAVAILABLE_MS));
        let b = MultiHostHost::new(
            "alpha.test",
            vec!["host.test".into()],
            MultiHostHostStatus::Working,
        );
        let c = MultiHostHost::new(
            "off.test",
            vec!["off.test".into()],
            MultiHostHostStatus::DeactivatedMultihost,
        );
        i.set_multihost(vec![a, b, c]);
        assert_eq!(i.multihost[0].name, "alpha.test");
        assert_eq!(
            i.working_multihost_hosts(),
            vec!["host.test".to_string(), "zeta.test".to_string()]
        );
    }
}
