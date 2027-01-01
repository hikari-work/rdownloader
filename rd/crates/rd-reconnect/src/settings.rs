//! Reconnect configuration defaults and derived policy limits (doc 14 §7.4, doc 04 §5.7).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Persisted `cfg/reconnect.json` settings (namespace `reconnect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconnectSettings {
    pub auto_reconnect_enabled: bool,
    pub active_plugin_id: String,
    /// Attempts per reconnect invocation: `< 0` unlimited, `0` treated as `1`.
    pub max_reconnect_retry_num: i32,
    /// Auto-disable threshold: `-1` never, otherwise disable when failures exceed this value.
    pub disable_auto_reconnect_fails: i32,
    pub seconds_to_wait_for_ip_change: u64,
    pub seconds_to_wait_for_offline: u64,
    pub seconds_before_first_ip_check: u64,
    pub global_ip_check_pattern: String,
    pub global_ip_check_url: Option<String>,
    pub custom_ip_check_enabled: bool,
    pub ip_check_globally_disabled: bool,
    pub ip_check_uses_proxy_enabled: bool,
    pub ip_check_allow_local_upnp_ip_check_enabled: bool,
    pub ip_check_connect_timeout_ms: u64,
    pub ip_check_read_timeout_ms: u64,
    pub reconnect_browser_connect_timeout_ms: u64,
    pub reconnect_browser_read_timeout_ms: u64,
    pub optimization_rounds: u32,
    pub download_controller_prefers_reconnect_enabled: bool,
    pub reconnect_allowed_to_interrupt_resumable_downloads: bool,
    pub failed_counter: u32,
    pub success_counter: u32,
    pub global_failed_counter: u32,
    pub global_success_counter: u32,
    pub wait_for_ip_time_for_plugin: u64,
}

impl Default for ReconnectSettings {
    fn default() -> Self {
        Self {
            auto_reconnect_enabled: true,
            active_plugin_id: "DummyRouterPlugin".to_string(),
            max_reconnect_retry_num: 5,
            disable_auto_reconnect_fails: 10,
            seconds_to_wait_for_ip_change: 300,
            seconds_to_wait_for_offline: 60,
            seconds_before_first_ip_check: 5,
            global_ip_check_pattern: r"(\d+\.\d+\.\d+\.\d+)".to_string(),
            global_ip_check_url: None,
            custom_ip_check_enabled: false,
            ip_check_globally_disabled: false,
            ip_check_uses_proxy_enabled: false,
            ip_check_allow_local_upnp_ip_check_enabled: false,
            ip_check_connect_timeout_ms: 2000,
            ip_check_read_timeout_ms: 10000,
            reconnect_browser_connect_timeout_ms: 30000,
            reconnect_browser_read_timeout_ms: 30000,
            optimization_rounds: 5,
            download_controller_prefers_reconnect_enabled: true,
            reconnect_allowed_to_interrupt_resumable_downloads: true,
            failed_counter: 0,
            success_counter: 0,
            global_failed_counter: 0,
            global_success_counter: 0,
            wait_for_ip_time_for_plugin: 60,
        }
    }
}

impl ReconnectSettings {
    /// Attempts allowed per reconnect invocation; `None` means unlimited.
    pub fn retry_limit(&self) -> Option<u32> {
        match self.max_reconnect_retry_num {
            n if n < 0 => None,
            0 => Some(1),
            n => Some(n as u32),
        }
    }

    /// Every reconnect attempt takes at least this long (legacy hard-coded 1000 ms).
    pub const fn min_reconnect_duration(&self) -> Duration {
        Duration::from_millis(1000)
    }

    pub const fn ip_wait(&self) -> Duration {
        Duration::from_secs(self.seconds_to_wait_for_ip_change)
    }

    pub const fn offline_grace(&self) -> Duration {
        Duration::from_secs(self.seconds_to_wait_for_offline)
    }

    pub const fn first_ip_check_delay(&self) -> Duration {
        Duration::from_secs(self.seconds_before_first_ip_check)
    }

    pub const fn ip_check_connect_timeout(&self) -> Duration {
        Duration::from_millis(self.ip_check_connect_timeout_ms)
    }

    pub const fn ip_check_read_timeout(&self) -> Duration {
        Duration::from_millis(self.ip_check_read_timeout_ms)
    }

    /// True when the failure counter exceeds the auto-disable limit (legacy check: `failed > limit`).
    pub fn auto_disable_exceeded(&self, failed_counter: u32) -> bool {
        if self.disable_auto_reconnect_fails < 0 {
            return false;
        }
        i64::from(failed_counter) > i64::from(self.disable_auto_reconnect_fails)
    }

    /// Legacy `Reconnecter.getFailedCounter()`: 1000 when over the disable limit, else 0.
    pub fn effective_failed_counter(&self) -> u32 {
        if self.disable_auto_reconnect_fails < 0 {
            0
        } else if i64::from(self.failed_counter) > i64::from(self.disable_auto_reconnect_fails) {
            1000
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_contract() {
        let s = ReconnectSettings::default();
        assert!(s.auto_reconnect_enabled);
        assert_eq!(s.active_plugin_id, "DummyRouterPlugin");
        assert_eq!(s.retry_limit(), Some(5));
        assert_eq!(s.seconds_to_wait_for_ip_change, 300);
        assert_eq!(s.seconds_to_wait_for_offline, 60);
        assert_eq!(s.seconds_before_first_ip_check, 5);
        assert_eq!(s.ip_check_connect_timeout(), Duration::from_millis(2000));
        assert_eq!(s.ip_check_read_timeout(), Duration::from_millis(10000));
        assert_eq!(s.min_reconnect_duration(), Duration::from_millis(1000));
        assert_eq!(s.disable_auto_reconnect_fails, 10);
    }

    #[test]
    fn retry_limit_interpretation() {
        let zero = ReconnectSettings {
            max_reconnect_retry_num: 0,
            ..Default::default()
        };
        assert_eq!(zero.retry_limit(), Some(1));
        let unlimited = ReconnectSettings {
            max_reconnect_retry_num: -1,
            ..Default::default()
        };
        assert_eq!(unlimited.retry_limit(), None);
        let three = ReconnectSettings {
            max_reconnect_retry_num: 3,
            ..Default::default()
        };
        assert_eq!(three.retry_limit(), Some(3));
    }

    #[test]
    fn auto_disable_threshold_and_legacy_counter() {
        let mut s = ReconnectSettings::default();
        assert!(!s.auto_disable_exceeded(10));
        assert!(s.auto_disable_exceeded(11));
        s.failed_counter = 11;
        assert_eq!(s.effective_failed_counter(), 1000);
        s.failed_counter = 10;
        assert_eq!(s.effective_failed_counter(), 0);

        s.disable_auto_reconnect_fails = -1;
        assert!(!s.auto_disable_exceeded(1_000_000));
        assert_eq!(s.effective_failed_counter(), 0);
    }
}
