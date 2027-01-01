//! Captcha settings, solver limits, privacy level and timeout actions
//! (docs/rust-gpui/11-captcha.md §12).

use std::collections::BTreeMap;
use std::time::Duration;

use rd_config::ConfigService;
use rd_core::{CaptchaChallenge, CaptchaKind, CaptchaSolverId};
use serde::{Deserialize, Serialize};

use crate::props::challenge_is_crawler;

/// Default challenge timeout: 10 minutes.
pub const DEFAULT_CHALLENGE_TIMEOUT_MS: u64 = 600_000;
/// Default per-solver polling timeout: 10 minutes.
pub const DEFAULT_MAX_SOLVER_POLLING_TIMEOUT_MS: u64 = 600_000;
/// Maximum solver start delay override in seconds.
pub const MAX_START_NEXT_AFTER_SECS: u64 = 3600;

/// Global captcha handling mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaptchaMode {
    /// Ask solvers normally.
    #[default]
    Normal,
    /// Never ask; items needing a captcha are skipped with an `ALL` skip.
    SkipAll,
}

/// Outcome when a challenge reaches its timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimeoutAction {
    /// Skip this link.
    #[default]
    Skip,
    /// Skip this link and blacklist the hoster.
    SkipHoster,
    /// Retry the challenge.
    Retry,
    /// Ask the user what to do.
    Ask,
}

impl std::fmt::Display for TimeoutAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Skip => "skip",
            Self::SkipHoster => "skip hoster",
            Self::Retry => "retry",
            Self::Ask => "ask",
        })
    }
}

/// Primary button of the hoster captcha dialog (default `SKIP_SINGLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HosterCaptchaDialogAction {
    /// Skip only this challenge.
    #[default]
    SkipSingle,
    /// Skip and blacklist the hoster.
    BlockHoster,
    /// Skip and blacklist the package.
    BlockPackage,
    /// Skip and block all download captchas.
    BlockAllCaptchas,
    /// Skip and stop downloads.
    StopDownloads,
}

/// Primary button of the crawler captcha dialog (default `SKIP_SINGLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrawlerCaptchaDialogAction {
    /// Skip only this challenge.
    #[default]
    SkipSingle,
    /// Skip and cancel link grabbing.
    CancelLinkgrabbing,
    /// Skip and stop showing crawler captchas.
    StopShowingCrawlerCaptchas,
}

/// Silent-mode effect on manual solvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SilentModeState {
    /// Silent mode inactive.
    #[default]
    Off,
    /// Silent mode active; manual solvers wait and move to the end.
    Delayed,
    /// Silent mode active; manual solvers are vetoed.
    Blocked,
}

/// URL exposure level for interactive captcha URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrivacyLevel {
    /// Least exposure that still allows solving: full URL only for page-URL types, omitted otherwise.
    #[default]
    Auto,
    /// Always strip path, query and fragment to the origin.
    Normal,
    /// Origin only; full-URL-required challenge types are vetoed.
    Strict,
}

/// Interval unit of a sliding-window solver limit rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimeUnit {
    /// Minutes.
    #[default]
    Minutes,
    /// Hours.
    Hours,
    /// Days.
    Days,
}

impl TimeUnit {
    /// Milliseconds in one unit.
    pub fn millis(self) -> i64 {
        match self {
            Self::Minutes => 60_000,
            Self::Hours => 3_600_000,
            Self::Days => 86_400_000,
        }
    }
}

/// Per-solver sliding-window limit (`CaptchaSolverLimitRule`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverLimitRule {
    /// Interval count, 1..=999.
    pub interval: u32,
    /// Interval unit.
    pub unit: TimeUnit,
    /// Maximum captures inside the window, 1..=9999.
    pub max_captchas: u32,
}

/// Legacy name for [`SolverLimitRule`].
pub type CaptchaSolverLimitRule = SolverLimitRule;

impl SolverLimitRule {
    /// Largest allowed interval value.
    pub const MAX_INTERVAL: u32 = 999;
    /// Largest allowed max-captchas value.
    pub const MAX_CAPTCHAS: u32 = 9999;

    /// Validate and build a rule.
    pub fn try_new(
        interval: u32,
        unit: TimeUnit,
        max_captchas: u32,
    ) -> Result<Self, CaptchaSettingsError> {
        if !(1..=Self::MAX_INTERVAL).contains(&interval) {
            return Err(CaptchaSettingsError::IntervalOutOfRange);
        }
        if !(1..=Self::MAX_CAPTCHAS).contains(&max_captchas) {
            return Err(CaptchaSettingsError::MaxCaptchasOutOfRange);
        }
        Ok(Self {
            interval,
            unit,
            max_captchas,
        })
    }

    /// Sliding window length in milliseconds.
    pub fn window_ms(&self) -> i64 {
        i64::from(self.interval) * self.unit.millis()
    }

    /// True when `timestamp_ms` is still inside the window ending at `now_ms`.
    pub fn counts(&self, timestamp_ms: i64, now_ms: i64) -> bool {
        now_ms < timestamp_ms.saturating_add(self.window_ms())
    }
}

/// Settings validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptchaSettingsError {
    /// `interval` outside 1..=999.
    #[error("interval must be between 1 and 999")]
    IntervalOutOfRange,
    /// `max_captchas` outside 1..=9999.
    #[error("max captchas must be between 1 and 9999")]
    MaxCaptchasOutOfRange,
}

/// Account state used by solver veto checks.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SolverAccountState {
    /// Account disabled.
    pub disabled: bool,
    /// Account in an error/temp-disabled state.
    pub error_state: bool,
    /// Remaining balance when the solver exposes one.
    pub balance: Option<f64>,
}

/// Per-service solver settings.
#[derive(Debug, Clone, PartialEq)]
pub struct SolverSettings {
    /// Solver enabled by the user.
    pub enabled: bool,
    /// Sliding-window limit rules (empty = unlimited).
    pub limit_rules: Vec<SolverLimitRule>,
    /// Override for "start next solver after" delay.
    pub start_next_after: Option<Duration>,
    /// Override for per-solver polling timeout.
    pub max_polling_timeout_ms: Option<u64>,
    /// Account state (external solver accounts).
    pub account: SolverAccountState,
}

impl Default for SolverSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            limit_rules: Vec::new(),
            start_next_after: None,
            max_polling_timeout_ms: None,
            account: SolverAccountState::default(),
        }
    }
}

/// Snapshot of the `captcha` config namespace.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptchaSettings {
    /// Global mode.
    pub captcha_mode: CaptchaMode,
    /// Timeout action for hoster/download/account-check challenges.
    pub on_hoster_timeout_action: TimeoutAction,
    /// Timeout action for crawler challenges.
    pub on_crawler_timeout_action: TimeoutAction,
    /// Default challenge timeout.
    pub default_challenge_timeout_ms: u64,
    /// Default per-solver polling timeout.
    pub default_max_solver_polling_timeout_ms: u64,
    /// Manual-first order for login captchas.
    pub avoid_auto_solver_for_login_captchas: bool,
    /// Hoster dialog primary button.
    pub hoster_dialog_default_action: HosterCaptchaDialogAction,
    /// Crawler dialog primary button.
    pub crawler_dialog_default_action: CrawlerCaptchaDialogAction,
    /// Interactive captcha privacy level.
    pub interactive_captcha_privacy_level: PrivacyLevel,
    /// User solver order override (service IDs).
    pub solver_order: Vec<CaptchaSolverId>,
    /// Captcha kinds disabled by the user.
    pub disabled_captcha_kinds: Vec<CaptchaKind>,
    /// Global `USE_AVAILABLE_CAPTCHA_SOLVER_ACCOUNTS` gate.
    pub use_available_captcha_solver_accounts: bool,
    /// Per-solver settings.
    pub solvers: BTreeMap<CaptchaSolverId, SolverSettings>,
}

impl Default for CaptchaSettings {
    fn default() -> Self {
        Self {
            captcha_mode: CaptchaMode::Normal,
            on_hoster_timeout_action: TimeoutAction::Skip,
            on_crawler_timeout_action: TimeoutAction::Skip,
            default_challenge_timeout_ms: DEFAULT_CHALLENGE_TIMEOUT_MS,
            default_max_solver_polling_timeout_ms: DEFAULT_MAX_SOLVER_POLLING_TIMEOUT_MS,
            avoid_auto_solver_for_login_captchas: true,
            hoster_dialog_default_action: HosterCaptchaDialogAction::SkipSingle,
            crawler_dialog_default_action: CrawlerCaptchaDialogAction::SkipSingle,
            interactive_captcha_privacy_level: PrivacyLevel::Auto,
            solver_order: Vec::new(),
            disabled_captcha_kinds: Vec::new(),
            use_available_captcha_solver_accounts: true,
            solvers: BTreeMap::new(),
        }
    }
}

impl CaptchaSettings {
    /// Per-solver settings or default when unconfigured.
    pub fn solver_settings(&self, id: &CaptchaSolverId) -> SolverSettings {
        self.solvers.get(id).cloned().unwrap_or_default()
    }

    /// Effective timeout (plugin request > challenge header > default), always at least 1 ms.
    pub fn effective_timeout_ms(
        &self,
        challenge: &CaptchaChallenge,
        request_timeout_ms: i64,
    ) -> u64 {
        let chosen = if request_timeout_ms > 0 {
            request_timeout_ms as u64
        } else if challenge.timeout_ms > 0 {
            challenge.timeout_ms as u64
        } else {
            self.default_challenge_timeout_ms
        };
        chosen.max(1)
    }

    /// Configured timeout action for this challenge (crawler vs hoster).
    pub fn timeout_action(&self, challenge: &CaptchaChallenge) -> TimeoutAction {
        if challenge_is_crawler(challenge) {
            self.on_crawler_timeout_action
        } else {
            self.on_hoster_timeout_action
        }
    }

    /// Effective "start next solver after" delay for a solver.
    pub fn start_next_after(&self, solver: &dyn crate::solver::CaptchaSolver) -> Duration {
        let delay = self
            .solvers
            .get(solver.id())
            .and_then(|s| s.start_next_after)
            .unwrap_or_else(|| solver.start_delay());
        delay.min(Duration::from_secs(MAX_START_NEXT_AFTER_SECS))
    }

    /// Effective per-solver polling timeout.
    pub fn solver_polling_timeout_ms(&self, solver_id: &CaptchaSolverId) -> u64 {
        self.solvers
            .get(solver_id)
            .and_then(|s| s.max_polling_timeout_ms)
            .unwrap_or(self.default_max_solver_polling_timeout_ms)
    }

    /// Reads the `captcha` namespace from `rd-config`, falling back to defaults for
    /// missing or unregistered keys (unknown keys are preserved by the config store).
    pub fn from_config(cfg: &ConfigService) -> Self {
        let mut settings = Self::default();
        let Some(snapshot) = cfg.raw_namespace("captcha") else {
            return settings;
        };
        let raw = RawConfig {
            values: &snapshot.values,
            unknown: &snapshot.unknown,
        };
        if let Some(v) = raw.lookup(&["CaptchaMode", "captchaMode"]) {
            if let Some(v) = parse_enum(&v) {
                settings.captcha_mode = v;
            }
        }
        if let Some(v) = raw.lookup(&[
            "OnHosterCaptchaTimeoutAction",
            "onHosterCaptchaTimeoutAction",
            "HosterCaptchaTimeoutAction",
            "hostercaptchatimeoutaction",
        ]) {
            if let Some(v) = parse_enum(&v) {
                settings.on_hoster_timeout_action = v;
            }
        }
        if let Some(v) = raw.lookup(&[
            "OnCrawlerCaptchaTimeoutAction",
            "onCrawlerCaptchaTimeoutAction",
            "CrawlerCaptchaTimeoutAction",
            "crawlercaptchatimeoutaction",
        ]) {
            if let Some(v) = parse_enum(&v) {
                settings.on_crawler_timeout_action = v;
            }
        }
        if let Some(v) = raw.lookup(&["DefaultChallengeTimeout", "defaultChallengeTimeout"]) {
            if let Some(ms) = v.as_u64() {
                if ms > 0 {
                    settings.default_challenge_timeout_ms = ms;
                }
            }
        }
        if let Some(v) = raw.lookup(&[
            "DefaultMaxSolverChallengePollingTimeoutMillis",
            "defaultMaxSolverChallengePollingTimeoutMillis",
        ]) {
            if let Some(ms) = v.as_u64() {
                if ms > 0 {
                    settings.default_max_solver_polling_timeout_ms = ms;
                }
            }
        }
        if let Some(v) = raw.lookup(&[
            "AvoidAutoSolverForLoginCaptchas",
            "avoidAutoSolverForLoginCaptchas",
        ]) {
            if let Some(b) = v.as_bool() {
                settings.avoid_auto_solver_for_login_captchas = b;
            }
        }
        if let Some(v) = raw.lookup(&[
            "HosterCaptchaDialogDefaultAction",
            "hosterCaptchaDialogDefaultAction",
        ]) {
            if let Some(v) = parse_enum(&v) {
                settings.hoster_dialog_default_action = v;
            }
        }
        if let Some(v) = raw.lookup(&[
            "CrawlerCaptchaDialogDefaultAction",
            "crawlerCaptchaDialogDefaultAction",
        ]) {
            if let Some(v) = parse_enum(&v) {
                settings.crawler_dialog_default_action = v;
            }
        }
        if let Some(v) = raw.lookup(&[
            "InteractiveCaptchaPrivacyLevel",
            "interactiveCaptchaPrivacyLevel",
        ]) {
            if let Some(v) = parse_enum(&v) {
                settings.interactive_captcha_privacy_level = v;
            }
        }
        if let Some(v) = raw.lookup(&["SolverOrder", "solverOrder"]) {
            if let Some(arr) = v.as_array() {
                settings.solver_order = arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| CaptchaSolverId::new(s.to_owned()))
                    .collect();
            }
        }
        settings
    }
}

struct RawConfig<'a> {
    values: &'a BTreeMap<String, serde_json::Value>,
    unknown: &'a BTreeMap<String, serde_json::Value>,
}

impl RawConfig<'_> {
    fn lookup(&self, names: &[&str]) -> Option<serde_json::Value> {
        for name in names {
            for map in [self.values, self.unknown] {
                if let Some((_, v)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                    return Some(v.clone());
                }
            }
        }
        None
    }
}

fn parse_enum<T: serde::de::DeserializeOwned>(value: &serde_json::Value) -> Option<T> {
    if let Some(s) = value.as_str() {
        let upper = s.to_ascii_uppercase();
        if let Ok(parsed) = serde_json::from_value(serde_json::Value::String(upper)) {
            return Some(parsed);
        }
    }
    serde_json::from_value(value.clone()).ok()
}
