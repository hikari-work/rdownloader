//! Solver registry trait, veto evaluation and solver ordering
//! (docs/rust-gpui/11-captcha.md §3, §4).

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, CaptchaSolverId, SolverType,
};
use tokio_util::sync::CancellationToken;

use crate::blacklist::BlacklistState;
use crate::privacy::kind_requires_full_url;
use crate::props::challenge_requires_same_ip;
use crate::settings::{CaptchaSettings, PrivacyLevel, SilentModeState};

bitflags::bitflags! {
    /// Optional solver feedback capabilities (`SolverFeature`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SolverFeatures: u8 {
        /// Solver accepts `INVALID` answer reports.
        const REPORT_INVALID = 0b0001;
        /// Solver accepts `VALID` answer reports.
        const REPORT_VALID = 0b0010;
        /// Solver accepts `UNUSED` reports.
        const REPORT_UNUSED = 0b0100;
        /// Solver can abort running captchas.
        const ABORT_CAPTCHAS = 0b1000;
        /// Solver supports proxy use.
        const PROXY = 0b10000;
    }
}

/// Answer validation result (`ValidationResult`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidationResult {
    /// Site/validator accepted the answer.
    Valid,
    /// Answer was rejected.
    Invalid,
    /// Answer was not used.
    Unused,
}

/// Why a solver was skipped before it could start (`ChallengeVetoReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeVetoReason {
    /// Solver disabled by user/config.
    SolverDisabled,
    /// Solver does not support the challenge kind.
    UnsupportedBySolver,
    /// Solver account does not support the challenge.
    UnsupportedBySolverAccount,
    /// Challenge is blacklisted.
    ChallengeBlacklisted,
    /// Captcha kind disabled by the user.
    CaptchaTypeDisabledByUser,
    /// Account disabled.
    AccountDisabled,
    /// Account in error state.
    AccountInErrorState,
    /// Account balance exhausted.
    AccountNotEnoughBalance,
    /// Per-solver sliding-window limit reached.
    CustomLimitReached,
    /// Same IP required but solver cannot use a proxy.
    SameIpRequiredProxyUnsupported,
    /// Same IP required and no proxy is available for the challenge.
    SameIpRequiredNoProxy,
    /// External solver accounts globally disabled.
    ExternalSolverAccountsDisabled,
    /// Silent mode blocks manual solving.
    SilentMode,
    /// Solver service not ready (e.g. MyJDownloader disconnected).
    SolverNotReady,
    /// No browser available for the browser solver.
    UnsupportedBrowserNotFound,
    /// Browser solver needs an openable challenge URL.
    UnsupportedBrowserNoUrlOpen,
    /// Strict privacy rejects page-URL-required challenges.
    FullUrlRequired,
}

impl ChallengeVetoReason {
    /// Short lowercase identifier for logs/events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SolverDisabled => "solver_disabled",
            Self::UnsupportedBySolver => "unsupported_by_solver",
            Self::UnsupportedBySolverAccount => "unsupported_by_solver_account",
            Self::ChallengeBlacklisted => "challenge_blacklisted",
            Self::CaptchaTypeDisabledByUser => "captcha_type_disabled_by_user",
            Self::AccountDisabled => "account_disabled",
            Self::AccountInErrorState => "account_in_error_state",
            Self::AccountNotEnoughBalance => "account_not_enough_balance",
            Self::CustomLimitReached => "custom_limit_reached",
            Self::SameIpRequiredProxyUnsupported => "same_ip_required_proxy_unsupported",
            Self::SameIpRequiredNoProxy => "same_ip_required_no_proxy",
            Self::ExternalSolverAccountsDisabled => "external_solver_accounts_disabled",
            Self::SilentMode => "silent_mode",
            Self::SolverNotReady => "solver_not_ready",
            Self::UnsupportedBrowserNotFound => "unsupported_browser_not_found",
            Self::UnsupportedBrowserNoUrlOpen => "unsupported_browser_no_url_open",
            Self::FullUrlRequired => "full_url_required",
        }
    }
}

/// Why a solver or challenge is being skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SkipRequest {
    /// Skip this challenge only.
    Single,
    /// Skip this hoster.
    Hoster,
    /// Skip this package.
    Package,
    /// Skip all captcha-protected items.
    All,
    /// Timed out.
    Timeout,
    /// Request a fresh challenge from the plugin.
    Refresh,
}

impl std::fmt::Display for SkipRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Single => "single",
            Self::Hoster => "hoster",
            Self::Package => "package",
            Self::All => "all",
            Self::Timeout => "timeout",
            Self::Refresh => "refresh",
        })
    }
}

/// Solver failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SolverError {
    /// Solver produced no answer.
    #[error("unsolvable")]
    Unsolvable,
    /// Solver answered, but the answer was rejected (wrong answer).
    #[error("answer rejected")]
    Rejected,
    /// Solver exceeded its polling timeout.
    #[error("solver timed out")]
    Timeout,
    /// Solver was cancelled.
    #[error("cancelled")]
    Cancelled,
    /// Solver requested a skip/refresh.
    #[error("skipped ({0})")]
    Skipped(SkipRequest),
    /// Solver cannot run for this challenge right now.
    #[error("solver unavailable: {0}")]
    Unavailable(String),
    /// Solver failed (HTTP/API error).
    #[error("solver failed: {0}")]
    Failed(String),
    /// Solver does not support this challenge or cannot finish it without unsupported steps.
    #[error("unsupported challenge: {0}")]
    Unsupported(String),
}

/// A captcha solver service. Object-safe.
#[async_trait]
pub trait CaptchaSolver: Send + Sync {
    /// Stable service id (e.g. `jac`, `dialog`, `browser`, `myjdremote`, external host).
    fn id(&self) -> &CaptchaSolverId;
    /// Solver type/rank.
    fn solver_type(&self) -> SolverType;
    /// Challenge kinds this solver supports. Empty means unsupported for everything.
    fn supported_kinds(&self) -> &[CaptchaKind];
    /// True when solving requires a human.
    fn requires_human(&self) -> bool {
        matches!(
            self.solver_type(),
            SolverType::JdLocalDialog | SolverType::JdLocalBrowser | SolverType::JdRemoteMyJd
        )
    }
    /// True when solving happens on this computer.
    fn is_local(&self) -> bool {
        matches!(
            self.solver_type(),
            SolverType::JdLocal | SolverType::JdLocalDialog | SolverType::JdLocalBrowser
        )
    }
    /// Default "start next solver after" delay for this service.
    fn start_delay(&self) -> Duration {
        default_start_delay(self.solver_type())
    }
    /// True when this solver can use a challenge proxy (same-IP rules).
    fn supports_proxy(&self) -> bool {
        false
    }
    /// Advertised feedback/feature flags.
    fn features(&self) -> SolverFeatures {
        SolverFeatures::empty()
    }
    /// False when the user disabled this solver instance.
    fn enabled(&self) -> bool {
        true
    }
    /// Solve one challenge.
    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError>;

    /// Feedback hook; implementations advertise `REPORT_*` features and ignore reports otherwise.
    fn report(&self, _challenge_id: CaptchaId, _result: ValidationResult) {}
}

/// Default start-next delay per solver type (seconds from docs §3).
pub fn default_start_delay(solver_type: SolverType) -> Duration {
    let secs = match solver_type {
        SolverType::JdLocal => 2,
        SolverType::JdLocalDialog => 30,
        SolverType::JdLocalBrowser => 45,
        SolverType::JdRemoteMyJd => 30,
        SolverType::External => 60,
    };
    Duration::from_secs(secs)
}

/// Default order rank: JdLocal, Dialog, Browser, RemoteMyJd, External.
pub fn default_order_rank(solver_type: SolverType) -> u8 {
    match solver_type {
        SolverType::JdLocal => 0,
        SolverType::JdLocalDialog => 1,
        SolverType::JdLocalBrowser => 2,
        SolverType::JdRemoteMyJd => 3,
        SolverType::External => 4,
    }
}

/// Login-captcha order rank: JdLocal, Browser, Dialog, RemoteMyJd, External.
pub fn login_order_rank(solver_type: SolverType) -> u8 {
    match solver_type {
        SolverType::JdLocal => 0,
        SolverType::JdLocalBrowser => 1,
        SolverType::JdLocalDialog => 2,
        SolverType::JdRemoteMyJd => 3,
        SolverType::External => 4,
    }
}

/// Runtime state needed by the pure veto evaluation.
#[derive(Debug, Clone, Default)]
pub struct SolverRuntimeState<'a> {
    /// Current time in epoch milliseconds (injected clock).
    pub now_ms: i64,
    /// Browser solver readiness.
    pub browser_available: bool,
    /// MyJDownloader remote solver availability.
    pub myjd_available: bool,
    /// Challenge has a proxy available.
    pub challenge_has_proxy: bool,
    /// Blacklist state.
    pub blacklist: Option<&'a BlacklistState>,
    /// Recorded solver attempt timestamps for sliding-window limits.
    pub solver_attempts: Option<&'a BTreeMap<CaptchaSolverId, Vec<i64>>>,
}

impl<'a> SolverRuntimeState<'a> {
    /// Runtime state with browser and MyJDownloader available by default.
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            browser_available: true,
            myjd_available: true,
            challenge_has_proxy: false,
            blacklist: None,
            solver_attempts: None,
        }
    }
}

/// Pure veto evaluation for one solver (docs §4).
pub fn veto_reason(
    challenge: &CaptchaChallenge,
    solver: &dyn CaptchaSolver,
    config: &CaptchaSettings,
    runtime: &SolverRuntimeState<'_>,
    silent_mode: SilentModeState,
) -> Option<ChallengeVetoReason> {
    if runtime
        .blacklist
        .is_some_and(|b| b.matches(challenge).is_some())
    {
        return Some(ChallengeVetoReason::ChallengeBlacklisted);
    }
    let solver_settings = config.solvers.get(solver.id());
    if !solver.enabled() || solver_settings.is_some_and(|s| !s.enabled) {
        return Some(ChallengeVetoReason::SolverDisabled);
    }
    if !solver.supported_kinds().contains(&challenge.kind) {
        return Some(ChallengeVetoReason::UnsupportedBySolver);
    }
    if config.disabled_captcha_kinds.contains(&challenge.kind) {
        return Some(ChallengeVetoReason::CaptchaTypeDisabledByUser);
    }
    match solver.solver_type() {
        SolverType::JdRemoteMyJd if !runtime.myjd_available => {
            return Some(ChallengeVetoReason::SolverNotReady);
        }
        SolverType::JdLocalBrowser => {
            if !runtime.browser_available {
                return Some(ChallengeVetoReason::UnsupportedBrowserNotFound);
            }
            if challenge.site_url.as_deref().unwrap_or("").is_empty() {
                return Some(ChallengeVetoReason::UnsupportedBrowserNoUrlOpen);
            }
        }
        _ => {}
    }
    if solver.solver_type() == SolverType::External && !config.use_available_captcha_solver_accounts
    {
        return Some(ChallengeVetoReason::ExternalSolverAccountsDisabled);
    }
    if silent_mode == SilentModeState::Blocked && solver.requires_human() {
        return Some(ChallengeVetoReason::SilentMode);
    }
    if let Some(s) = solver_settings {
        if s.account.disabled {
            return Some(ChallengeVetoReason::AccountDisabled);
        }
        if s.account.error_state {
            return Some(ChallengeVetoReason::AccountInErrorState);
        }
        if solver.solver_type() == SolverType::External
            && s.account.balance.is_some_and(|balance| balance <= 0.0)
        {
            return Some(ChallengeVetoReason::AccountNotEnoughBalance);
        }
        if let Some(attempts) = runtime.solver_attempts.and_then(|m| m.get(solver.id())) {
            for rule in &s.limit_rules {
                let count = attempts
                    .iter()
                    .filter(|ts| rule.counts(**ts, runtime.now_ms))
                    .count() as u32;
                if count >= rule.max_captchas {
                    return Some(ChallengeVetoReason::CustomLimitReached);
                }
            }
        }
    }
    if matches!(
        solver.solver_type(),
        SolverType::External | SolverType::JdLocalBrowser
    ) && config.interactive_captcha_privacy_level == PrivacyLevel::Strict
        && kind_requires_full_url(challenge.kind)
    {
        return Some(ChallengeVetoReason::FullUrlRequired);
    }
    if challenge_requires_same_ip(challenge) {
        if !solver.supports_proxy() {
            return Some(ChallengeVetoReason::SameIpRequiredProxyUnsupported);
        }
        if !runtime.challenge_has_proxy {
            return Some(ChallengeVetoReason::SameIpRequiredNoProxy);
        }
    }
    None
}

/// Filter vetoed solvers and order the rest:
/// default type rank, then user `solver_order`, then login policy, then silent-mode delay.
pub fn select_solvers(
    challenge: &CaptchaChallenge,
    solvers: Vec<std::sync::Arc<dyn CaptchaSolver>>,
    config: &CaptchaSettings,
    runtime: &SolverRuntimeState<'_>,
    silent_mode: SilentModeState,
) -> Vec<std::sync::Arc<dyn CaptchaSolver>> {
    let mut list: Vec<std::sync::Arc<dyn CaptchaSolver>> = solvers
        .into_iter()
        .filter(|s| veto_reason(challenge, s.as_ref(), config, runtime, silent_mode).is_none())
        .collect();
    list.sort_by_key(|s| default_order_rank(s.solver_type()));

    if !config.solver_order.is_empty() {
        let mut ordered = Vec::with_capacity(list.len());
        for id in &config.solver_order {
            if let Some(pos) = list.iter().position(|s| s.id() == id) {
                ordered.push(list.remove(pos));
            }
        }
        ordered.append(&mut list);
        list = ordered;
    }

    if challenge.login
        && config.avoid_auto_solver_for_login_captchas
        && silent_mode == SilentModeState::Off
    {
        list.sort_by_key(|s| login_order_rank(s.solver_type()));
    }
    if silent_mode == SilentModeState::Delayed {
        list.sort_by_key(|s| u8::from(s.requires_human()));
    }
    list
}
