//! Behavioral tests for the captcha subsystem (offline, deterministic).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rd_config::{AppPaths, ConfigService};
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, CaptchaSolverId, ChallengeError,
    ChallengeHandler, ChallengeRequest, Clock, EventBus, FixedClock, IdGen, SeqIdGen, SolverType,
};
use rd_http::testkit::{fixture_engine, FixtureResponse, FixtureTransport};
use rd_http::{BrowserProfile, HttpClient, HttpError, RequestSpec, Response, TimeoutPhase};
use tokio_util::sync::CancellationToken;

use crate::*;

struct FakeSolver {
    id: CaptchaSolverId,
    solver_type: SolverType,
    kinds: Vec<CaptchaKind>,
    enabled: bool,
    proxy_supported: bool,
    requires_human: bool,
    start_delay: Option<Duration>,
    features: SolverFeatures,
    behavior: FakeBehavior,
    calls: Arc<AtomicUsize>,
    reports: Arc<Mutex<Vec<ValidationResult>>>,
}

enum FakeBehavior {
    Answer(CaptchaAnswer),
    Error(SolverError),
    Pending,
}

impl FakeSolver {
    fn new(id: &str, solver_type: SolverType, behavior: FakeBehavior) -> Self {
        Self {
            id: CaptchaSolverId::new(id),
            solver_type,
            kinds: all_kinds(),
            enabled: true,
            proxy_supported: false,
            requires_human: matches!(
                solver_type,
                SolverType::JdLocalDialog | SolverType::JdLocalBrowser | SolverType::JdRemoteMyJd
            ),
            start_delay: None,
            features: SolverFeatures::empty(),
            behavior,
            calls: Arc::new(AtomicUsize::new(0)),
            reports: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_kinds(mut self, kinds: Vec<CaptchaKind>) -> Self {
        self.kinds = kinds;
        self
    }

    fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    fn with_proxy(mut self, supported: bool) -> Self {
        self.proxy_supported = supported;
        self
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.start_delay = Some(delay);
        self
    }

    fn with_features(mut self, features: SolverFeatures) -> Self {
        self.features = features;
        self
    }

    fn arc(self) -> Arc<dyn CaptchaSolver> {
        Arc::new(self)
    }

    fn calls(&self) -> Arc<AtomicUsize> {
        self.calls.clone()
    }
}

fn all_kinds() -> Vec<CaptchaKind> {
    vec![
        CaptchaKind::Image,
        CaptchaKind::Click,
        CaptchaKind::MultiClick,
        CaptchaKind::Recaptcha,
        CaptchaKind::Hcaptcha,
        CaptchaKind::Turnstile,
        CaptchaKind::Geetest,
        CaptchaKind::Pow,
        CaptchaKind::Altcha,
        CaptchaKind::CutCaptcha,
        CaptchaKind::Oauth,
    ]
}

#[async_trait]
impl CaptchaSolver for FakeSolver {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        self.solver_type
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        &self.kinds
    }

    fn requires_human(&self) -> bool {
        self.requires_human
    }

    fn start_delay(&self) -> Duration {
        self.start_delay
            .unwrap_or_else(|| default_start_delay(self.solver_type))
    }

    fn supports_proxy(&self) -> bool {
        self.proxy_supported
    }

    fn features(&self) -> SolverFeatures {
        self.features
    }

    fn enabled(&self) -> bool {
        self.enabled
    }

    async fn solve(
        &self,
        _challenge: &CaptchaChallenge,
        _cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.behavior {
            FakeBehavior::Answer(answer) => Ok(answer.clone()),
            FakeBehavior::Error(err) => Err(err.clone()),
            FakeBehavior::Pending => std::future::pending().await,
        }
    }

    fn report(&self, _challenge_id: CaptchaId, result: ValidationResult) {
        self.reports.lock().unwrap().push(result);
    }
}

fn challenge(hoster: &str, kind: CaptchaKind) -> CaptchaChallenge {
    CaptchaChallenge::new(CaptchaId(0), hoster, kind, 0)
}

fn request(challenge: CaptchaChallenge, timeout_ms: i64, login: bool) -> ChallengeRequest {
    let id = challenge.id;
    let hoster = challenge.hoster.clone();
    ChallengeRequest {
        id,
        hoster,
        challenge,
        timeout_ms,
        login,
        cancel: CancellationToken::new(),
    }
}

fn test_controller(settings: CaptchaSettings) -> ChallengeController {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_000_000));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    ChallengeController::new(clock, ids, settings)
}

fn five_type_solvers() -> Vec<Arc<dyn CaptchaSolver>> {
    vec![
        FakeSolver::new(
            "jac",
            SolverType::JdLocal,
            FakeBehavior::Error(SolverError::Unsolvable),
        )
        .arc(),
        FakeSolver::new(
            "dialog",
            SolverType::JdLocalDialog,
            FakeBehavior::Error(SolverError::Unsolvable),
        )
        .arc(),
        FakeSolver::new(
            "browser",
            SolverType::JdLocalBrowser,
            FakeBehavior::Error(SolverError::Unsolvable),
        )
        .arc(),
        FakeSolver::new(
            "myjdremote",
            SolverType::JdRemoteMyJd,
            FakeBehavior::Error(SolverError::Unsolvable),
        )
        .arc(),
        FakeSolver::new(
            "ext",
            SolverType::External,
            FakeBehavior::Error(SolverError::Unsolvable),
        )
        .arc(),
    ]
}

fn ids_of(solvers: &[Arc<dyn CaptchaSolver>]) -> Vec<String> {
    solvers.iter().map(|s| s.id().to_string()).collect()
}

fn token_challenge(login: bool) -> CaptchaChallenge {
    let mut c = challenge("example.com", CaptchaKind::Recaptcha);
    c.site_url = Some("https://example.com/page".to_owned());
    c.login = login;
    c
}

// ---- ordering ----

#[test]
fn default_and_login_solver_order() {
    let solvers = five_type_solvers();
    let settings = CaptchaSettings::default();
    let runtime = SolverRuntimeState::new(0);

    let c = token_challenge(false);
    let ordered = select_solvers(
        &c,
        solvers.clone(),
        &settings,
        &runtime,
        SilentModeState::Off,
    );
    assert_eq!(
        ids_of(&ordered),
        ["jac", "dialog", "browser", "myjdremote", "ext"]
    );

    let login = token_challenge(true);
    let ordered = select_solvers(
        &login,
        solvers.clone(),
        &settings,
        &runtime,
        SilentModeState::Off,
    );
    assert_eq!(
        ids_of(&ordered),
        ["jac", "browser", "dialog", "myjdremote", "ext"]
    );
}

#[test]
fn login_policy_toggle_off_restores_default_order() {
    let solvers = five_type_solvers();
    let settings = CaptchaSettings {
        avoid_auto_solver_for_login_captchas: false,
        ..Default::default()
    };
    let runtime = SolverRuntimeState::new(0);
    let ordered = select_solvers(
        &token_challenge(true),
        solvers,
        &settings,
        &runtime,
        SilentModeState::Off,
    );
    assert_eq!(
        ids_of(&ordered),
        ["jac", "dialog", "browser", "myjdremote", "ext"]
    );
}

#[test]
fn login_policy_is_noop_under_silent_mode_and_only_for_login() {
    let solvers = five_type_solvers();
    let settings = CaptchaSettings::default();
    let runtime = SolverRuntimeState::new(0);

    // Silent mode delayed: login policy must not apply, manual solvers move to the end.
    let ordered = select_solvers(
        &token_challenge(true),
        solvers.clone(),
        &settings,
        &runtime,
        SilentModeState::Delayed,
    );
    assert_eq!(
        ids_of(&ordered),
        ["jac", "ext", "dialog", "browser", "myjdremote"]
    );

    // Non-login challenge ignores the login order even when manual-first is on.
    let ordered = select_solvers(
        &token_challenge(false),
        solvers,
        &settings,
        &runtime,
        SilentModeState::Off,
    );
    assert_eq!(
        ids_of(&ordered),
        ["jac", "dialog", "browser", "myjdremote", "ext"]
    );
}

#[test]
fn user_solver_order_overrides_default_and_keeps_unlisted_appended() {
    let solvers = five_type_solvers();
    let settings = CaptchaSettings {
        solver_order: vec![
            CaptchaSolverId::new("browser"),
            CaptchaSolverId::new("unknown"),
            CaptchaSolverId::new("jac"),
        ],
        ..Default::default()
    };
    let runtime = SolverRuntimeState::new(0);
    let ordered = select_solvers(
        &token_challenge(false),
        solvers,
        &settings,
        &runtime,
        SilentModeState::Off,
    );
    assert_eq!(
        ids_of(&ordered),
        ["browser", "jac", "dialog", "myjdremote", "ext"]
    );
}

#[test]
fn silent_blocked_vetoes_manual_solvers_only() {
    let solvers = five_type_solvers();
    let settings = CaptchaSettings::default();
    let runtime = SolverRuntimeState::new(0);
    let ordered = select_solvers(
        &token_challenge(false),
        solvers,
        &settings,
        &runtime,
        SilentModeState::Blocked,
    );
    assert_eq!(ids_of(&ordered), ["jac", "ext"]);
}

#[test]
fn default_start_delays_match_contract() {
    assert_eq!(
        default_start_delay(SolverType::JdLocal),
        Duration::from_secs(2)
    );
    assert_eq!(
        default_start_delay(SolverType::JdLocalDialog),
        Duration::from_secs(30)
    );
    assert_eq!(
        default_start_delay(SolverType::JdLocalBrowser),
        Duration::from_secs(45)
    );
    assert_eq!(
        default_start_delay(SolverType::JdRemoteMyJd),
        Duration::from_secs(30)
    );
    assert_eq!(
        default_start_delay(SolverType::External),
        Duration::from_secs(60)
    );
}

// ---- veto reasons ----

#[test]
fn veto_reasons_disabled_unsupported_type_and_silent() {
    let mut settings = CaptchaSettings::default();
    let runtime = SolverRuntimeState::new(0);
    let c = challenge("example.com", CaptchaKind::Image);

    let disabled = FakeSolver::new(
        "disabled",
        SolverType::JdLocal,
        FakeBehavior::Error(SolverError::Unsolvable),
    )
    .with_enabled(false);
    assert_eq!(
        veto_reason(&c, &disabled, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::SolverDisabled)
    );

    let image_only = FakeSolver::new(
        "jac",
        SolverType::JdLocal,
        FakeBehavior::Error(SolverError::Unsolvable),
    )
    .with_kinds(vec![CaptchaKind::Image]);
    let token = challenge("example.com", CaptchaKind::Recaptcha);
    assert_eq!(
        veto_reason(
            &token,
            &image_only,
            &settings,
            &runtime,
            SilentModeState::Off
        ),
        Some(ChallengeVetoReason::UnsupportedBySolver)
    );

    let dialog = FakeSolver::new(
        "dialog",
        SolverType::JdLocalDialog,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    assert_eq!(
        veto_reason(&c, &dialog, &settings, &runtime, SilentModeState::Blocked),
        Some(ChallengeVetoReason::SilentMode)
    );

    settings.disabled_captcha_kinds = vec![CaptchaKind::Image];
    assert_eq!(
        veto_reason(&c, &image_only, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::CaptchaTypeDisabledByUser)
    );
}

#[test]
fn veto_reasons_accounts_external_gate_and_same_ip() {
    let mut settings = CaptchaSettings::default();
    let c = challenge("example.com", CaptchaKind::Image);
    let ext = FakeSolver::new(
        "ext",
        SolverType::External,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    let runtime = SolverRuntimeState::new(0);

    settings.use_available_captcha_solver_accounts = false;
    assert_eq!(
        veto_reason(&c, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::ExternalSolverAccountsDisabled)
    );
    settings.use_available_captcha_solver_accounts = true;

    settings.solvers.insert(
        ext.id.clone(),
        SolverSettings {
            account: SolverAccountState {
                disabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(
        veto_reason(&c, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::AccountDisabled)
    );

    settings.solvers.insert(
        ext.id.clone(),
        SolverSettings {
            account: SolverAccountState {
                error_state: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(
        veto_reason(&c, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::AccountInErrorState)
    );

    settings.solvers.insert(
        ext.id.clone(),
        SolverSettings {
            account: SolverAccountState {
                balance: Some(0.0),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(
        veto_reason(&c, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::AccountNotEnoughBalance)
    );
    settings.solvers.clear();

    let mut same_ip = c.clone();
    same_ip
        .properties
        .insert("same_ip_required".to_owned(), serde_json::json!(true));
    assert_eq!(
        veto_reason(&same_ip, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::SameIpRequiredProxyUnsupported)
    );
    let proxy_ext = FakeSolver::new(
        "ext",
        SolverType::External,
        FakeBehavior::Error(SolverError::Unsolvable),
    )
    .with_proxy(true);
    assert_eq!(
        veto_reason(
            &same_ip,
            &proxy_ext,
            &settings,
            &runtime,
            SilentModeState::Off
        ),
        Some(ChallengeVetoReason::SameIpRequiredNoProxy)
    );
    let mut rt_with_proxy = SolverRuntimeState::new(0);
    rt_with_proxy.challenge_has_proxy = true;
    assert_eq!(
        veto_reason(
            &same_ip,
            &proxy_ext,
            &settings,
            &rt_with_proxy,
            SilentModeState::Off
        ),
        None
    );
}

#[test]
fn veto_reasons_browser_and_remote_availability_same_ip_and_strict_privacy() {
    let mut settings = CaptchaSettings::default();
    let c = token_challenge(false);
    let browser = FakeSolver::new(
        "browser",
        SolverType::JdLocalBrowser,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    let myjd = FakeSolver::new(
        "myjdremote",
        SolverType::JdRemoteMyJd,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    let mut runtime = SolverRuntimeState::new(0);

    runtime.browser_available = false;
    assert_eq!(
        veto_reason(&c, &browser, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::UnsupportedBrowserNotFound)
    );
    runtime.browser_available = true;
    let mut no_url = c.clone();
    no_url.site_url = None;
    assert_eq!(
        veto_reason(&no_url, &browser, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::UnsupportedBrowserNoUrlOpen)
    );

    runtime.myjd_available = false;
    assert_eq!(
        veto_reason(&c, &myjd, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::SolverNotReady)
    );
    runtime.myjd_available = true;

    settings.interactive_captcha_privacy_level = PrivacyLevel::Strict;
    let ext = FakeSolver::new(
        "ext",
        SolverType::External,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    assert_eq!(
        veto_reason(&c, &ext, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::FullUrlRequired)
    );
}

#[test]
fn veto_over_sliding_window_limit_with_fixed_clock() {
    let clock = FixedClock::new(100_000);
    let rule = SolverLimitRule::try_new(1, TimeUnit::Minutes, 1).unwrap();
    let solver = FakeSolver::new(
        "ext",
        SolverType::External,
        FakeBehavior::Error(SolverError::Unsolvable),
    );
    let c = challenge("example.com", CaptchaKind::Image);
    let mut settings = CaptchaSettings::default();
    settings.solvers.insert(
        solver.id.clone(),
        SolverSettings {
            limit_rules: vec![rule],
            ..Default::default()
        },
    );
    let mut attempts: BTreeMap<CaptchaSolverId, Vec<i64>> = BTreeMap::new();
    attempts.insert(solver.id.clone(), vec![clock.now_ms()]);
    let mut runtime = SolverRuntimeState::new(clock.now_ms());
    runtime.solver_attempts = Some(&attempts);

    assert_eq!(
        veto_reason(&c, &solver, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::CustomLimitReached)
    );

    clock.advance(Duration::from_secs(59));
    runtime.now_ms = clock.now_ms();
    assert_eq!(
        veto_reason(&c, &solver, &settings, &runtime, SilentModeState::Off),
        Some(ChallengeVetoReason::CustomLimitReached)
    );

    clock.advance(Duration::from_secs(1));
    runtime.now_ms = clock.now_ms();
    assert_eq!(
        veto_reason(&c, &solver, &settings, &runtime, SilentModeState::Off),
        None
    );
}

#[test]
fn limit_rule_validates_ranges() {
    assert!(SolverLimitRule::try_new(0, TimeUnit::Minutes, 1).is_err());
    assert!(SolverLimitRule::try_new(1000, TimeUnit::Minutes, 1).is_err());
    assert!(SolverLimitRule::try_new(1, TimeUnit::Hours, 0).is_err());
    assert!(SolverLimitRule::try_new(1, TimeUnit::Days, 10_000).is_err());
    let rule = SolverLimitRule::try_new(2, TimeUnit::Hours, 5).unwrap();
    assert_eq!(rule.window_ms(), 7_200_000);
}

#[tokio::test]
async fn controller_enforces_limit_window_across_attempts_with_fixed_clock() {
    let clock = Arc::new(FixedClock::new(50_000));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let solver = FakeSolver::new(
        "solo",
        SolverType::JdLocal,
        FakeBehavior::Answer(CaptchaAnswer::Text("ok".to_owned())),
    );
    let mut settings = CaptchaSettings::default();
    settings.solvers.insert(
        solver.id.clone(),
        SolverSettings {
            limit_rules: vec![SolverLimitRule::try_new(1, TimeUnit::Minutes, 1).unwrap()],
            ..Default::default()
        },
    );
    let controller =
        ChallengeController::new(clock.clone(), ids, settings).with_solver(solver.arc());

    let c1 = challenge("example.com", CaptchaKind::Image);
    assert_eq!(
        controller
            .handle(request(c1, 0, false), CancellationToken::new())
            .await,
        Ok(CaptchaAnswer::Text("ok".to_owned()))
    );

    let c2 = challenge("example.com", CaptchaKind::Image);
    let err = controller
        .handle(request(c2, 0, false), CancellationToken::new())
        .await;
    assert!(matches!(
        err,
        Err(CaptchaError::NoSolver { ref vetoed })
            if vetoed.iter().any(|(_, r)| *r == ChallengeVetoReason::CustomLimitReached)
    ));

    clock.advance(Duration::from_secs(60));
    let c3 = challenge("example.com", CaptchaKind::Image);
    assert_eq!(
        controller
            .handle(request(c3, 0, false), CancellationToken::new())
            .await,
        Ok(CaptchaAnswer::Text("ok".to_owned()))
    );
}

// ---- timeout, actions, stats ----

#[test]
fn defaults_and_timeout_actions_match_contract() {
    let settings = CaptchaSettings::default();
    assert_eq!(settings.captcha_mode, CaptchaMode::Normal);
    assert_eq!(settings.on_hoster_timeout_action, TimeoutAction::Skip);
    assert_eq!(settings.on_crawler_timeout_action, TimeoutAction::Skip);
    assert_eq!(settings.default_challenge_timeout_ms, 600_000);
    assert_eq!(settings.default_max_solver_polling_timeout_ms, 600_000);
    assert!(settings.avoid_auto_solver_for_login_captchas);
    assert_eq!(
        settings.hoster_dialog_default_action,
        HosterCaptchaDialogAction::SkipSingle
    );
    assert_eq!(
        settings.crawler_dialog_default_action,
        CrawlerCaptchaDialogAction::SkipSingle
    );
    assert_eq!(
        settings.interactive_captcha_privacy_level,
        PrivacyLevel::Auto
    );

    let clock = FixedClock::new(10_000);
    let controller = test_controller(CaptchaSettings::default());
    let c = challenge("example.com", CaptchaKind::Image);
    assert_eq!(controller.effective_timeout_ms(&c, 0), 600_000);
    let deadline = controller.deadline_ms(&c, 0);
    assert_eq!(deadline, 1_000_000 + 600_000);
    clock.advance(Duration::from_millis(600_000));
    assert!(!controller.is_expired(deadline));
    assert_eq!(
        controller.settings().timeout_action(&c),
        TimeoutAction::Skip
    );
}

#[tokio::test]
async fn timeout_action_maps_and_records_stats() {
    for action in [
        TimeoutAction::Skip,
        TimeoutAction::SkipHoster,
        TimeoutAction::Retry,
        TimeoutAction::Ask,
    ] {
        let settings = CaptchaSettings {
            on_hoster_timeout_action: action,
            ..Default::default()
        };
        let solver = FakeSolver::new("solo", SolverType::JdLocal, FakeBehavior::Pending);
        let controller = test_controller(settings).with_solver(solver.arc());
        let c = challenge("slow.example", CaptchaKind::Image);
        let err = controller
            .handle(request(c, 10, false), CancellationToken::new())
            .await;
        assert_eq!(err, Err(CaptchaError::TimedOut { action }));
        let total = controller.stats().total();
        assert_eq!(total.requested, 1);
        assert_eq!(total.timeout, 1);
        assert_eq!(total.skipped, 0);
        if action == TimeoutAction::SkipHoster {
            let entries = controller.blacklist_entries();
            assert!(entries
                .iter()
                .any(|e| matches!(&e.matcher, BlacklistMatcher::Host(h) if h == "slow.example")));
        }
    }
}

// ---- blacklist ----

#[tokio::test]
async fn blacklist_short_circuits_before_any_solver_or_counter() {
    let solver = FakeSolver::new(
        "solo",
        SolverType::JdLocal,
        FakeBehavior::Answer(CaptchaAnswer::Text("ok".to_owned())),
    );
    let calls = solver.calls();
    let controller = test_controller(CaptchaSettings::default()).with_solver(solver.arc());
    controller.add_blacklist(BlacklistEntry::host(
        BlacklistSource::Download,
        "blocked.example",
    ));

    let c = challenge("blocked.example", CaptchaKind::Image);
    let err = controller
        .handle(request(c, 0, false), CancellationToken::new())
        .await;
    assert!(matches!(err, Err(CaptchaError::Blacklisted(_))));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(controller.stats().total().requested, 0);

    // Hoster+package entry matches only the exact package.
    let mut c = challenge("pair.example", CaptchaKind::Image);
    c.properties
        .insert("package".to_owned(), serde_json::json!("my-pkg"));
    controller.add_blacklist(BlacklistEntry::hoster_package(
        BlacklistSource::Download,
        "pair.example",
        "my-pkg",
    ));
    assert!(matches!(
        controller
            .handle(request(c.clone(), 0, false), CancellationToken::new())
            .await,
        Err(CaptchaError::Blacklisted(_))
    ));
    c.properties
        .insert("package".to_owned(), serde_json::json!("other-pkg"));
    assert!(controller
        .handle(request(c, 0, false), CancellationToken::new())
        .await
        .is_ok());

    // Regex pattern entry.
    let pattern = BlacklistEntry::pattern(BlacklistSource::Download, r".*evil\d+\.test").unwrap();
    let mut pc = challenge("ok.example", CaptchaKind::Image);
    pc.site_url = Some("https://cdn.evil42.test/path".to_owned());
    assert!(pattern.matches(&pc));
    assert!(BlacklistEntry::pattern(BlacklistSource::Download, "(").is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn blacklist_source_scope_and_session_cleanup() {
    let mut state = BlacklistState::new();
    state.add(BlacklistEntry::host(
        BlacklistSource::Crawler,
        "crawl.example",
    ));
    state.add(BlacklistEntry::host(
        BlacklistSource::Session,
        "sess.example",
    ));
    let download = challenge("crawl.example", CaptchaKind::Image);
    assert!(state.matches(&download).is_none());
    let mut crawler = challenge("crawl.example", CaptchaKind::Image);
    crawler
        .properties
        .insert("crawler".to_owned(), serde_json::json!(true));
    assert!(state.matches(&crawler).is_some());
    assert!(state
        .matches(&challenge("sess.example", CaptchaKind::Image))
        .is_some());
    assert_eq!(state.clear_session(), 1);
    assert!(state
        .matches(&challenge("sess.example", CaptchaKind::Image))
        .is_none());
}

// ---- answer validation / invalidation ----

struct AcceptText(&'static str);

impl AnswerValidator for AcceptText {
    fn validate(&self, _challenge: &CaptchaChallenge, answer: &CaptchaAnswer) -> ValidationResult {
        match answer {
            CaptchaAnswer::Text(t) if t == self.0 => ValidationResult::Valid,
            _ => ValidationResult::Invalid,
        }
    }
}

#[tokio::test]
async fn rejected_answer_invalidates_and_advances_to_next_solver() {
    let first = FakeSolver::new(
        "jac",
        SolverType::JdLocal,
        FakeBehavior::Answer(CaptchaAnswer::Text("wrong".to_owned())),
    )
    .with_delay(Duration::from_secs(30))
    .with_features(SolverFeatures::REPORT_INVALID);
    let second = FakeSolver::new(
        "dialog",
        SolverType::JdLocalDialog,
        FakeBehavior::Answer(CaptchaAnswer::Text("good".to_owned())),
    )
    .with_features(SolverFeatures::REPORT_VALID);
    let first_reports = first.reports.clone();
    let second_reports = second.reports.clone();
    let controller = test_controller(CaptchaSettings::default())
        .with_validator(Arc::new(AcceptText("good")))
        .with_solver(first.arc())
        .with_solver(second.arc());

    let mut c = challenge("example.com", CaptchaKind::Image);
    c.properties
        .insert("link_id".to_owned(), serde_json::json!(7));
    let answer = tokio::time::timeout(
        Duration::from_secs(1),
        controller.handle(request(c, 0, false), CancellationToken::new()),
    )
    .await
    .expect("rejected answer must advance immediately")
    .unwrap();
    assert_eq!(answer, CaptchaAnswer::Text("good".to_owned()));

    let total = controller.stats().total();
    assert_eq!(total.requested, 1);
    assert_eq!(total.answered, 2);
    assert_eq!(total.incorrect, 1);
    assert_eq!(total.correct, 1);
    let attempt = controller.stats().attempt(rd_core::LinkId(7)).unwrap();
    assert_eq!(attempt.counters.correct, 1);
    assert_eq!(attempt.last_captcha_type, Some(CaptchaKind::Image));

    let jac_stats = controller.stats().solver(&CaptchaSolverId::new("jac"));
    assert_eq!(jac_stats.counters.requested, 1);
    assert_eq!(jac_stats.counters.incorrect, 1);
    assert_eq!(jac_stats.solves, 1);
    let dialog_stats = controller.stats().solver(&CaptchaSolverId::new("dialog"));
    assert_eq!(dialog_stats.counters.correct, 1);
    assert_eq!(dialog_stats.counters.answered, 1);

    assert_eq!(
        *first_reports.lock().unwrap(),
        vec![ValidationResult::Invalid]
    );
    assert_eq!(
        *second_reports.lock().unwrap(),
        vec![ValidationResult::Valid]
    );
}

#[tokio::test]
async fn first_unsolved_solver_advances_next_without_waiting_delay() {
    let first = FakeSolver::new(
        "jac",
        SolverType::JdLocal,
        FakeBehavior::Error(SolverError::Unsolvable),
    )
    .with_delay(Duration::from_secs(30));
    let second = FakeSolver::new(
        "dialog",
        SolverType::JdLocalDialog,
        FakeBehavior::Answer(CaptchaAnswer::Text("good".to_owned())),
    );
    let controller = test_controller(CaptchaSettings::default())
        .with_solver(first.arc())
        .with_solver(second.arc());
    let c = challenge("example.com", CaptchaKind::Image);
    let answer = tokio::time::timeout(
        Duration::from_secs(1),
        controller.handle(request(c, 0, false), CancellationToken::new()),
    )
    .await
    .expect("next solver must start immediately after unsolved previous")
    .unwrap();
    assert_eq!(answer, CaptchaAnswer::Text("good".to_owned()));
}

#[tokio::test]
async fn no_solvers_returns_no_solver_and_counts_skip() {
    let controller = test_controller(CaptchaSettings::default());
    let c = challenge("example.com", CaptchaKind::Image);
    let err = controller
        .handle(request(c, 0, false), CancellationToken::new())
        .await;
    assert!(matches!(err, Err(CaptchaError::NoSolver { .. })));
    let total = controller.stats().total();
    assert_eq!(total.requested, 1);
    assert_eq!(total.skipped, 1);
}

#[tokio::test]
async fn skip_all_never_calls_solver_and_returns_all_skip() {
    let solver = FakeSolver::new(
        "solo",
        SolverType::JdLocal,
        FakeBehavior::Answer(CaptchaAnswer::Text("ok".to_owned())),
    );
    let calls = solver.calls();
    let settings = CaptchaSettings {
        captcha_mode: CaptchaMode::SkipAll,
        ..Default::default()
    };
    let controller = test_controller(settings).with_solver(solver.arc());
    let c = challenge("example.com", CaptchaKind::Image);
    let err = controller
        .handle(request(c, 0, false), CancellationToken::new())
        .await;
    assert_eq!(err, Err(CaptchaError::Skipped(SkipRequest::All)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

// ---- admission queue ----

struct GateSolver {
    calls: AtomicUsize,
    gate: Arc<tokio::sync::Notify>,
    order: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl CaptchaSolver for GateSolver {
    fn id(&self) -> &CaptchaSolverId {
        static ID: std::sync::LazyLock<CaptchaSolverId> =
            std::sync::LazyLock::new(|| CaptchaSolverId::new("gate"));
        &ID
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdLocal
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        all_kinds_static()
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        _cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        let tag = challenge
            .properties
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        self.order.lock().unwrap().push(tag);
        if n == 0 {
            self.gate.notified().await;
        }
        Ok(CaptchaAnswer::Text("ok".to_owned()))
    }
}

fn all_kinds_static() -> &'static [CaptchaKind] {
    static KINDS: std::sync::LazyLock<Vec<CaptchaKind>> = std::sync::LazyLock::new(all_kinds);
    &KINDS
}

fn tagged_challenge(tag: &str, priority: i64) -> CaptchaChallenge {
    let mut c = challenge("queue.example", CaptchaKind::Image);
    c.properties
        .insert("tag".to_owned(), serde_json::json!(tag));
    c.properties
        .insert("priority".to_owned(), serde_json::json!(priority));
    c
}

#[tokio::test]
async fn admission_queue_runs_priority_first_then_fifo() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let order = Arc::new(Mutex::new(Vec::new()));
    let solver = Arc::new(GateSolver {
        calls: AtomicUsize::new(0),
        gate: gate.clone(),
        order: order.clone(),
    });
    let settings = CaptchaSettings::default();
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_000_000));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let controller = Arc::new(
        ChallengeController::new(clock, ids, settings)
            .with_max_active(1)
            .with_solver(solver),
    );

    let first = tokio::spawn({
        let c = controller.clone();
        async move {
            let ch = tagged_challenge("first", 0);
            c.handle(request(ch, 0, false), CancellationToken::new())
                .await
        }
    });
    while order.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }

    let low = tokio::spawn({
        let c = controller.clone();
        async move {
            let ch = tagged_challenge("low", 0);
            c.handle(request(ch, 0, false), CancellationToken::new())
                .await
        }
    });
    while controller.queued_count() < 1 {
        tokio::task::yield_now().await;
    }
    let high = tokio::spawn({
        let c = controller.clone();
        async move {
            let ch = tagged_challenge("high", 10);
            c.handle(request(ch, 0, false), CancellationToken::new())
                .await
        }
    });
    while controller.queued_count() < 2 {
        tokio::task::yield_now().await;
    }
    gate.notify_one();
    first.await.unwrap().unwrap();
    low.await.unwrap().unwrap();
    high.await.unwrap().unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["first", "high", "low"]);
}

// ---- config ----

#[test]
fn settings_from_rd_config_reads_captcha_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    std::fs::create_dir_all(home.join("cfg")).unwrap();
    std::fs::write(
        home.join("cfg/captcha.json"),
        serde_json::to_vec(&serde_json::json!({
            "CaptchaMode": "SKIP_ALL",
            "DefaultChallengeTimeout": 123_456,
            "DefaultMaxSolverChallengePollingTimeoutMillis": 300_000,
            "AvoidAutoSolverForLoginCaptchas": false,
            "OnHosterCaptchaTimeoutAction": "RETRY",
            "OnCrawlerCaptchaTimeoutAction": "ASK",
            "HosterCaptchaDialogDefaultAction": "BLOCK_HOSTER",
            "InteractiveCaptchaPrivacyLevel": "STRICT",
            "SolverOrder": ["browser", "jac"]
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg = ConfigService::open(AppPaths::from_home(home)).unwrap();
    let settings = CaptchaSettings::from_config(&cfg);
    assert_eq!(settings.captcha_mode, CaptchaMode::SkipAll);
    assert_eq!(settings.default_challenge_timeout_ms, 123_456);
    assert_eq!(settings.default_max_solver_polling_timeout_ms, 300_000);
    assert!(!settings.avoid_auto_solver_for_login_captchas);
    assert_eq!(settings.on_hoster_timeout_action, TimeoutAction::Retry);
    assert_eq!(settings.on_crawler_timeout_action, TimeoutAction::Ask);
    assert_eq!(
        settings.hoster_dialog_default_action,
        HosterCaptchaDialogAction::BlockHoster
    );
    assert_eq!(
        settings.interactive_captcha_privacy_level,
        PrivacyLevel::Strict
    );
    assert_eq!(
        settings.solver_order,
        vec![CaptchaSolverId::new("browser"), CaptchaSolverId::new("jac")]
    );
}

// ---- stats store ----

#[test]
fn stats_store_persists_solver_aggregates_and_totals_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("captcha_stats.json");
    let store = InMemoryCaptchaStatsStore::with_json_path(&path);
    store.record(StatEvent::solver(
        CaptchaSolverId::new("jac"),
        CaptchaCounter::Requested,
        None,
    ));
    store.record(StatEvent::solver(
        CaptchaSolverId::new("jac"),
        CaptchaCounter::Answered,
        Some(42),
    ));
    store.record(StatEvent::attempt(
        Some(rd_core::LinkId(3)),
        CaptchaCounter::Correct,
    ));

    let reloaded = InMemoryCaptchaStatsStore::with_json_path(&path);
    let jac = reloaded.solver(&CaptchaSolverId::new("jac"));
    assert_eq!(jac.counters.requested, 1);
    assert_eq!(jac.counters.answered, 1);
    assert_eq!(jac.total_time_ms, 42);
    assert_eq!(jac.last_time_ms, Some(42));
    assert_eq!(jac.solves, 1);
    assert_eq!(reloaded.total().correct, 1);
    assert!(reloaded.attempt(rd_core::LinkId(3)).is_none());
}

// ---- privacy ----

#[test]
fn privacy_filtering_by_level_and_kind() {
    let image = CaptchaKind::Image;
    let token = CaptchaKind::Recaptcha;
    let raw = "https://hoster.example/download/abc?token=secret#frag";
    let url = Some(raw);

    assert_eq!(filter_site_url(image, url, PrivacyLevel::Auto), Ok(None));
    assert_eq!(
        filter_site_url(token, url, PrivacyLevel::Auto),
        Ok(Some(raw.to_owned()))
    );
    assert_eq!(
        filter_site_url(token, url, PrivacyLevel::Normal),
        Ok(Some("https://hoster.example".to_owned()))
    );
    assert_eq!(
        filter_site_url(image, url, PrivacyLevel::Strict),
        Ok(Some("https://hoster.example".to_owned()))
    );
    assert_eq!(
        filter_site_url(token, url, PrivacyLevel::Strict),
        Err(PrivacyVeto::FullUrlRequired)
    );
    assert_eq!(
        reduce_to_origin("https://hoster.example:8443/x"),
        Some("https://hoster.example:8443".to_owned())
    );
    assert!(kind_requires_full_url(token));
    assert!(!kind_requires_full_url(image));
}

// ---- external solver client ----

fn fixture_client(
    transport: &Arc<FixtureTransport>,
    kinds: Vec<CaptchaKind>,
    privacy: PrivacyLevel,
) -> ExternalSolverClient {
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(transport));
    ExternalSolverClient::new(
        http,
        CaptchaSolverId::new("twocaptcha"),
        "https://solver.test/api/solve",
        "secret-key",
        kinds,
        privacy,
    )
    .unwrap()
}

#[tokio::test]
async fn external_solver_json_success_filters_url_and_redacts_key() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        rd_http::Method::Post,
        "https://solver.test/api/*",
        FixtureResponse::ok()
            .header("Content-Type", "application/json")
            .text(r#"{"status":"ok","answer":"solved-token"}"#),
    );
    let client = fixture_client(
        &transport,
        vec![CaptchaKind::Recaptcha],
        PrivacyLevel::Normal,
    );
    assert!(format!("{client:?}").contains("[redacted]"));
    assert!(!format!("{client:?}").contains("secret-key"));

    let mut c = challenge("hoster.example", CaptchaKind::Recaptcha);
    c.site_url = Some("https://hoster.example/private/path?token=abc".to_owned());
    c.properties
        .insert("site_key".to_owned(), serde_json::json!("site-key-1"));
    let answer = client.solve(&c, CancellationToken::new()).await.unwrap();
    assert_eq!(answer, CaptchaAnswer::Token("solved-token".to_owned()));

    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 1);
    let body = recorded[0].body.as_ref().unwrap();
    let body_text = String::from_utf8_lossy(body);
    assert!(body_text.contains(r#""site_url":"https://hoster.example""#));
    assert!(body_text.contains(r#""site_key":"site-key-1""#));
    assert!(!body_text.contains("private"));
    assert!(!body_text.contains("token=abc"));
    assert!(recorded[0]
        .header("content-type")
        .is_some_and(|v| v.starts_with("application/json")));
}

#[tokio::test]
async fn external_solver_multipart_image_and_auto_privacy() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        rd_http::Method::Post,
        "https://solver.test/api/*",
        FixtureResponse::ok()
            .header("Content-Type", "application/json")
            .text(r#"{"status":"ok","answer":"abc123"}"#),
    );
    let client = fixture_client(&transport, vec![CaptchaKind::Image], PrivacyLevel::Auto);
    let mut c = challenge("img.example", CaptchaKind::Image);
    c.site_url = Some("https://img.example/private?x=1".to_owned());
    c.image_png = Some(vec![0x89, b'P', b'N', b'G', 1, 2, 3]);
    let answer = client.solve(&c, CancellationToken::new()).await.unwrap();
    assert_eq!(answer, CaptchaAnswer::Text("abc123".to_owned()));

    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 1);
    let content_type = recorded[0].header("content-type").unwrap();
    assert!(content_type.starts_with("multipart/form-data; boundary="));
    let body = recorded[0].body.as_ref().unwrap();
    let body_text = String::from_utf8_lossy(body);
    assert!(body_text.contains("name=\"image\"; filename=\"captcha.png\""));
    assert!(body_text.contains("name=\"kind\""));
    assert!(body_text.contains("IMAGE"));
    assert!(!body_text.contains("private"));
    // Raw PNG bytes are embedded after the image part headers.
    assert!(body.windows(4).any(|w| w == [0x89, b'P', b'N', b'G']));
}

#[tokio::test]
async fn external_solver_rejects_error_response_and_strict_privacy_vetoes() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        rd_http::Method::Post,
        "https://solver.test/api/*",
        FixtureResponse::ok()
            .header("Content-Type", "application/json")
            .text(r#"{"error":"ERROR_CAPTCHA_UNSOLVABLE"}"#),
    );
    let client = fixture_client(
        &transport,
        vec![CaptchaKind::Recaptcha],
        PrivacyLevel::Normal,
    );
    let mut c = challenge("hoster.example", CaptchaKind::Recaptcha);
    c.site_url = Some("https://hoster.example/page".to_owned());
    let err = client.solve(&c, CancellationToken::new()).await;
    assert_eq!(err, Err(SolverError::Rejected));

    let strict_transport = Arc::new(FixtureTransport::new());
    let strict = fixture_client(
        &strict_transport,
        vec![CaptchaKind::Recaptcha],
        PrivacyLevel::Strict,
    );
    let err = strict.solve(&c, CancellationToken::new()).await;
    assert!(matches!(err, Err(SolverError::Unavailable(_))));
    assert_eq!(strict_transport.request_count(), 0);
}

struct TimeoutHttp;

#[async_trait]
impl HttpClient for TimeoutHttp {
    async fn request(
        &self,
        _profile: &mut BrowserProfile,
        _req: RequestSpec,
    ) -> Result<Response, HttpError> {
        Err(HttpError::Timeout {
            phase: TimeoutPhase::Connect,
        })
    }
}

#[tokio::test]
async fn external_solver_maps_http_timeout() {
    let client = ExternalSolverClient::new(
        Arc::new(TimeoutHttp),
        CaptchaSolverId::new("twocaptcha"),
        "https://solver.test/api/solve",
        "secret-key",
        vec![CaptchaKind::Recaptcha],
        PrivacyLevel::Normal,
    )
    .unwrap();
    let mut c = challenge("hoster.example", CaptchaKind::Recaptcha);
    c.site_url = Some("https://hoster.example/page".to_owned());
    let err = client.solve(&c, CancellationToken::new()).await;
    assert_eq!(err, Err(SolverError::Timeout));
}

#[test]
fn external_answer_parsing_per_kind() {
    assert_eq!(
        parse_external_answer(CaptchaKind::Image, " abc "),
        Ok(CaptchaAnswer::Text("abc".to_owned()))
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::Click, "10,20"),
        Ok(CaptchaAnswer::Point { x: 10, y: 20 })
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::MultiClick, "1,2;3,4"),
        Ok(CaptchaAnswer::Points(vec![(1, 2), (3, 4)]))
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::Recaptcha, "tok"),
        Ok(CaptchaAnswer::Token("tok".to_owned()))
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::Oauth, "acct"),
        Ok(CaptchaAnswer::OauthAccount("acct".to_owned()))
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::Click, "bad"),
        Err(SolverError::Rejected)
    );
    assert_eq!(
        parse_external_answer(CaptchaKind::Image, "  "),
        Err(SolverError::Rejected)
    );
}

// ---- dialog / browser / remote / jac ----

#[tokio::test]
async fn dialog_solver_exposes_pending_request_and_accepts_answer() {
    let solver = Arc::new(DialogSolver::new());
    let mut rx = solver.subscribe();
    let mut c = challenge("example.com", CaptchaKind::Image);
    c.id = CaptchaId(42);
    c.image_png = Some(vec![1, 2, 3]);
    c.site_url = Some("https://example.com/c".to_owned());
    let solver_task = {
        let s = solver.clone();
        let ch = c.clone();
        tokio::spawn(async move { s.solve(&ch, CancellationToken::new()).await })
    };
    let req = rx.recv().await.unwrap();
    assert_eq!(req.challenge_id, CaptchaId(42));
    assert_eq!(req.image_png, Some(vec![1, 2, 3]));
    assert_eq!(solver.pending_count(), 1);
    assert!(solver.submit(DialogAnswer {
        challenge_id: CaptchaId(42),
        payload: DialogAnswerPayload::Submit(CaptchaAnswer::Text("typed".to_owned())),
    }));
    assert_eq!(
        solver_task.await.unwrap(),
        Ok(CaptchaAnswer::Text("typed".to_owned()))
    );
    assert_eq!(solver.pending_count(), 0);
    assert!(!solver.submit(DialogAnswer {
        challenge_id: CaptchaId(42),
        payload: DialogAnswerPayload::Refresh,
    }));
}

#[tokio::test]
async fn dialog_solver_maps_refresh_and_cancel() {
    let solver = Arc::new(DialogSolver::new());
    let mut rx = solver.subscribe();
    let c = challenge("example.com", CaptchaKind::Image);
    let task = {
        let s = solver.clone();
        let ch = c.clone();
        tokio::spawn(async move { s.solve(&ch, CancellationToken::new()).await })
    };
    let req = rx.recv().await.unwrap();
    solver.submit(DialogAnswer {
        challenge_id: req.challenge_id,
        payload: DialogAnswerPayload::Refresh,
    });
    assert_eq!(
        task.await.unwrap(),
        Err(SolverError::Skipped(SkipRequest::Refresh))
    );

    let cancel = CancellationToken::new();
    let task = {
        let s = solver.clone();
        let ch = c.clone();
        let token = cancel.clone();
        tokio::spawn(async move { s.solve(&ch, token).await })
    };
    let _ = rx.recv().await.unwrap();
    cancel.cancel();
    assert_eq!(task.await.unwrap(), Err(SolverError::Cancelled));
    assert_eq!(solver.pending_count(), 0);
}

#[tokio::test]
async fn browser_solver_filters_url_by_privacy_and_answers() {
    let solver = Arc::new(BrowserSolver::new().with_privacy(PrivacyLevel::Normal));
    let mut rx = solver.subscribe();
    let mut c = challenge("example.com", CaptchaKind::Recaptcha);
    c.id = CaptchaId(9);
    c.site_url = Some("https://example.com/a/b?token=1".to_owned());
    let task = {
        let s = solver.clone();
        let ch = c.clone();
        tokio::spawn(async move { s.solve(&ch, CancellationToken::new()).await })
    };
    let req = rx.recv().await.unwrap();
    assert_eq!(req.site_url.as_deref(), Some("https://example.com"));
    assert!(solver.submit(BrowserAnswer {
        challenge_id: CaptchaId(9),
        payload: BrowserAnswerPayload::Submit(CaptchaAnswer::Token("btok".to_owned())),
    }));
    assert_eq!(
        task.await.unwrap(),
        Ok(CaptchaAnswer::Token("btok".to_owned()))
    );
}

struct FakeMyJd;

#[async_trait]
impl MyJdRemoteSolver for FakeMyJd {
    async fn solve_remote(
        &self,
        _challenge: &CaptchaChallenge,
        _cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        Ok(CaptchaAnswer::Token("remote-token".to_owned()))
    }
}

#[tokio::test]
async fn myjd_remote_service_delegates_and_reports_type() {
    let service = MyJdRemoteService::new(Arc::new(FakeMyJd));
    assert_eq!(service.solver_type(), SolverType::JdRemoteMyJd);
    assert!(!service.is_local());
    assert!(service.requires_human());
    let c = challenge("example.com", CaptchaKind::Recaptcha);
    assert_eq!(
        service.solve(&c, CancellationToken::new()).await,
        Ok(CaptchaAnswer::Token("remote-token".to_owned()))
    );
}

struct CountingOcr(Arc<AtomicUsize>, &'static str);

impl OcrEngine for CountingOcr {
    fn recognize(&self, _image_png: &[u8]) -> Result<String, OcrError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(self.1.to_owned())
    }
}

#[tokio::test]
async fn jac_lite_default_unsolvable_and_injected_engine_only_for_image() {
    let default_solver = JacLiteSolver::new();
    let mut c = challenge("example.com", CaptchaKind::Image);
    c.image_png = Some(vec![0x89, b'P', b'N', b'G']);
    assert_eq!(
        default_solver.solve(&c, CancellationToken::new()).await,
        Err(SolverError::Unsolvable)
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let solver = JacLiteSolver::with_engine(CountingOcr(calls.clone(), "ocr-text"));
    assert_eq!(
        solver.solve(&c, CancellationToken::new()).await,
        Ok(CaptchaAnswer::Text("ocr-text".to_owned()))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let token = challenge("example.com", CaptchaKind::Recaptcha);
    assert_eq!(
        solver.solve(&token, CancellationToken::new()).await,
        Err(SolverError::Unsolvable)
    );
    let mut no_image = challenge("example.com", CaptchaKind::Image);
    no_image.image_png = None;
    assert_eq!(
        solver.solve(&no_image, CancellationToken::new()).await,
        Err(SolverError::Unsolvable)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct SlowOcr;

impl OcrEngine for SlowOcr {
    fn recognize(&self, _image_png: &[u8]) -> Result<String, OcrError> {
        std::thread::sleep(Duration::from_millis(100));
        Ok("late".to_owned())
    }
}

#[tokio::test]
async fn jac_lite_window_bounds_slow_engine() {
    let solver = JacLiteSolver::with_engine(SlowOcr).with_window(Duration::from_millis(5));
    let mut c = challenge("example.com", CaptchaKind::Image);
    c.image_png = Some(vec![0x89, b'P', b'N', b'G']);
    let res = tokio::time::timeout(
        Duration::from_secs(1),
        solver.solve(&c, CancellationToken::new()),
    )
    .await
    .expect("jac-lite must respect its window");
    assert_eq!(res, Err(SolverError::Timeout));
}

#[tokio::test]
async fn refresh_and_aborted_counters_are_distinct() {
    let refresh_solver = FakeSolver::new(
        "jac",
        SolverType::JdLocal,
        FakeBehavior::Error(SolverError::Skipped(SkipRequest::Refresh)),
    );
    let controller = test_controller(CaptchaSettings::default()).with_solver(refresh_solver.arc());
    let c = challenge("example.com", CaptchaKind::Image);
    let err = controller
        .handle(request(c, 0, false), CancellationToken::new())
        .await;
    assert_eq!(err, Err(CaptchaError::Skipped(SkipRequest::Refresh)));
    let total = controller.stats().total();
    assert_eq!(total.refresh, 1);
    assert_eq!(total.skipped, 0);
    assert_eq!(total.aborted, 0);

    let pending = FakeSolver::new("slow", SolverType::JdLocal, FakeBehavior::Pending);
    let controller = Arc::new(
        ChallengeController::new(
            Arc::new(FixedClock::new(1_000_000)),
            SeqIdGen::at(1),
            CaptchaSettings::default(),
        )
        .with_solver(pending.arc()),
    );
    let cancel = CancellationToken::new();
    let task = {
        let c = controller.clone();
        let token = cancel.clone();
        tokio::spawn(async move {
            let ch = challenge("example.com", CaptchaKind::Image);
            c.handle(request(ch, 0, false), token).await
        })
    };
    let solver_id = CaptchaSolverId::new("slow");
    while controller.stats().solver(&solver_id).counters.requested == 0 {
        tokio::task::yield_now().await;
    }
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("cancel must end the challenge")
        .unwrap();
    assert_eq!(result, Err(CaptchaError::Cancelled));
    let total = controller.stats().total();
    assert_eq!(total.aborted, 1);
    assert_eq!(total.skipped, 0);
    assert_eq!(controller.active_count(), 0);
}

// ---- controller handle / events ----

#[tokio::test]
async fn challenge_handler_handle_maps_errors_and_publishes_events() {
    let bus = EventBus::new(16);
    let mut rx = bus.subscribe();
    let solver = FakeSolver::new(
        "solo",
        SolverType::JdLocal,
        FakeBehavior::Answer(CaptchaAnswer::Text("ok".to_owned())),
    );
    let controller = Arc::new(
        ChallengeController::new(
            Arc::new(FixedClock::new(1_000)),
            SeqIdGen::at(5),
            CaptchaSettings::default(),
        )
        .with_events(bus.clone())
        .with_solver(solver.arc()),
    );
    let handle = ChallengeControllerHandle::new(controller.clone());

    let c = challenge("example.com", CaptchaKind::Image);
    let answer = handle
        .handle(request(c, 0, false), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(answer, CaptchaAnswer::Text("ok".to_owned()));

    let mut topics = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        topics.push(ev.topic.clone());
    }
    assert!(topics.contains(&event_topics::CAPTCHA_REQUESTED.to_owned()));
    assert!(topics.contains(&event_topics::CAPTCHA_SOLVER_STARTED.to_owned()));
    assert!(topics.contains(&event_topics::CAPTCHA_SOLVED.to_owned()));

    controller.add_blacklist(BlacklistEntry::all(BlacklistSource::Session));
    let c = challenge("example.com", CaptchaKind::Image);
    let err = handle
        .handle(request(c, 0, false), CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, ChallengeError::Internal(_)));

    let empty =
        ChallengeControllerHandle::new(Arc::new(test_controller(CaptchaSettings::default())));
    let c = challenge("example.com", CaptchaKind::Image);
    let err = empty
        .handle(request(c, 0, false), CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, ChallengeError::NoSolver));
}

// ---- turnstile / managed challenge solver ----

#[tokio::test]
async fn turnstile_solver_only_accepts_turnstile_challenges() {
    let solver = TurnstileSolver::new();
    assert_eq!(solver.supported_kinds(), &[CaptchaKind::Turnstile]);
    assert_eq!(solver.solver_type(), SolverType::JdLocal);
    assert!(!solver.requires_human());
    assert!(solver.is_local());
    assert_eq!(solver.id().as_str(), "turnstile");

    let mut image = challenge("example.com", CaptchaKind::Image);
    image.site_url = Some("https://example.com/captcha".to_owned());
    let err = solver.solve(&image, CancellationToken::new()).await;
    assert!(matches!(err, Err(SolverError::Unsupported(_))));

    let mut turnstile = challenge("example.com", CaptchaKind::Turnstile);
    turnstile.site_url = Some("https://example.com/login".to_owned());
    let err = solver
        .solve_with_profile(
            &turnstile,
            &mut BrowserProfile::new(),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(err, Err(TurnstileError::MissingHttp));
}

#[tokio::test]
async fn turnstile_solver_returns_token_and_scopes_clearance_cookie() {
    let transport = Arc::new(FixtureTransport::new());
    let page = r#"<!doctype html><html><body>
<div class="cf-turnstile" data-sitekey="0x4AAA" data-action="login"></div>
<form><input type="hidden" name="cf-turnstile-response" value="turnstile-token-1"></form>
</body></html>"#;
    transport.expect(
        rd_http::Method::Get,
        "https://site.test/login",
        FixtureResponse::ok()
            .header("server", "cloudflare")
            .set_cookie("cf_clearance=clear-abc; Path=/; Secure; HttpOnly")
            .text(page),
    );
    let solver = TurnstileSolver::new().with_http(Arc::new(fixture_engine(&transport)));
    let mut c = challenge("site.test", CaptchaKind::Turnstile);
    c.site_url = Some("https://site.test/login".to_owned());
    let mut profile_a = BrowserProfile::new();
    let profile_b = BrowserProfile::new();
    let solution = solver
        .solve_with_profile(&c, &mut profile_a, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(solution.token, "turnstile-token-1");
    let clearance = solution.cookies.clearance().expect("clearance handed off");
    assert_eq!(clearance.value, "clear-abc");
    let url = url::Url::parse("https://site.test/download").unwrap();
    let header = profile_a
        .cookies
        .header_for(&url, profile_a.now_ms())
        .unwrap_or_default();
    assert!(header.contains("cf_clearance=clear-abc"), "{header}");
    assert!(profile_b.cookies.is_empty());
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn turnstile_solver_registers_with_controller_and_vetoes_other_kinds() {
    let transport = Arc::new(FixtureTransport::new());
    let page = r#"<div class="cf-turnstile" data-sitekey="0xKEY"></div>
<input name="cf-turnstile-response" value="ctrl-token">"#;
    transport.expect(
        rd_http::Method::Get,
        "https://site.test/challenge",
        FixtureResponse::ok()
            .set_cookie("cf_clearance=c1; Path=/")
            .text(page),
    );
    let controller = test_controller(CaptchaSettings::default());
    let solver = Arc::new(TurnstileSolver::new().with_http(Arc::new(fixture_engine(&transport))));
    controller.register_solver(solver);
    let mut c = challenge("site.test", CaptchaKind::Turnstile);
    c.site_url = Some("https://site.test/challenge".to_owned());
    let answer = controller
        .handle(request(c, 5_000, false), CancellationToken::new())
        .await
        .unwrap();
    match answer {
        CaptchaAnswer::TokenWithCookies { token, cookies } => {
            assert_eq!(token, "ctrl-token");
            assert_eq!(cookies.len(), 1);
            assert_eq!(cookies[0].key, "cf_clearance");
            assert_eq!(cookies[0].value, "c1");
        }
        other => panic!("expected token with cookies, got {other:?}"),
    }

    let mut c = challenge("site.test", CaptchaKind::Image);
    c.site_url = Some("https://site.test/challenge".to_owned());
    let err = controller
        .handle(request(c, 5_000, false), CancellationToken::new())
        .await
        .unwrap_err();
    match err {
        CaptchaError::NoSolver { vetoed } => {
            assert_eq!(vetoed.len(), 1);
            assert_eq!(vetoed[0].0, CaptchaSolverId::new("turnstile"));
            assert_eq!(vetoed[0].1, ChallengeVetoReason::UnsupportedBySolver);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn turnstile_solver_solves_bounded_pow_and_reports_javascript_limit() {
    let transport = Arc::new(FixtureTransport::new());
    let pow_program = r#"var _cfg={ _budget:100,_prefix:'a66dee48aa0fdbab|1796755567299|0|',_salt:'aayiAhPCbdoqQIgZTgQPExNEdJMIRoSJCJRyGhTAmdiLGuauAKuSDORZKEReCzbqKVcGoEFdxUxJbjrlKvabSYnqvocysEaOiWZJvadEGIliYpmzLwwRVEckqONHzHSX'};~function(){var r=performance[x]()+_cfg._budget;var T=0;var p="";var g=-1;var f=0;do{var B=_cfg._prefix+""+f++;var k=await O(B+_cfg._salt);var u=G(k);T++;if(u>g){p=B;g=u}}while(performance[x]()<r);postMessage({"_out":{"_best":p,"_count":T,"_bits":g}})}()"#;
    let page = format!(
        "<html><body>var _cf_chl_opt={{cType:'managed'}};<script>{pow_program}</script></body></html>"
    );
    transport.always(
        rd_http::Method::Get,
        "https://site.test/challenge",
        FixtureResponse::new(403)
            .header("cf-mitigated", "challenge")
            .set_cookie("cf_clearance=pre; Path=/")
            .text(&page),
    );
    let solver = TurnstileSolver::new()
        .with_http(Arc::new(fixture_engine(&transport)))
        .with_max_pow_hashes(8);
    let mut c = challenge("site.test", CaptchaKind::Turnstile);
    c.site_url = Some("https://site.test/challenge".to_owned());
    let mut profile = BrowserProfile::new();
    let err = solver
        .solve_with_profile(&c, &mut profile, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        TurnstileError::TokenIssuanceUnsupported {
            flavor: CloudflareChallengeKind::Managed,
            pow_solved: true,
        }
    );
    let url = url::Url::parse("https://site.test/").unwrap();
    let header = profile
        .cookies
        .header_for(&url, profile.now_ms())
        .unwrap_or_default();
    assert!(header.contains("cf_clearance=pre"), "{header}");
    assert_eq!(transport.request_count(), 1);

    let mapped = solver.solve(&c, CancellationToken::new()).await;
    assert!(matches!(mapped, Err(SolverError::Unsupported(_))));
    assert_eq!(transport.request_count(), 2);
}

#[tokio::test]
async fn turnstile_solver_maps_blocked_unknown_and_transport_errors() {
    let transport = Arc::new(FixtureTransport::new());
    transport.always(
        rd_http::Method::Get,
        "https://site.test/blocked",
        FixtureResponse::new(403)
            .header("cf-mitigated", "block")
            .set_cookie("cf_clearance=blocked-cookie; Path=/")
            .text("<html>denied</html>"),
    );
    let solver = TurnstileSolver::new().with_http(Arc::new(fixture_engine(&transport)));
    let mut c = challenge("site.test", CaptchaKind::Turnstile);
    c.site_url = Some("https://site.test/blocked".to_owned());
    let mut blocked_profile = BrowserProfile::new();
    let err = solver
        .solve_with_profile(&c, &mut blocked_profile, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err, TurnstileError::Blocked);
    assert!(blocked_profile.cookies.is_empty());
    assert_eq!(
        solver.solve(&c, CancellationToken::new()).await,
        Err(SolverError::Unsolvable)
    );

    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        rd_http::Method::Get,
        "https://site.test/plain",
        FixtureResponse::ok()
            .set_cookie("cf_clearance=plain-cookie; Path=/")
            .text("<html>hello</html>"),
    );
    let solver = TurnstileSolver::new().with_http(Arc::new(fixture_engine(&transport)));
    let mut c = challenge("site.test", CaptchaKind::Turnstile);
    c.site_url = Some("https://site.test/plain".to_owned());
    let mut plain_profile = BrowserProfile::new();
    let err = solver
        .solve_with_profile(&c, &mut plain_profile, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, TurnstileError::UnsupportedChallenge(_)));
    assert!(plain_profile.cookies.is_empty());

    let transport = Arc::new(FixtureTransport::new());
    let solver = TurnstileSolver::new().with_http(Arc::new(fixture_engine(&transport)));
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = solver
        .solve_with_profile(&c, &mut BrowserProfile::new(), cancel)
        .await
        .unwrap_err();
    assert_eq!(err, TurnstileError::Cancelled);
    assert_eq!(transport.request_count(), 0);

    let solver = TurnstileSolver::new().with_http(Arc::new(TimeoutHttp));
    let err = solver
        .solve_with_profile(&c, &mut BrowserProfile::new(), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err, TurnstileError::Timeout);
    assert_eq!(
        solver.solve(&c, CancellationToken::new()).await,
        Err(SolverError::Timeout)
    );
}
