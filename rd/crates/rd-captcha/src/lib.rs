//! Captcha subsystem: challenge controller, solver registry, blacklist, settings,
//! JAC-lite OCR hook, dialog/browser/remote solver adapters and the external HTTP solver
//! client (docs/rust-gpui/11-captcha.md).

pub mod blacklist;
pub mod browser;
pub mod controller;
pub mod dialog;
pub mod external;
pub mod jac;
pub mod privacy;
pub mod props;
pub mod remote;
pub mod settings;
pub mod solver;
pub mod stats;
pub mod turnstile;

#[cfg(test)]
mod tests;

pub use blacklist::{
    BlacklistEntry, BlacklistError, BlacklistMatcher, BlacklistSource, BlacklistState,
};
pub use browser::{
    BrowserAnswer, BrowserAnswerPayload, BrowserRequest, BrowserSolver, BROWSER_SUPPORTED_KINDS,
};
pub use controller::{
    event_topics, map_challenge_error, AcceptAnyValidator, AnswerValidator, CaptchaError,
    ChallengeController, ChallengeControllerHandle,
};
pub use dialog::{
    DialogAnswer, DialogAnswerPayload, DialogRequest, DialogSolver, DIALOG_SUPPORTED_KINDS,
};
pub use external::{
    parse_external_answer, ApiKey, ExternalSolveRequest, ExternalSolveResponse,
    ExternalSolverClient, ExternalSolverError,
};
pub use jac::{JacLiteSolver, NoopOcrEngine, OcrEngine, OcrError};
pub use privacy::{
    filter_site_url, kind_requires_full_url, reduce_to_origin, PrivacyReport, PrivacyVeto,
};
pub use remote::{MyJdRemoteService, MyJdRemoteSolver, MYJD_SUPPORTED_KINDS};
pub use settings::{
    CaptchaMode, CaptchaSettings, CaptchaSettingsError, CaptchaSolverLimitRule,
    CrawlerCaptchaDialogAction, HosterCaptchaDialogAction, PrivacyLevel, SilentModeState,
    SolverAccountState, SolverLimitRule, SolverSettings, TimeUnit, TimeoutAction,
    DEFAULT_CHALLENGE_TIMEOUT_MS, DEFAULT_MAX_SOLVER_POLLING_TIMEOUT_MS,
};
pub use solver::{
    default_order_rank, default_start_delay, login_order_rank, select_solvers, veto_reason,
    CaptchaSolver, ChallengeVetoReason, SkipRequest, SolverError, SolverFeatures,
    SolverRuntimeState, ValidationResult,
};
pub use stats::{
    AttemptStats, CaptchaCounter, CaptchaCounters, CaptchaStatsStore, InMemoryCaptchaStatsStore,
    SolverStats, StatEvent, StatTarget,
};
pub use turnstile::{
    classify_cloudflare_artifact, evaluate_turnstile_artifact, extract_cookie_handoff,
    find_pow_program, parse_pow_program, parse_turnstile_response_token, parse_turnstile_widgets,
    search_pow, solve_pow_program, CloudflareArtifact, CloudflareChallengeKind,
    CloudflarePageClass, CookieHandoff, PowFieldRole, PowJob, PowSolution, TurnstileError,
    TurnstileEvaluation, TurnstileSolution, TurnstileSolver, TurnstileWidget,
    DEFAULT_MAX_POW_HASHES, DEFAULT_POW_RATE_PER_MS, TURNSTILE_SUPPORTED_KINDS,
};
