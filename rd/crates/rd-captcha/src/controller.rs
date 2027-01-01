//! Challenge controller: blacklist short-circuit, admission queue, solver ordering,
//! parallel solver scheduling with start delays, validation/invalidation, timeout
//! actions and statistics (docs/rust-gpui/11-captcha.md §17).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, CaptchaSolverId, ChallengeAnswer,
    ChallengeError, ChallengeHandler, ChallengeRequest, Clock, EventBus, IdGen, LinkId, SolverType,
};
use serde_json::json;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::blacklist::{BlacklistEntry, BlacklistSource, BlacklistState};
use crate::props::{challenge_has_proxy, challenge_link_id, challenge_package, challenge_priority};
use crate::settings::{CaptchaMode, CaptchaSettings, SilentModeState, TimeoutAction};
use crate::solver::{
    select_solvers, veto_reason, CaptchaSolver, ChallengeVetoReason, SkipRequest, SolverError,
    SolverFeatures, SolverRuntimeState, ValidationResult,
};
use crate::stats::{CaptchaCounter, CaptchaStatsStore, InMemoryCaptchaStatsStore, StatEvent};

/// Event topics published on the shared `EventBus` (docs §17).
pub mod event_topics {
    /// Challenge accepted for scheduling.
    pub const CAPTCHA_REQUESTED: &str = "captcha.requested";
    /// Challenge solved.
    pub const CAPTCHA_SOLVED: &str = "captcha.solved";
    /// Challenge skipped.
    pub const CAPTCHA_SKIPPED: &str = "captcha.skipped";
    /// Challenge timed out.
    pub const CAPTCHA_TIMEOUT: &str = "captcha.timeout";
    /// Solver started for a challenge.
    pub const CAPTCHA_SOLVER_STARTED: &str = "captcha.solver.started";
    /// Statistics changed.
    pub const CAPTCHA_STATS_CHANGED: &str = "captcha.stats.changed";
}

/// Validates solver answers before returning them to the plugin.
pub trait AnswerValidator: Send + Sync {
    /// Classify the answer for the challenge.
    fn validate(&self, challenge: &CaptchaChallenge, answer: &CaptchaAnswer) -> ValidationResult;
}

/// Default validator accepting every answer.
#[derive(Debug, Default, Clone, Copy)]
pub struct AcceptAnyValidator;

impl AnswerValidator for AcceptAnyValidator {
    fn validate(&self, _challenge: &CaptchaChallenge, _answer: &CaptchaAnswer) -> ValidationResult {
        ValidationResult::Valid
    }
}

/// Controller errors (mapped to [`ChallengeError`] by [`ChallengeControllerHandle`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptchaError {
    /// Blacklist matched before any solver was created.
    #[error("challenge blacklisted: {0}")]
    Blacklisted(String),
    /// Every solver was vetoed or none registered.
    #[error("no solver available")]
    NoSolver {
        /// Vetoed solvers with reasons.
        vetoed: Vec<(CaptchaSolverId, ChallengeVetoReason)>,
    },
    /// Challenge timeout reached with a configured action.
    #[error("timed out ({action})")]
    TimedOut {
        /// Configured timeout action.
        action: TimeoutAction,
    },
    /// Challenge skipped.
    #[error("skipped ({0})")]
    Skipped(SkipRequest),
    /// Wrapper cancel token fired.
    #[error("cancelled")]
    Cancelled,
    /// Solvers ran but none produced a valid answer.
    #[error("no solver produced an answer")]
    NoSolution,
    /// Answer validation failed fatally.
    #[error("invalid answer: {0}")]
    InvalidAnswer(String),
}

/// Maps controller errors onto the shared `rd_core` error surface.
pub fn map_challenge_error(err: CaptchaError) -> ChallengeError {
    match err {
        CaptchaError::Cancelled => ChallengeError::Cancelled,
        CaptchaError::TimedOut { .. } => ChallengeError::Timeout,
        CaptchaError::Skipped(_) => ChallengeError::Skipped,
        CaptchaError::NoSolver { .. } | CaptchaError::NoSolution => ChallengeError::NoSolver,
        CaptchaError::Blacklisted(reason) => {
            ChallengeError::Internal(format!("blacklisted: {reason}"))
        }
        CaptchaError::InvalidAnswer(reason) => ChallengeError::Internal(reason),
    }
}

#[derive(Debug, Clone)]
struct RuntimeFlags {
    browser_available: bool,
    myjd_available: bool,
    silent_mode: SilentModeState,
}

struct Waiter {
    priority: i64,
    seq: u64,
    tx: oneshot::Sender<()>,
}

#[derive(Default)]
struct Admission {
    max_active: usize,
    active: usize,
    next_seq: u64,
    waiting: Vec<Waiter>,
}

struct AdmissionGuard<'a> {
    admission: &'a Mutex<Admission>,
}

impl Drop for AdmissionGuard<'_> {
    fn drop(&mut self) {
        release_slot(self.admission);
    }
}

fn best_waiter_index(waiting: &[Waiter]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (idx, waiter) in waiting.iter().enumerate() {
        match best {
            None => best = Some(idx),
            Some(best_idx) => {
                let b = &waiting[best_idx];
                if waiter.priority > b.priority
                    || (waiter.priority == b.priority && waiter.seq < b.seq)
                {
                    best = Some(idx);
                }
            }
        }
    }
    best
}

fn release_slot(admission: &Mutex<Admission>) {
    let mut adm = admission.lock().expect("admission lock poisoned");
    while let Some(pos) = best_waiter_index(&adm.waiting) {
        let waiter = adm.waiting.remove(pos);
        if waiter.tx.send(()).is_ok() {
            return;
        }
    }
    adm.active = adm.active.saturating_sub(1);
}

struct SolverTaskOutcome {
    index: usize,
    solver: Arc<dyn CaptchaSolver>,
    started_ms: i64,
    result: Result<CaptchaAnswer, SolverError>,
}

/// Single-owner challenge controller with a shared handle for plugins.
pub struct ChallengeController {
    settings: RwLock<CaptchaSettings>,
    solvers: RwLock<Vec<Arc<dyn CaptchaSolver>>>,
    validator: RwLock<Arc<dyn AnswerValidator>>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGen>,
    stats: Arc<dyn CaptchaStatsStore>,
    events: Option<Arc<EventBus>>,
    admission: Mutex<Admission>,
    blacklist: Mutex<BlacklistState>,
    windows: Mutex<BTreeMap<CaptchaSolverId, Vec<i64>>>,
    runtime: Mutex<RuntimeFlags>,
}

impl std::fmt::Debug for ChallengeController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeController")
            .field(
                "solvers",
                &self.solvers.read().map(|s| s.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl ChallengeController {
    /// Build a controller with the default in-memory stats store, no event bus and
    /// unlimited concurrent challenges.
    pub fn new(clock: Arc<dyn Clock>, ids: Arc<dyn IdGen>, settings: CaptchaSettings) -> Self {
        Self {
            settings: RwLock::new(settings),
            solvers: RwLock::new(Vec::new()),
            validator: RwLock::new(Arc::new(AcceptAnyValidator)),
            clock,
            ids,
            stats: Arc::new(InMemoryCaptchaStatsStore::new()),
            events: None,
            admission: Mutex::new(Admission::default()),
            blacklist: Mutex::new(BlacklistState::new()),
            windows: Mutex::new(BTreeMap::new()),
            runtime: Mutex::new(RuntimeFlags {
                browser_available: true,
                myjd_available: true,
                silent_mode: SilentModeState::Off,
            }),
        }
    }

    /// Use an explicit statistics store.
    pub fn with_stats(mut self, stats: Arc<dyn CaptchaStatsStore>) -> Self {
        self.stats = stats;
        self
    }

    /// Publish lifecycle events on `events`.
    pub fn with_events(mut self, events: Arc<EventBus>) -> Self {
        self.events = Some(events);
        self
    }

    /// Use an explicit answer validator.
    pub fn with_validator(mut self, validator: Arc<dyn AnswerValidator>) -> Self {
        self.validator = RwLock::new(validator);
        self
    }

    /// Admit at most `max_active` concurrent challenges; others wait in a priority/FIFO queue.
    pub fn with_max_active(self, max_active: usize) -> Self {
        self.admission
            .lock()
            .expect("admission lock poisoned")
            .max_active = max_active;
        self
    }

    /// Register a solver (replaces an existing solver with the same id).
    pub fn register_solver(&self, solver: Arc<dyn CaptchaSolver>) {
        let mut solvers = self.solvers.write().expect("solvers lock poisoned");
        if let Some(pos) = solvers.iter().position(|s| s.id() == solver.id()) {
            solvers[pos] = solver;
        } else {
            solvers.push(solver);
        }
    }

    /// Register a solver and return `self` (builder style).
    pub fn with_solver(self, solver: Arc<dyn CaptchaSolver>) -> Self {
        self.register_solver(solver);
        self
    }

    /// Replace the config snapshot.
    pub fn refresh_config(&self, settings: CaptchaSettings) {
        *self.settings.write().expect("settings lock poisoned") = settings;
    }

    /// Replace the user solver order override.
    pub fn set_solver_order(&self, order: Vec<CaptchaSolverId>) {
        self.settings
            .write()
            .expect("settings lock poisoned")
            .solver_order = order;
    }

    /// Current settings snapshot.
    pub fn settings(&self) -> CaptchaSettings {
        self.settings
            .read()
            .expect("settings lock poisoned")
            .clone()
    }

    /// Update silent-mode state.
    pub fn set_silent_mode(&self, mode: SilentModeState) {
        self.runtime
            .lock()
            .expect("runtime lock poisoned")
            .silent_mode = mode;
    }

    /// Update browser solver readiness.
    pub fn set_browser_available(&self, available: bool) {
        self.runtime
            .lock()
            .expect("runtime lock poisoned")
            .browser_available = available;
    }

    /// Update MyJDownloader remote solver availability.
    pub fn set_myjd_available(&self, available: bool) {
        self.runtime
            .lock()
            .expect("runtime lock poisoned")
            .myjd_available = available;
    }

    /// Replace the answer validator.
    pub fn set_validator(&self, validator: Arc<dyn AnswerValidator>) {
        *self.validator.write().expect("validator lock poisoned") = validator;
    }

    /// Add a blacklist entry.
    pub fn add_blacklist(&self, entry: BlacklistEntry) {
        self.blacklist
            .lock()
            .expect("blacklist lock poisoned")
            .add(entry);
    }

    /// Clear session-only blacklist entries.
    pub fn clear_session_blacklist(&self) -> usize {
        self.blacklist
            .lock()
            .expect("blacklist lock poisoned")
            .clear_session()
    }

    /// Snapshot of blacklist entries.
    pub fn blacklist_entries(&self) -> Vec<BlacklistEntry> {
        self.blacklist
            .lock()
            .expect("blacklist lock poisoned")
            .entries()
            .to_vec()
    }

    /// Statistics store handle.
    pub fn stats(&self) -> Arc<dyn CaptchaStatsStore> {
        self.stats.clone()
    }

    /// Allocate the next captcha id from the injected generator.
    pub fn next_captcha_id(&self) -> CaptchaId {
        self.ids.next_captcha()
    }

    /// Build a challenge with a fresh id and the configured default timeout.
    pub fn new_challenge(&self, hoster: impl Into<String>, kind: CaptchaKind) -> CaptchaChallenge {
        let timeout = self.settings().default_challenge_timeout_ms as i64;
        CaptchaChallenge::new(self.ids.next_captcha(), hoster, kind, timeout)
    }

    /// Effective timeout for this request (request > challenge > default).
    pub fn effective_timeout_ms(
        &self,
        challenge: &CaptchaChallenge,
        request_timeout_ms: i64,
    ) -> u64 {
        self.settings()
            .effective_timeout_ms(challenge, request_timeout_ms)
    }

    /// Deadline epoch milliseconds using the injected clock.
    pub fn deadline_ms(&self, challenge: &CaptchaChallenge, request_timeout_ms: i64) -> i64 {
        let timeout_ms = self.effective_timeout_ms(challenge, request_timeout_ms) as i64;
        self.clock.now_ms().saturating_add(timeout_ms)
    }

    /// True when `now_ms` (injected clock) has reached the deadline.
    pub fn is_expired(&self, deadline_ms: i64) -> bool {
        self.clock.now_ms() >= deadline_ms
    }

    /// Active admitted challenge count.
    pub fn active_count(&self) -> usize {
        self.admission
            .lock()
            .expect("admission lock poisoned")
            .active
    }

    /// Challenges waiting for an admission slot.
    pub fn queued_count(&self) -> usize {
        self.admission
            .lock()
            .expect("admission lock poisoned")
            .waiting
            .len()
    }

    fn emit(&self, topic: &str, payload: serde_json::Value) {
        if let Some(events) = &self.events {
            events.publish(rd_core::CoreEvent::new(topic, payload).with_ts(self.clock.now_ms()));
        }
    }

    fn record_attempt(
        &self,
        link_id: Option<LinkId>,
        counter: CaptchaCounter,
        kind: Option<CaptchaKind>,
    ) {
        let event = match kind {
            Some(kind) => StatEvent::attempt_kind(link_id, counter, kind),
            None => StatEvent::attempt(link_id, counter),
        };
        self.stats.record(event);
        self.emit(
            event_topics::CAPTCHA_STATS_CHANGED,
            json!({ "counter": counter }),
        );
    }

    fn record_solver(
        &self,
        link_id: Option<LinkId>,
        solver_id: &CaptchaSolverId,
        counter: CaptchaCounter,
        elapsed_ms: Option<u64>,
    ) {
        self.stats
            .record(StatEvent::solver(solver_id.clone(), counter, elapsed_ms).with_link(link_id));
        self.emit(
            event_topics::CAPTCHA_STATS_CHANGED,
            json!({ "counter": counter }),
        );
    }

    async fn acquire(
        &self,
        priority: i64,
        cancel: &CancellationToken,
    ) -> Result<AdmissionGuard<'_>, CaptchaError> {
        let (rx, my_seq) = {
            let mut adm = self.admission.lock().expect("admission lock poisoned");
            if adm.max_active == 0 || adm.active < adm.max_active {
                adm.active += 1;
                return Ok(AdmissionGuard {
                    admission: &self.admission,
                });
            }
            let seq = adm.next_seq;
            adm.next_seq += 1;
            let (tx, rx) = oneshot::channel();
            adm.waiting.push(Waiter { priority, seq, tx });
            (rx, seq)
        };
        tokio::select! {
            res = rx => match res {
                Ok(()) => Ok(AdmissionGuard { admission: &self.admission }),
                Err(_) => Err(CaptchaError::Cancelled),
            },
            _ = cancel.cancelled() => {
                let already_granted = {
                    let mut adm = self.admission.lock().expect("admission lock poisoned");
                    let before = adm.waiting.len();
                    adm.waiting.retain(|w| w.seq != my_seq);
                    adm.waiting.len() == before
                };
                if already_granted {
                    release_slot(&self.admission);
                }
                Err(CaptchaError::Cancelled)
            }
        }
    }

    fn handle_timeout(
        &self,
        challenge: &CaptchaChallenge,
        settings: &CaptchaSettings,
        link_id: Option<LinkId>,
    ) -> CaptchaError {
        let action = settings.timeout_action(challenge);
        self.record_attempt(link_id, CaptchaCounter::Timeout, None);
        self.emit(
            event_topics::CAPTCHA_TIMEOUT,
            json!({
                "id": challenge.id.0,
                "hoster": challenge.hoster,
                "kind": challenge.kind,
                "action": action,
            }),
        );
        if action == TimeoutAction::SkipHoster {
            self.blacklist
                .lock()
                .expect("blacklist lock poisoned")
                .add(BlacklistEntry::host(
                    BlacklistSource::Download,
                    challenge.hoster.clone(),
                ));
        }
        CaptchaError::TimedOut { action }
    }

    fn handle_skip(
        &self,
        challenge: &CaptchaChallenge,
        settings: &CaptchaSettings,
        link_id: Option<LinkId>,
        skip: SkipRequest,
    ) -> CaptchaError {
        match skip {
            SkipRequest::Timeout => self.handle_timeout(challenge, settings, link_id),
            SkipRequest::Refresh => {
                self.record_attempt(link_id, CaptchaCounter::Refresh, None);
                self.emit(
                    event_topics::CAPTCHA_SKIPPED,
                    json!({ "id": challenge.id.0, "hoster": challenge.hoster, "reason": "refresh" }),
                );
                CaptchaError::Skipped(SkipRequest::Refresh)
            }
            other => {
                self.record_attempt(link_id, CaptchaCounter::Skipped, None);
                self.emit(
                    event_topics::CAPTCHA_SKIPPED,
                    json!({
                        "id": challenge.id.0,
                        "hoster": challenge.hoster,
                        "reason": other.to_string(),
                    }),
                );
                let mut blacklist = self.blacklist.lock().expect("blacklist lock poisoned");
                match other {
                    SkipRequest::Hoster => {
                        blacklist.add(BlacklistEntry::host(
                            BlacklistSource::Download,
                            challenge.hoster.clone(),
                        ));
                    }
                    SkipRequest::Package => {
                        if let Some(package) = challenge_package(challenge) {
                            blacklist.add(BlacklistEntry::hoster_package(
                                BlacklistSource::Download,
                                challenge.hoster.clone(),
                                package,
                            ));
                        }
                    }
                    SkipRequest::All => {
                        blacklist.add(BlacklistEntry::all(BlacklistSource::Download));
                    }
                    SkipRequest::Single | SkipRequest::Timeout | SkipRequest::Refresh => {}
                }
                CaptchaError::Skipped(other)
            }
        }
    }

    fn feedback(&self, solver: &Arc<dyn CaptchaSolver>, id: CaptchaId, result: ValidationResult) {
        let features = solver.features();
        let wanted = match result {
            ValidationResult::Valid => SolverFeatures::REPORT_VALID,
            ValidationResult::Invalid => SolverFeatures::REPORT_INVALID,
            ValidationResult::Unused => SolverFeatures::REPORT_UNUSED,
        };
        if features.contains(wanted) {
            solver.report(id, result);
        }
    }

    fn record_solver_attempt(
        &self,
        solver_id: &CaptchaSolverId,
        settings: &CaptchaSettings,
        started_ms: i64,
    ) {
        let Some(solver_settings) = settings.solvers.get(solver_id) else {
            return;
        };
        if solver_settings.limit_rules.is_empty() {
            return;
        }
        let max_window = solver_settings
            .limit_rules
            .iter()
            .map(|r| r.window_ms())
            .max()
            .unwrap_or(0);
        let mut windows = self.windows.lock().expect("windows lock poisoned");
        let entries = windows.entry(solver_id.clone()).or_default();
        entries.push(started_ms);
        entries.retain(|ts| ts.saturating_add(max_window) > started_ms);
    }

    #[allow(clippy::too_many_arguments)]
    fn start_solver(
        &self,
        tasks: &mut JoinSet<SolverTaskOutcome>,
        index: usize,
        solver: Arc<dyn CaptchaSolver>,
        challenge: &CaptchaChallenge,
        settings: &CaptchaSettings,
        deadline_ms: i64,
        cancel_all: &CancellationToken,
        link_id: Option<LinkId>,
    ) -> i64 {
        let started_ms = self.clock.now_ms();
        let remaining = (deadline_ms - started_ms).max(0) as u64;
        let poll_ms = settings.solver_polling_timeout_ms(solver.id());
        let per_solver = poll_ms.min(remaining);
        let use_inner_timeout = per_solver > 0 && per_solver < remaining;
        let solver_for_task = solver.clone();
        let challenge_clone = challenge.clone();
        let token = cancel_all.child_token();
        tasks.spawn(async move {
            let fut = solver_for_task.solve(&challenge_clone, token);
            let result = if use_inner_timeout {
                match tokio::time::timeout(Duration::from_millis(per_solver), fut).await {
                    Ok(res) => res,
                    Err(_) => Err(SolverError::Timeout),
                }
            } else {
                fut.await
            };
            SolverTaskOutcome {
                index,
                solver: solver_for_task,
                started_ms,
                result,
            }
        });
        let solver_id = solver.id().clone();
        self.record_solver(link_id, &solver_id, CaptchaCounter::Requested, None);
        self.record_solver_attempt(&solver_id, settings, started_ms);
        self.emit(
            event_topics::CAPTCHA_SOLVER_STARTED,
            json!({
                "id": challenge.id.0,
                "solver": solver_id.as_str(),
                "solver_type": solver_type_name(solver.solver_type()),
            }),
        );
        started_ms
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_solvers(
        &self,
        challenge: CaptchaChallenge,
        solvers: Vec<Arc<dyn CaptchaSolver>>,
        settings: CaptchaSettings,
        deadline_ms: i64,
        link_id: Option<LinkId>,
        cancel_all: CancellationToken,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, CaptchaError> {
        let remaining_ms = (deadline_ms - self.clock.now_ms()).max(0) as u64;
        if remaining_ms == 0 {
            return Err(self.handle_timeout(&challenge, &settings, link_id));
        }
        let deadline_instant = tokio::time::Instant::now() + Duration::from_millis(remaining_ms);
        let mut tasks: JoinSet<SolverTaskOutcome> = JoinSet::new();
        let first = solvers[0].clone();
        let first_delay = settings.start_next_after(first.as_ref());
        self.start_solver(
            &mut tasks,
            0,
            first,
            &challenge,
            &settings,
            deadline_ms,
            &cancel_all,
            link_id,
        );
        let mut last_started: Option<usize> = Some(0);
        let mut next_index = 1usize;
        let mut next_start_at: Option<tokio::time::Instant> = if next_index < solvers.len() {
            Some(tokio::time::Instant::now() + first_delay)
        } else {
            None
        };

        let validator = self
            .validator
            .read()
            .expect("validator lock poisoned")
            .clone();

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancel_all.cancel();
                    tasks.abort_all();
                    self.record_attempt(link_id, CaptchaCounter::Aborted, None);
                    return Err(CaptchaError::Cancelled);
                }
                _ = tokio::time::sleep_until(deadline_instant) => {
                    cancel_all.cancel();
                    tasks.abort_all();
                    return Err(self.handle_timeout(&challenge, &settings, link_id));
                }
                _ = async {
                    match next_start_at {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if next_index < solvers.len() {
                        let idx = next_index;
                        let solver = solvers[idx].clone();
                        let delay = settings.start_next_after(solver.as_ref());
                        self.start_solver(
                            &mut tasks,
                            idx,
                            solver,
                            &challenge,
                            &settings,
                            deadline_ms,
                            &cancel_all,
                            link_id,
                        );
                        last_started = Some(idx);
                        next_index += 1;
                        next_start_at = if next_index < solvers.len() {
                            Some(tokio::time::Instant::now() + delay)
                        } else {
                            None
                        };
                    } else {
                        next_start_at = None;
                    }
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    match joined {
                        Some(Ok(outcome)) => {
                            let elapsed = (self.clock.now_ms() - outcome.started_ms).max(0) as u64;
                            let sid = outcome.solver.id().clone();
                            let mut advance_now = false;
                            match outcome.result {
                                Ok(answer) => match validator.validate(&challenge, &answer) {
                                    ValidationResult::Valid => {
                                        self.record_attempt(link_id, CaptchaCounter::Answered, None);
                                        self.record_attempt(link_id, CaptchaCounter::Correct, None);
                                        self.record_solver(link_id, &sid, CaptchaCounter::Answered, Some(elapsed));
                                        self.record_solver(link_id, &sid, CaptchaCounter::Correct, None);
                                        self.feedback(&outcome.solver, challenge.id, ValidationResult::Valid);
                                        cancel_all.cancel();
                                        tasks.abort_all();
                                        self.emit(
                                            event_topics::CAPTCHA_SOLVED,
                                            json!({
                                                "id": challenge.id.0,
                                                "hoster": challenge.hoster,
                                                "solver": sid.as_str(),
                                            }),
                                        );
                                        return Ok(answer);
                                    }
                                    validation => {
                                        let result = if validation == ValidationResult::Unused {
                                            ValidationResult::Unused
                                        } else {
                                            ValidationResult::Invalid
                                        };
                                        self.record_attempt(link_id, CaptchaCounter::Answered, None);
                                        self.record_attempt(link_id, CaptchaCounter::Incorrect, None);
                                        self.record_solver(link_id, &sid, CaptchaCounter::Incorrect, Some(elapsed));
                                        self.feedback(&outcome.solver, challenge.id, result);
                                        advance_now = true;
                                    }
                                },
                                Err(SolverError::Rejected) => {
                                    self.record_attempt(link_id, CaptchaCounter::Incorrect, None);
                                    self.record_solver(link_id, &sid, CaptchaCounter::Incorrect, Some(elapsed));
                                    self.feedback(&outcome.solver, challenge.id, ValidationResult::Invalid);
                                    advance_now = true;
                                }
                                Err(SolverError::Skipped(skip)) => {
                                    cancel_all.cancel();
                                    tasks.abort_all();
                                    return Err(self.handle_skip(&challenge, &settings, link_id, skip));
                                }
                                Err(SolverError::Timeout) => {
                                    self.record_solver(link_id, &sid, CaptchaCounter::Timeout, Some(elapsed));
                                    self.feedback(&outcome.solver, challenge.id, ValidationResult::Unused);
                                    advance_now = true;
                                }
                                Err(SolverError::Cancelled) => {
                                    if !cancel_all.is_cancelled() {
                                        self.record_solver(link_id, &sid, CaptchaCounter::Failed, Some(elapsed));
                                        advance_now = true;
                                    }
                                }
                                Err(SolverError::Unsolvable)
                                | Err(SolverError::Unsupported(_))
                                | Err(SolverError::Unavailable(_))
                                | Err(SolverError::Failed(_)) => {
                                    self.record_solver(link_id, &sid, CaptchaCounter::Failed, Some(elapsed));
                                    advance_now = true;
                                }
                            }
                            if advance_now
                                && last_started == Some(outcome.index)
                                && next_index < solvers.len()
                            {
                                next_start_at = Some(tokio::time::Instant::now());
                            }
                        }
                        Some(Err(join_err)) => {
                            tracing::warn!(error = %join_err, "captcha solver task failed");
                            if next_index < solvers.len() {
                                next_start_at = Some(tokio::time::Instant::now());
                            }
                        }
                        None => {}
                    }
                    if tasks.is_empty() && next_index >= solvers.len() && next_start_at.is_none() {
                        self.record_attempt(link_id, CaptchaCounter::Skipped, None);
                        self.emit(
                            event_topics::CAPTCHA_SKIPPED,
                            json!({
                                "id": challenge.id.0,
                                "hoster": challenge.hoster,
                                "reason": "no_solution",
                            }),
                        );
                        return Err(CaptchaError::NoSolution);
                    }
                }
            }
        }
    }

    /// Main entry: blacklist check, admission queue, solver scheduling and stats.
    pub async fn handle(
        &self,
        req: ChallengeRequest,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, CaptchaError> {
        let ChallengeRequest {
            id,
            hoster,
            mut challenge,
            timeout_ms,
            login,
            cancel: request_cancel,
        } = req;
        let _ = request_cancel;
        if id.0 != 0 {
            challenge.id = id;
        } else if challenge.id.0 == 0 {
            challenge.id = self.ids.next_captcha();
        }
        if challenge.hoster.is_empty() && !hoster.is_empty() {
            challenge.hoster = hoster;
        }
        if login {
            challenge.login = true;
        }

        // Blacklist MUST short-circuit before any solver or counter.
        {
            let blacklist = self.blacklist.lock().expect("blacklist lock poisoned");
            if let Some(entry) = blacklist.matches(&challenge) {
                return Err(CaptchaError::Blacklisted(entry.describe()));
            }
        }

        let settings = self
            .settings
            .read()
            .expect("settings lock poisoned")
            .clone();
        let link_id = challenge_link_id(&challenge);

        if settings.captcha_mode == CaptchaMode::SkipAll {
            self.record_attempt(link_id, CaptchaCounter::Requested, Some(challenge.kind));
            self.record_attempt(link_id, CaptchaCounter::Skipped, None);
            self.emit(
                event_topics::CAPTCHA_SKIPPED,
                json!({
                    "id": challenge.id.0,
                    "hoster": challenge.hoster,
                    "reason": "skip_all",
                }),
            );
            return Err(CaptchaError::Skipped(SkipRequest::All));
        }

        let priority = challenge_priority(&challenge);
        let _permit = self.acquire(priority, &cancel).await?;
        if cancel.is_cancelled() {
            return Err(CaptchaError::Cancelled);
        }

        let effective_timeout = settings.effective_timeout_ms(&challenge, timeout_ms);
        let deadline_ms = self.clock.now_ms().saturating_add(effective_timeout as i64);

        self.record_attempt(link_id, CaptchaCounter::Requested, Some(challenge.kind));
        self.emit(
            event_topics::CAPTCHA_REQUESTED,
            json!({
                "id": challenge.id.0,
                "hoster": challenge.hoster,
                "kind": challenge.kind,
                "login": challenge.login,
                "timeout_ms": effective_timeout,
            }),
        );

        let (ordered, vetoed) = {
            let flags = self.runtime.lock().expect("runtime lock poisoned").clone();
            let blacklist = self.blacklist.lock().expect("blacklist lock poisoned");
            let windows = self.windows.lock().expect("windows lock poisoned");
            let runtime = SolverRuntimeState {
                now_ms: self.clock.now_ms(),
                browser_available: flags.browser_available,
                myjd_available: flags.myjd_available,
                challenge_has_proxy: challenge_has_proxy(&challenge),
                blacklist: Some(&blacklist),
                solver_attempts: Some(&windows),
            };
            let registered = self.solvers.read().expect("solvers lock poisoned").clone();
            let vetoed = registered
                .iter()
                .filter_map(|solver| {
                    veto_reason(
                        &challenge,
                        solver.as_ref(),
                        &settings,
                        &runtime,
                        flags.silent_mode,
                    )
                    .map(|reason| (solver.id().clone(), reason))
                })
                .collect::<Vec<_>>();
            let ordered = select_solvers(
                &challenge,
                registered,
                &settings,
                &runtime,
                flags.silent_mode,
            );
            (ordered, vetoed)
        };

        if ordered.is_empty() {
            self.record_attempt(link_id, CaptchaCounter::Skipped, None);
            self.emit(
                event_topics::CAPTCHA_SKIPPED,
                json!({
                    "id": challenge.id.0,
                    "hoster": challenge.hoster,
                    "reason": "no_solver",
                }),
            );
            return Err(CaptchaError::NoSolver { vetoed });
        }

        let cancel_all = cancel.child_token();
        self.run_solvers(
            challenge,
            ordered,
            settings,
            deadline_ms,
            link_id,
            cancel_all,
            cancel,
        )
        .await
    }
}

fn solver_type_name(solver_type: SolverType) -> &'static str {
    match solver_type {
        SolverType::JdLocal => "JD_LOCAL",
        SolverType::JdLocalDialog => "JD_LOCAL_DIALOG",
        SolverType::JdLocalBrowser => "JD_LOCAL_BROWSER",
        SolverType::JdRemoteMyJd => "JD_REMOTE_MYJD",
        SolverType::External => "EXTERNAL",
    }
}

/// Shared handle implementing [`rd_core::ChallengeHandler`] for engine/crawler/accounts.
#[derive(Clone)]
pub struct ChallengeControllerHandle {
    controller: Arc<ChallengeController>,
}

impl ChallengeControllerHandle {
    /// Wrap a controller.
    pub fn new(controller: Arc<ChallengeController>) -> Self {
        Self { controller }
    }

    /// Borrow the wrapped controller.
    pub fn controller(&self) -> &Arc<ChallengeController> {
        &self.controller
    }
}

impl std::fmt::Debug for ChallengeControllerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeControllerHandle").finish()
    }
}

#[async_trait]
impl ChallengeHandler for ChallengeControllerHandle {
    async fn handle(
        &self,
        req: ChallengeRequest,
        cancel: CancellationToken,
    ) -> Result<ChallengeAnswer, ChallengeError> {
        self.controller
            .handle(req, cancel)
            .await
            .map_err(map_challenge_error)
    }
}
