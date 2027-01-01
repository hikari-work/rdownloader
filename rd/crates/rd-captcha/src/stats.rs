//! Attempt counters and the `CaptchaStatsStore` abstraction (in-memory with optional
//! JSON persistence of solver aggregates).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rd_core::{CaptchaKind, CaptchaSolverId, LinkId};
use serde::{Deserialize, Serialize};

/// Captcha counters (`CaptchaCounter`). `Failed` is solver-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaptchaCounter {
    /// Challenge requested / sent to solver.
    Requested,
    /// A solver returned an answer.
    Answered,
    /// Challenge skipped.
    Skipped,
    /// Challenge timed out.
    Timeout,
    /// Refresh requested.
    Refresh,
    /// Challenge aborted/cancelled.
    Aborted,
    /// Answer accepted.
    Correct,
    /// Answer rejected.
    Incorrect,
    /// Solver failed (solver-only).
    Failed,
}

/// Counter bag used for attempt and per-solver statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptchaCounters {
    /// Requested counter.
    pub requested: u64,
    /// Answered counter.
    pub answered: u64,
    /// Skipped counter.
    pub skipped: u64,
    /// Timeout counter.
    pub timeout: u64,
    /// Refresh counter.
    pub refresh: u64,
    /// Aborted counter.
    pub aborted: u64,
    /// Correct counter.
    pub correct: u64,
    /// Incorrect counter.
    pub incorrect: u64,
    /// Failed counter.
    pub failed: u64,
}

impl CaptchaCounters {
    /// Increment one counter.
    pub fn increment(&mut self, counter: CaptchaCounter) {
        match counter {
            CaptchaCounter::Requested => self.requested += 1,
            CaptchaCounter::Answered => self.answered += 1,
            CaptchaCounter::Skipped => self.skipped += 1,
            CaptchaCounter::Timeout => self.timeout += 1,
            CaptchaCounter::Refresh => self.refresh += 1,
            CaptchaCounter::Aborted => self.aborted += 1,
            CaptchaCounter::Correct => self.correct += 1,
            CaptchaCounter::Incorrect => self.incorrect += 1,
            CaptchaCounter::Failed => self.failed += 1,
        }
    }

    /// Read one counter.
    pub fn get(&self, counter: CaptchaCounter) -> u64 {
        match counter {
            CaptchaCounter::Requested => self.requested,
            CaptchaCounter::Answered => self.answered,
            CaptchaCounter::Skipped => self.skipped,
            CaptchaCounter::Timeout => self.timeout,
            CaptchaCounter::Refresh => self.refresh,
            CaptchaCounter::Aborted => self.aborted,
            CaptchaCounter::Correct => self.correct,
            CaptchaCounter::Incorrect => self.incorrect,
            CaptchaCounter::Failed => self.failed,
        }
    }
}

/// Per-link attempt statistics (RAM only, never persisted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptStats {
    /// Counters.
    pub counters: CaptchaCounters,
    /// Last requested captcha kind.
    pub last_captcha_type: Option<CaptchaKind>,
    /// All captcha kinds requested for this link.
    pub captcha_types: Vec<CaptchaKind>,
    /// Last solver id used.
    pub last_solver_name: Option<String>,
}

/// Per-solver aggregate statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverStats {
    /// Counters.
    pub counters: CaptchaCounters,
    /// Total measured solver time.
    pub total_time_ms: u64,
    /// Last measured solver time.
    pub last_time_ms: Option<u64>,
    /// Number of timed solves.
    pub solves: u64,
}

/// Target of a statistics event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatTarget {
    /// Challenge-level attempt counters.
    Attempt,
    /// Solver-level counters.
    Solver(CaptchaSolverId),
}

/// One statistics update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatEvent {
    /// Link owning the challenge, when known.
    pub link_id: Option<LinkId>,
    /// Challenge or solver target.
    pub target: StatTarget,
    /// Counter to increment.
    pub counter: CaptchaCounter,
    /// Solver elapsed time (recorded once per solve).
    pub elapsed_ms: Option<u64>,
    /// Captcha kind requested (attempt target only).
    pub captcha_kind: Option<CaptchaKind>,
}

impl StatEvent {
    /// Attempt-level event.
    pub fn attempt(link_id: Option<LinkId>, counter: CaptchaCounter) -> Self {
        Self {
            link_id,
            target: StatTarget::Attempt,
            counter,
            elapsed_ms: None,
            captcha_kind: None,
        }
    }

    /// Attempt-level event with captcha kind.
    pub fn attempt_kind(
        link_id: Option<LinkId>,
        counter: CaptchaCounter,
        kind: CaptchaKind,
    ) -> Self {
        Self {
            captcha_kind: Some(kind),
            ..Self::attempt(link_id, counter)
        }
    }

    /// Solver-level event.
    pub fn solver(
        solver_id: CaptchaSolverId,
        counter: CaptchaCounter,
        elapsed_ms: Option<u64>,
    ) -> Self {
        Self {
            link_id: None,
            target: StatTarget::Solver(solver_id),
            counter,
            elapsed_ms,
            captcha_kind: None,
        }
    }

    /// Attach the originating link id (used to remember the last solver per link).
    pub fn with_link(mut self, link_id: Option<LinkId>) -> Self {
        self.link_id = link_id;
        self
    }
}

/// Storage for captcha attempt and solver statistics.
pub trait CaptchaStatsStore: Send + Sync {
    /// Record one event.
    fn record(&self, event: StatEvent);
    /// Attempt statistics for one link.
    fn attempt(&self, link_id: LinkId) -> Option<AttemptStats>;
    /// Statistics for one solver.
    fn solver(&self, solver_id: &CaptchaSolverId) -> SolverStats;
    /// All solver statistics.
    fn solvers(&self) -> BTreeMap<CaptchaSolverId, SolverStats>;
    /// Aggregate challenge-level counters (sum of attempt events).
    fn total(&self) -> CaptchaCounters;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedStats {
    solvers: BTreeMap<CaptchaSolverId, SolverStats>,
    total: CaptchaCounters,
}

#[derive(Debug, Default)]
struct StoreData {
    attempts: BTreeMap<LinkId, AttemptStats>,
    solvers: BTreeMap<CaptchaSolverId, SolverStats>,
    total: CaptchaCounters,
}

/// In-memory statistics store with optional JSON persistence of solver aggregates and totals.
/// Per-link attempt stats stay in memory only (docs §6).
pub struct InMemoryCaptchaStatsStore {
    data: Mutex<StoreData>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for InMemoryCaptchaStatsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCaptchaStatsStore")
            .field("path", &self.path)
            .finish()
    }
}

impl Default for InMemoryCaptchaStatsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCaptchaStatsStore {
    /// Empty in-memory store.
    pub fn new() -> Self {
        Self {
            data: Mutex::new(StoreData::default()),
            path: None,
        }
    }

    /// Store that loads existing solver aggregates from `path` and rewrites it on change.
    pub fn with_json_path(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut data = StoreData::default();
        if let Ok(bytes) = fs::read(&path) {
            match serde_json::from_slice::<PersistedStats>(&bytes) {
                Ok(persisted) => {
                    data.solvers = persisted.solvers;
                    data.total = persisted.total;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ignoring unreadable captcha stats file");
                }
            }
        }
        Self {
            data: Mutex::new(data),
            path: Some(path),
        }
    }

    fn persist_locked(&self, data: &StoreData) {
        let Some(path) = &self.path else {
            return;
        };
        let persisted = PersistedStats {
            solvers: data.solvers.clone(),
            total: data.total,
        };
        let Ok(bytes) = serde_json::to_vec(&persisted) else {
            return;
        };
        if let Err(err) = write_atomic(path, &bytes) {
            tracing::warn!(error = %err, "failed to persist captcha stats");
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

impl CaptchaStatsStore for InMemoryCaptchaStatsStore {
    fn record(&self, event: StatEvent) {
        let mut data = self.data.lock().expect("captcha stats lock poisoned");
        match event.target {
            StatTarget::Attempt => {
                data.total.increment(event.counter);
                if let Some(link_id) = event.link_id {
                    let attempt = data.attempts.entry(link_id).or_default();
                    attempt.counters.increment(event.counter);
                    if let Some(kind) = event.captcha_kind {
                        attempt.last_captcha_type = Some(kind);
                        if !attempt.captcha_types.contains(&kind) {
                            attempt.captcha_types.push(kind);
                        }
                    }
                }
                self.persist_locked(&data);
            }
            StatTarget::Solver(solver_id) => {
                let stats = data.solvers.entry(solver_id.clone()).or_default();
                stats.counters.increment(event.counter);
                if let Some(elapsed) = event.elapsed_ms {
                    stats.total_time_ms = stats.total_time_ms.saturating_add(elapsed);
                    stats.last_time_ms = Some(elapsed);
                    stats.solves = stats.solves.saturating_add(1);
                }
                if let Some(attempt) = event.link_id.and_then(|id| data.attempts.get_mut(&id)) {
                    attempt.last_solver_name = Some(solver_id.to_string());
                }
                self.persist_locked(&data);
            }
        }
    }

    fn attempt(&self, link_id: LinkId) -> Option<AttemptStats> {
        self.data
            .lock()
            .expect("captcha stats lock poisoned")
            .attempts
            .get(&link_id)
            .cloned()
    }

    fn solver(&self, solver_id: &CaptchaSolverId) -> SolverStats {
        self.data
            .lock()
            .expect("captcha stats lock poisoned")
            .solvers
            .get(solver_id)
            .cloned()
            .unwrap_or_default()
    }

    fn solvers(&self) -> BTreeMap<CaptchaSolverId, SolverStats> {
        self.data
            .lock()
            .expect("captcha stats lock poisoned")
            .solvers
            .clone()
    }

    fn total(&self) -> CaptchaCounters {
        self.data.lock().expect("captcha stats lock poisoned").total
    }
}
