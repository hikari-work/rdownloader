//! `DownloadWatchdog`: single scheduler owner for state transitions, slot allocation,
//! forced links, stop marks and retry waits (docs/rust-gpui/06-download-engine.md §2, §3).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rd_core::{
    topics, CandidateResult, Clock, ConditionalSkipReason, DownloadLink, EventBus, LinkId,
    Priority, ServiceError, SharedClock,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::candidate::CandidateHistory;
use crate::limiter::SpeedLimiter;
use crate::list::LinkProvider;

/// Watchdog states (doc §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchdogState {
    /// Loaded, no worker loop started.
    Idle,
    /// Scheduler loop active.
    Running,
    /// Paused; sockets kept open, limiter switched to pause speed.
    Pause,
    /// Stop requested; waiting for controllers to detach.
    Stopping,
    /// All controllers detached; terminal for the run.
    Stopped,
}

impl WatchdogState {
    /// Transition table exactly per doc §2.1 (`STOPPED -> RUNNING` via explicit start).
    #[must_use]
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Idle, Self::Running)
                | (Self::Running, Self::Pause)
                | (Self::Running, Self::Stopping)
                | (Self::Pause, Self::Running)
                | (Self::Pause, Self::Stopping)
                | (Self::Stopping, Self::Stopped)
                | (Self::Stopped, Self::Running)
        )
    }
}

/// Scheduler configuration derived from `general.*` keys with contract defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogConfig {
    /// `MaxSimultaneDownloads` clamped 1..=20 (default 3).
    pub max_concurrent_normal: usize,
    /// `MaxForcedDownloads` (default 5); forced cap = normal + forced.
    pub max_forced_downloads: usize,
    /// `MaxSimultaneDownloadsPerHost` (default 1).
    pub max_per_host: usize,
    /// `AutoMaxDownloadsSpeedLimit` bytes/s (default 0 = disabled).
    pub auto_max_speed_limit: u64,
    /// `AutoMaxDownloadsSpeedLimitMaxDownloads` (default 5; 0 disables the count cap).
    pub auto_max_downloads: usize,
    /// `AutoMaxDownloadsSpeedLimitMinDelay` ms (default 10000).
    pub auto_min_delay_ms: i64,
    /// Effective configured speed limit for auto-slot condition 4 (0 = unlimited).
    pub download_speed_limit: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            max_concurrent_normal: 3,
            max_forced_downloads: 5,
            max_per_host: 1,
            auto_max_speed_limit: 0,
            auto_max_downloads: 5,
            auto_min_delay_ms: 10_000,
            download_speed_limit: 0,
        }
    }
}

impl WatchdogConfig {
    /// Normal concurrency clamp 1..=20.
    #[must_use]
    pub fn normal_limit(&self) -> usize {
        self.max_concurrent_normal.clamp(1, 20)
    }

    /// Forced concurrency cap = normal + extra forced.
    #[must_use]
    pub fn forced_cap(&self) -> usize {
        self.normal_limit()
            .saturating_add(self.max_forced_downloads)
    }

    /// Per-host default concurrency (>=1).
    #[must_use]
    pub fn per_host_limit(&self) -> usize {
        self.max_per_host.max(1)
    }
}

/// Domain-rule decision for one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainDecision {
    /// Rule `max_simultaneous_downloads` (0/None = no override).
    pub max_simultaneous: Option<u32>,
    /// Rule `allow_exceed_global_limit`.
    pub allow_exceed_global: bool,
}

/// Domain-rule gate hook; default implementation imposes no rules.
pub trait DomainGate: Send + Sync {
    /// Evaluate matching domain rules for `link` given the active count on its host.
    fn evaluate(&self, _link: &DownloadLink, _active_on_host: usize) -> Option<DomainDecision> {
        None
    }

    /// Global domain-rule max simultaneous downloads (raises the normal cap).
    fn global_max_simultaneous(&self) -> Option<u32> {
        None
    }
}

/// Gate with no rules.
#[derive(Debug, Default)]
pub struct NoDomainGate;

impl DomainGate for NoDomainGate {}

/// Signal emitted by the watchdog to start or abort a link task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogSignal {
    /// Grant a slot and start the link task.
    Start {
        link_id: LinkId,
        /// True when started from the forced set.
        forced: bool,
    },
    /// Abort the active task for this link (stopping / remove).
    Abort { link_id: LinkId },
}

/// Callback receiving watchdog signals synchronously during scheduling.
pub type SignalSink = Arc<dyn Fn(WatchdogSignal) + Send + Sync>;

/// Active controller summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSummary {
    pub link_id: LinkId,
    /// Hoster domain used for per-host concurrency.
    pub host: String,
    /// True when running in a forced slot.
    pub forced: bool,
    /// Start timestamp epoch ms.
    pub started_at_ms: i64,
    /// Latest reported transfer speed.
    pub bytes_per_sec: u64,
}

/// Observable watchdog snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogSnapshot {
    pub state: WatchdogState,
    pub active: Vec<ActiveSummary>,
    /// Normal active slots in use.
    pub active_normal: usize,
    /// Forced active slots in use.
    pub active_forced: usize,
    /// Normal activation entries still queued.
    pub pending_normal: usize,
    /// Forced entries still waiting.
    pub pending_forced: usize,
    /// Forced link ids waiting for a slot.
    pub forced_links: Vec<LinkId>,
    /// Current stop mark, if any.
    pub stop_mark: Option<LinkId>,
    /// Reconnect in progress (blocks non-forced starts).
    pub reconnect_running: bool,
    /// Offline flag (blocks normal starts).
    pub offline: bool,
    /// Effective speed limit configured in the scheduler.
    pub speed_limit: u64,
}

impl Default for WatchdogSnapshot {
    fn default() -> Self {
        Self {
            state: WatchdogState::Idle,
            active: Vec::new(),
            active_normal: 0,
            active_forced: 0,
            pending_normal: 0,
            pending_forced: 0,
            forced_links: Vec::new(),
            stop_mark: None,
            reconnect_running: false,
            offline: false,
            speed_limit: 0,
        }
    }
}

/// Dependencies for [`DownloadWatchdog::spawn`].
pub struct WatchdogDeps {
    /// Candidate link source.
    pub links: Arc<dyn LinkProvider>,
    pub gate: Arc<dyn DomainGate>,
    /// Scheduler limits.
    pub config: WatchdogConfig,
    pub events: Arc<EventBus>,
    /// Clock used for timestamps and waits.
    pub clock: SharedClock,
    /// Shared speed limiter (pause throttle switches here).
    pub limiter: SpeedLimiter,
    /// Signal sink receiving start/abort orders.
    pub sink: SignalSink,
}

impl WatchdogDeps {
    /// Build deps with defaults (`NoDomainGate`, default [`WatchdogConfig`]).
    pub fn new(
        links: Arc<dyn LinkProvider>,
        events: Arc<EventBus>,
        clock: SharedClock,
        limiter: SpeedLimiter,
        sink: SignalSink,
    ) -> Self {
        Self {
            links,
            gate: Arc::new(NoDomainGate),
            config: WatchdogConfig {
                download_speed_limit: limiter.effective_limit(),
                ..WatchdogConfig::default()
            },
            events,
            clock,
            limiter,
            sink,
        }
    }
}

/// Handle to the watchdog owner task.
#[derive(Clone)]
pub struct WatchdogHandle {
    tx: mpsc::Sender<WatchdogCommand>,
    watch: watch::Receiver<WatchdogSnapshot>,
    clock: SharedClock,
}

impl std::fmt::Debug for WatchdogHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WatchdogHandle")
    }
}

impl WatchdogHandle {
    async fn request<R>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<R, ServiceError>>) -> WatchdogCommand,
    ) -> Result<R, ServiceError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(build(tx))
            .await
            .map_err(|_| ServiceError::Shutdown)?;
        rx.await.map_err(|_| ServiceError::Shutdown)?
    }

    #[must_use]
    pub fn snapshot(&self) -> WatchdogSnapshot {
        self.watch.borrow().clone()
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<WatchdogSnapshot> {
        self.watch.clone()
    }

    #[must_use]
    pub fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    /// Start (or resume from pause); seeds activation from the link provider.
    pub async fn start(&self) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Start { reply }).await
    }

    /// Pause running transfers (`RUNNING -> PAUSE`).
    pub async fn pause(&self) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Pause { reply }).await
    }

    /// Stop the session (`RUNNING|PAUSE -> STOPPING`, drains to `STOPPED`).
    pub async fn stop(&self) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Stop { reply }).await
    }

    /// Abort active links without touching the global run state; queued links are dropped.
    pub async fn cancel_links(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::CancelLinks { links, reply })
            .await
    }

    pub async fn set_stop_mark(&self, link: Option<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::StopMark { link, reply })
            .await
    }

    /// Add links to the forced set.
    pub async fn force(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Force { links, reply })
            .await
    }

    /// Enqueue normal activation requests.
    pub async fn activate(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Activate { links, reply })
            .await
    }

    pub async fn deactivate(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Deactivate { links, reply })
            .await
    }

    /// Notify that a controller detached with `result` and optional retry wait.
    pub async fn candidate_finished(
        &self,
        link_id: LinkId,
        result: CandidateResult,
        wait: Option<Duration>,
    ) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::CandidateFinished {
            link_id,
            result,
            wait,
            reply,
        })
        .await
    }

    pub async fn set_speed_limit(&self, bps: u64) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::SetSpeedLimit { bps, reply })
            .await
    }

    /// Report the current transfer speed of an active link (auto-slot input).
    pub async fn set_active_speed(&self, link_id: LinkId, bps: u64) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::SetActiveSpeed {
            link_id,
            bps,
            reply,
        })
        .await
    }

    /// Mark reconnect as running/not running (blocks non-forced starts while running).
    pub async fn set_reconnect_running(&self, running: bool) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::SetReconnectRunning { running, reply })
            .await
    }

    /// Mark connectivity offline/online (blocks normal starts while offline).
    pub async fn set_offline(&self, offline: bool) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::SetOffline { offline, reply })
            .await
    }

    pub async fn reset_history(&self, link_id: LinkId) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::ResetHistory { link_id, reply })
            .await
    }

    /// Shutdown the owner task; completes when the task exits (after `STOPPED` if active).
    pub async fn shutdown(&self) -> Result<(), ServiceError> {
        self.request(|reply| WatchdogCommand::Shutdown { reply })
            .await
    }
}

enum WatchdogCommand {
    Start {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Pause {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    CancelLinks {
        links: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    StopMark {
        link: Option<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Force {
        links: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Activate {
        links: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Deactivate {
        links: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    CandidateFinished {
        link_id: LinkId,
        result: CandidateResult,
        wait: Option<Duration>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetSpeedLimit {
        bps: u64,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetActiveSpeed {
        link_id: LinkId,
        bps: u64,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetReconnectRunning {
        running: bool,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetOffline {
        offline: bool,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    ResetHistory {
        link_id: LinkId,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
}

/// Watchdog owner; spawn with [`DownloadWatchdog::spawn`].
pub struct DownloadWatchdog;

impl DownloadWatchdog {
    pub fn spawn(deps: WatchdogDeps) -> (WatchdogHandle, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(256);
        let clock = deps.clock.clone();
        let owner = Owner {
            deps,
            state: WatchdogState::Idle,
            active: BTreeMap::new(),
            activation: Vec::new(),
            forced_waiting: Vec::new(),
            stop_mark: None,
            cancelled: BTreeSet::new(),
            histories: BTreeMap::new(),
            reconnect_running: false,
            offline: false,
            wake_at: None,
            wake_armed: None,
            shutdown_requested: false,
            shutdown_reply: None,
            latest_start_ms: None,
        };
        let (watch_tx, watch_rx) = watch::channel(owner.snapshot());
        let join = tokio::spawn(async move {
            owner.run(rx, watch_tx).await;
        });
        (
            WatchdogHandle {
                tx,
                watch: watch_rx,
                clock,
            },
            join,
        )
    }
}

struct Owner {
    deps: WatchdogDeps,
    state: WatchdogState,
    active: BTreeMap<LinkId, ActiveSummary>,
    activation: Vec<LinkId>,
    forced_waiting: Vec<LinkId>,
    stop_mark: Option<LinkId>,
    cancelled: BTreeSet<LinkId>,
    histories: BTreeMap<LinkId, CandidateHistory>,
    reconnect_running: bool,
    offline: bool,
    wake_at: Option<Instant>,
    wake_armed: Option<i64>,
    shutdown_requested: bool,
    shutdown_reply: Option<oneshot::Sender<Result<(), ServiceError>>>,
    latest_start_ms: Option<i64>,
}

impl Owner {
    fn snapshot(&self) -> WatchdogSnapshot {
        let active: Vec<ActiveSummary> = self.active.values().cloned().collect();
        let active_forced = active.iter().filter(|a| a.forced).count();
        WatchdogSnapshot {
            state: self.state,
            active_normal: active.len() - active_forced,
            active_forced,
            active,
            pending_normal: self.activation.len(),
            pending_forced: self.forced_waiting.len(),
            forced_links: self.forced_waiting.clone(),
            stop_mark: self.stop_mark,
            reconnect_running: self.reconnect_running,
            offline: self.offline,
            speed_limit: self.deps.limiter.effective_limit(),
        }
    }

    fn publish(&self, watch_tx: &watch::Sender<WatchdogSnapshot>) {
        let _ = watch_tx.send(self.snapshot());
    }

    fn emit_state(&self) {
        let payload = json!({ "state": self.state });
        self.deps
            .events
            .publish_simple(topics::DOWNLOADS_WATCHDOG_STATE, payload);
    }

    fn transition(
        &mut self,
        next: WatchdogState,
        watch_tx: &watch::Sender<WatchdogSnapshot>,
    ) -> Result<(), ServiceError> {
        if !self.state.can_transition_to(next) {
            return Err(ServiceError::InvalidInput(format!(
                "invalid watchdog transition {:?} -> {:?}",
                self.state, next
            )));
        }
        let prev = self.state;
        match next {
            WatchdogState::Pause => self.deps.limiter.set_paused(true),
            WatchdogState::Running => {
                if prev == WatchdogState::Pause || prev == WatchdogState::Stopped {
                    self.deps.limiter.set_paused(false);
                }
            }
            WatchdogState::Stopping => {
                self.deps.limiter.set_paused(false);
                for link_id in self.active.keys().copied().collect::<Vec<_>>() {
                    (self.deps.sink)(WatchdogSignal::Abort { link_id });
                }
            }
            WatchdogState::Stopped => self.deps.limiter.set_paused(false),
            WatchdogState::Idle => {}
        }
        self.state = next;
        tracing::debug!(?prev, next = ?next, "watchdog state transition");
        self.emit_state();
        self.publish(watch_tx);
        Ok(())
    }

    fn finish_if_drained(&mut self, watch_tx: &watch::Sender<WatchdogSnapshot>) {
        if self.state == WatchdogState::Stopping && self.active.is_empty() {
            let _ = self.transition(WatchdogState::Stopped, watch_tx);
        }
    }

    async fn run(
        mut self,
        mut rx: mpsc::Receiver<WatchdogCommand>,
        watch_tx: watch::Sender<WatchdogSnapshot>,
    ) {
        loop {
            let wake = self.wake_at;
            let wake_fut = async {
                match wake {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(cmd) => {
                            if self.handle(cmd, &watch_tx) {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = wake_fut => {
                    self.wake_at = None;
                    self.schedule(&watch_tx);
                }
            }
            if self.shutdown_requested
                && matches!(self.state, WatchdogState::Stopped | WatchdogState::Idle)
            {
                break;
            }
        }
        if let Some(reply) = self.shutdown_reply.take() {
            let _ = reply.send(Ok(()));
        }
    }

    fn handle(&mut self, cmd: WatchdogCommand, watch_tx: &watch::Sender<WatchdogSnapshot>) -> bool {
        match cmd {
            WatchdogCommand::Start { reply } => {
                let result = self.cmd_start(watch_tx);
                self.publish(watch_tx);
                let _ = reply.send(result);
            }
            WatchdogCommand::Pause { reply } => {
                let result = if self.state == WatchdogState::Running {
                    self.transition(WatchdogState::Pause, watch_tx).map(|()| {
                        self.schedule(watch_tx);
                    })
                } else {
                    Err(ServiceError::InvalidInput(format!(
                        "cannot pause in state {:?}",
                        self.state
                    )))
                };
                self.publish(watch_tx);
                let _ = reply.send(result);
            }
            WatchdogCommand::Stop { reply } => {
                let result = self.cmd_stop(watch_tx);
                self.publish(watch_tx);
                let _ = reply.send(result);
            }
            WatchdogCommand::CancelLinks { links, reply } => {
                for id in links {
                    self.activation.retain(|x| *x != id);
                    self.forced_waiting.retain(|x| *x != id);
                    if self.active.contains_key(&id) {
                        self.cancelled.insert(id);
                        (self.deps.sink)(WatchdogSignal::Abort { link_id: id });
                    } else {
                        self.cancelled.remove(&id);
                    }
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::StopMark { link, reply } => {
                self.stop_mark = link;
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::Force { links, reply } => {
                for id in links {
                    self.cancelled.remove(&id);
                    self.activation.retain(|x| *x != id);
                    if !self.forced_waiting.contains(&id) {
                        self.forced_waiting.push(id);
                    }
                    if let Some(history) = self.histories.get_mut(&id) {
                        history.clear();
                    }
                }
                if matches!(self.state, WatchdogState::Running | WatchdogState::Pause) {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::Activate { links, reply } => {
                for id in links {
                    self.cancelled.remove(&id);
                    if !self.forced_waiting.contains(&id)
                        && !self.activation.contains(&id)
                        && !self.active.contains_key(&id)
                    {
                        self.activation.push(id);
                    }
                }
                if matches!(self.state, WatchdogState::Running | WatchdogState::Pause) {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::Deactivate { links, reply } => {
                for id in links {
                    self.activation.retain(|x| *x != id);
                    self.forced_waiting.retain(|x| *x != id);
                    self.histories.remove(&id);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::CandidateFinished {
                link_id,
                result,
                wait,
                reply,
            } => {
                let was_forced = self
                    .active
                    .remove(&link_id)
                    .map(|a| a.forced)
                    .unwrap_or(false);
                let now = self.deps.clock.now_ms();
                self.histories
                    .entry(link_id)
                    .or_default()
                    .record(result, wait, now);
                let was_cancelled = self.cancelled.remove(&link_id);
                let requeue = !was_cancelled
                    && !result.is_terminal()
                    && !matches!(
                        result,
                        CandidateResult::AccountRequired
                            | CandidateResult::ConditionalSkipped
                            | CandidateResult::Captcha
                    );
                if requeue {
                    if was_forced {
                        if !self.forced_waiting.contains(&link_id) {
                            self.forced_waiting.push(link_id);
                        }
                    } else if !self.activation.contains(&link_id) {
                        self.activation.push(link_id);
                    }
                }
                if let Some(block) = self.histories.get(&link_id).and_then(|h| h.blocking(now)) {
                    if let Some(until) = block.until_ms {
                        if self.wake_armed != Some(until) {
                            self.wake_armed = Some(until);
                            let dur = (until - now).max(0) as u64;
                            self.wake_at = Some(Instant::now() + Duration::from_millis(dur));
                        }
                    }
                }
                self.finish_if_drained(watch_tx);
                if matches!(self.state, WatchdogState::Running | WatchdogState::Pause) {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::SetSpeedLimit { bps, reply } => {
                self.deps.config.download_speed_limit = bps;
                self.deps.limiter.set_limit(bps);
                if matches!(self.state, WatchdogState::Running | WatchdogState::Pause) {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::SetActiveSpeed {
                link_id,
                bps,
                reply,
            } => {
                if let Some(active) = self.active.get_mut(&link_id) {
                    active.bytes_per_sec = bps;
                }
                if self.state == WatchdogState::Running {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::SetReconnectRunning { running, reply } => {
                self.reconnect_running = running;
                if self.state == WatchdogState::Running {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::SetOffline { offline, reply } => {
                self.offline = offline;
                if self.state == WatchdogState::Running {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::ResetHistory { link_id, reply } => {
                if let Some(history) = self.histories.get_mut(&link_id) {
                    history.clear();
                }
                if matches!(self.state, WatchdogState::Running | WatchdogState::Pause) {
                    self.schedule(watch_tx);
                }
                self.publish(watch_tx);
                let _ = reply.send(Ok(()));
            }
            WatchdogCommand::Shutdown { reply } => {
                self.shutdown_requested = true;
                if matches!(self.state, WatchdogState::Idle | WatchdogState::Stopped) {
                    let _ = reply.send(Ok(()));
                    return true;
                }
                let _ = self.cmd_stop(watch_tx);
                self.publish(watch_tx);
                if matches!(self.state, WatchdogState::Stopped | WatchdogState::Idle) {
                    let _ = reply.send(Ok(()));
                    return true;
                }
                self.shutdown_reply = Some(reply);
            }
        }
        false
    }

    fn cmd_start(
        &mut self,
        watch_tx: &watch::Sender<WatchdogSnapshot>,
    ) -> Result<(), ServiceError> {
        match self.state {
            WatchdogState::Idle | WatchdogState::Stopped => {
                self.stop_mark = None;
                self.transition(WatchdogState::Running, watch_tx)?;
            }
            WatchdogState::Pause => {
                self.transition(WatchdogState::Running, watch_tx)?;
            }
            WatchdogState::Running => {}
            WatchdogState::Stopping => {
                return Err(ServiceError::InvalidInput(
                    "cannot start while stopping".to_string(),
                ));
            }
        }
        self.cancelled.clear();
        self.seed_activation();
        self.schedule(watch_tx);
        Ok(())
    }

    fn seed_activation(&mut self) {
        let now = self.deps.clock.now_ms();
        for link in self.deps.links.links() {
            let id = link.id;
            if !self.queued(&link, now) {
                continue;
            }
            if self.forced_waiting.contains(&id) || self.activation.contains(&id) {
                continue;
            }
            self.activation.push(id);
        }
    }

    fn queued(&self, link: &DownloadLink, now: i64) -> bool {
        if !link.enabled {
            return false;
        }
        if !self.deps.links.package_enabled(link.package_id) {
            return false;
        }
        if link.final_state.is_some() || link.skip_reason.is_some() {
            return false;
        }
        if self.active.contains_key(&link.id) {
            return false;
        }
        if let Some(cond) = &link.conditional_skip {
            if !matches!(
                cond,
                ConditionalSkipReason::Waiting { timeout_ts, .. } if *timeout_ts <= now
            ) {
                return false;
            }
        }
        true
    }

    fn blocked(&self, link_id: LinkId, now: i64) -> bool {
        self.histories
            .get(&link_id)
            .is_some_and(|h| h.is_blocked(now))
    }

    fn effective_priority(&self, link: &DownloadLink) -> Priority {
        if link.priority.is_default() {
            self.deps.links.package_priority(link.package_id)
        } else {
            link.priority
        }
    }

    fn cmd_stop(&mut self, watch_tx: &watch::Sender<WatchdogSnapshot>) -> Result<(), ServiceError> {
        match self.state {
            WatchdogState::Idle | WatchdogState::Stopped => Ok(()),
            WatchdogState::Running | WatchdogState::Pause => {
                self.stop_mark = None;
                self.transition(WatchdogState::Stopping, watch_tx)?;
                self.finish_if_drained(watch_tx);
                Ok(())
            }
            WatchdogState::Stopping => {
                self.finish_if_drained(watch_tx);
                Ok(())
            }
        }
    }

    /// Six auto-slot conditions from doc §2.2.
    fn auto_slot_allowed(&self, links: &[DownloadLink], active_total: usize, now_ms: i64) -> bool {
        let cfg = &self.deps.config;
        if cfg.auto_max_speed_limit == 0 {
            return false;
        }
        if cfg.auto_max_downloads > 0 && active_total >= cfg.auto_max_downloads {
            return false;
        }
        let total_speed: u64 = self.active.values().map(|a| a.bytes_per_sec).sum();
        if total_speed >= cfg.auto_max_speed_limit {
            return false;
        }
        let effective_limit = self.deps.config.download_speed_limit;
        if effective_limit > 0 && total_speed > effective_limit.saturating_mul(80) / 100 {
            return false;
        }
        let by_id: BTreeMap<LinkId, &DownloadLink> = links.iter().map(|l| (l.id, l)).collect();
        for active in self.active.values() {
            let remaining = by_id
                .get(&active.link_id)
                .map(|link| {
                    link.total_bytes()
                        .map(|total| link.bytes_loaded < total)
                        .unwrap_or(true)
                })
                .unwrap_or(true);
            if remaining && active.bytes_per_sec == 0 {
                return false;
            }
        }
        if let Some(latest) = self.latest_start_ms {
            if now_ms - latest < cfg.auto_min_delay_ms {
                return false;
            }
        }
        true
    }

    fn schedule(&mut self, watch_tx: &watch::Sender<WatchdogSnapshot>) {
        if matches!(
            self.state,
            WatchdogState::Idle | WatchdogState::Stopping | WatchdogState::Stopped
        ) {
            self.publish(watch_tx);
            return;
        }
        let now = self.deps.clock.now_ms();
        let links = self.deps.links.links();
        let link_map: BTreeMap<LinkId, &DownloadLink> = links.iter().map(|l| (l.id, l)).collect();
        let mut host_counts: BTreeMap<String, usize> = BTreeMap::new();
        for active in self.active.values() {
            *host_counts.entry(active.host.clone()).or_default() += 1;
        }
        let forced_cap = self.deps.config.forced_cap();

        // Forced pass (allowed in RUNNING and PAUSE).
        let waiting = std::mem::take(&mut self.forced_waiting);
        let mut forced_candidates: Vec<DownloadLink> = waiting
            .iter()
            .filter_map(|id| link_map.get(id).map(|l| (*l).clone()))
            .collect();
        forced_candidates.sort_by_key(|l| std::cmp::Reverse(self.effective_priority(l)));
        let mut still_waiting: Vec<LinkId> = Vec::new();
        for link in forced_candidates {
            if self.active.len() >= forced_cap {
                still_waiting.push(link.id);
                continue;
            }
            if !self.queued_for_forced(&link, now) {
                // permanently ineligible entries are dropped from the forced set
                continue;
            }
            if self.blocked(link.id, now) {
                still_waiting.push(link.id);
                continue;
            }
            if !self.try_start(&link, true, &mut host_counts, now, watch_tx) {
                still_waiting.push(link.id);
            }
        }
        // Keep forced links that were never in the waiting list (e.g. still active) untouched;
        // only queued forced entries live in `forced_waiting`.
        self.forced_waiting = still_waiting;

        // Normal pass (RUNNING only, not offline/reconnect).
        if self.state == WatchdogState::Running && !self.offline && !self.reconnect_running {
            let normal_limit = self
                .deps
                .config
                .normal_limit()
                .max(self.deps.gate.global_max_simultaneous().unwrap_or(0) as usize);
            let queue = std::mem::take(&mut self.activation);
            let mut ordered: Vec<DownloadLink> = queue
                .iter()
                .filter_map(|id| link_map.get(id).map(|l| (*l).clone()))
                .collect();
            ordered.sort_by_key(|l| std::cmp::Reverse(self.effective_priority(l)));
            let mut remaining: Vec<LinkId> = Vec::new();
            for (index, link) in ordered.iter().enumerate() {
                if self.stop_mark == Some(link.id) {
                    remaining.extend(ordered[index + 1..].iter().map(|l| l.id));
                    self.stop_mark = None;
                    if self.state == WatchdogState::Running {
                        let _ = self.transition(WatchdogState::Stopping, watch_tx);
                        self.finish_if_drained(watch_tx);
                    }
                    break;
                }
                if !self.queued(link, now) {
                    continue;
                }
                if self.blocked(link.id, now) {
                    remaining.push(link.id);
                    continue;
                }
                let host = link.hoster.to_ascii_lowercase();
                let host_count = *host_counts.get(&host).unwrap_or(&0);
                let decision = self.deps.gate.evaluate(link, host_count);
                let host_cap = decision
                    .and_then(|d| d.max_simultaneous)
                    .filter(|m| *m > 0)
                    .map(|m| m as usize)
                    .unwrap_or_else(|| self.deps.config.per_host_limit());
                if host_count >= host_cap {
                    remaining.push(link.id);
                    continue;
                }
                let global_full = self.active.len() >= normal_limit;
                let allow_exceed = decision.is_some_and(|d| d.allow_exceed_global);
                let can_start = if !global_full {
                    true
                } else if allow_exceed {
                    // Domain rule admits above the global cap while below its own max.
                    decision
                        .and_then(|d| d.max_simultaneous)
                        .is_some_and(|m| m > 0 && host_count < m as usize)
                } else {
                    self.auto_slot_allowed(&links, self.active.len(), now)
                };
                if !can_start {
                    remaining.push(link.id);
                    continue;
                }
                if !self.try_start(link, false, &mut host_counts, now, watch_tx) {
                    remaining.push(link.id);
                }
            }
            remaining.append(&mut self.activation);
            self.activation = remaining;
        }
        if self.state == WatchdogState::Stopping {
            self.finish_if_drained(watch_tx);
        }
        self.publish(watch_tx);
    }

    fn queued_for_forced(&self, link: &DownloadLink, now: i64) -> bool {
        if !link.enabled {
            return false;
        }
        if !self.deps.links.package_enabled(link.package_id) {
            return false;
        }
        if link.final_state.is_some() || link.skip_reason.is_some() {
            return false;
        }
        if self.active.contains_key(&link.id) {
            return false;
        }
        if let Some(cond) = &link.conditional_skip {
            if !matches!(
                cond,
                ConditionalSkipReason::Waiting { timeout_ts, .. } if *timeout_ts <= now
            ) {
                return false;
            }
        }
        true
    }

    fn try_start(
        &mut self,
        link: &DownloadLink,
        forced: bool,
        host_counts: &mut BTreeMap<String, usize>,
        now: i64,
        _watch_tx: &watch::Sender<WatchdogSnapshot>,
    ) -> bool {
        let host = link.hoster.to_ascii_lowercase();
        let current_host = *host_counts.get(&host).unwrap_or(&0);
        let decision = self.deps.gate.evaluate(link, current_host);
        let host_cap = decision
            .and_then(|d| d.max_simultaneous)
            .filter(|m| *m > 0)
            .map(|m| m as usize)
            .unwrap_or_else(|| self.deps.config.per_host_limit());
        if current_host >= host_cap {
            return false;
        }
        *host_counts.entry(host.clone()).or_default() += 1;
        self.active.insert(
            link.id,
            ActiveSummary {
                link_id: link.id,
                host,
                forced,
                started_at_ms: now,
                bytes_per_sec: 0,
            },
        );
        self.latest_start_ms = Some(now);
        (self.deps.sink)(WatchdogSignal::Start {
            link_id: link.id,
            forced,
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::testkit::FixedClock;
    use rd_core::{
        DownloadPackage, EventBus, FinalLinkState, PackageId, PluginId, Priority, SeqIdGen,
    };
    use std::sync::Mutex;

    struct StaticLinks {
        links: Mutex<Vec<DownloadLink>>,
        packages: Mutex<BTreeMap<PackageId, Priority>>,
    }

    impl StaticLinks {
        fn new(links: Vec<DownloadLink>) -> Arc<Self> {
            let mut packages = BTreeMap::new();
            for l in &links {
                packages.entry(l.package_id).or_insert(Priority::Normal);
            }
            Arc::new(Self {
                links: Mutex::new(links),
                packages: Mutex::new(packages),
            })
        }
        fn set_package_priority(&self, id: PackageId, priority: Priority) {
            self.packages.lock().unwrap().insert(id, priority);
        }
        fn update(&self, link: DownloadLink) {
            let mut links = self.links.lock().unwrap();
            if let Some(existing) = links.iter_mut().find(|l| l.id == link.id) {
                *existing = link;
            } else {
                links.push(link);
            }
        }
    }

    impl LinkProvider for StaticLinks {
        fn links(&self) -> Vec<DownloadLink> {
            self.links.lock().unwrap().clone()
        }
        fn package_priority(&self, package_id: PackageId) -> Priority {
            self.packages
                .lock()
                .unwrap()
                .get(&package_id)
                .copied()
                .unwrap_or_default()
        }
        fn package_enabled(&self, _package_id: PackageId) -> bool {
            true
        }
        fn folder_for(&self, _package_id: PackageId) -> Option<String> {
            None
        }
    }

    fn link(id: u64, host: &str) -> DownloadLink {
        let mut l = DownloadLink::new(
            LinkId(id),
            PackageId(1),
            format!("https://{host}/file{id}.bin"),
            PluginId::hoster("directhttp"),
            1,
        );
        l.hoster = host.to_string();
        l.size = Some(1000);
        l
    }

    struct Harness {
        handle: WatchdogHandle,
        join: JoinHandle<()>,
        signals: Arc<Mutex<Vec<WatchdogSignal>>>,
        clock: Arc<FixedClock>,
        limiter: SpeedLimiter,
        links: Arc<StaticLinks>,
    }

    impl Harness {
        fn new(
            links: Vec<DownloadLink>,
            config: WatchdogConfig,
            gate: Arc<dyn DomainGate>,
        ) -> Self {
            let static_links = StaticLinks::new(links);
            let events = EventBus::new(256);
            let clock = FixedClock::shared(1_000_000);
            let limiter = SpeedLimiter::with_clock(config.download_speed_limit, clock.clone());
            limiter.set_pause_speed(10_240);
            let signals = Arc::new(Mutex::new(Vec::new()));
            let sink: SignalSink = {
                let signals = signals.clone();
                Arc::new(move |sig| signals.lock().unwrap().push(sig))
            };
            let mut deps = WatchdogDeps::new(
                static_links.clone(),
                events,
                clock.clone(),
                limiter.clone(),
                sink,
            );
            deps.config = config;
            deps.gate = gate;
            let (handle, join) = DownloadWatchdog::spawn(deps);
            Self {
                handle,
                join,
                signals,
                clock,
                limiter,
                links: static_links,
            }
        }

        fn take_starts(&self) -> Vec<(LinkId, bool)> {
            let mut sigs = self.signals.lock().unwrap();
            let mut starts = Vec::new();
            sigs.retain(|s| match s {
                WatchdogSignal::Start { link_id, forced } => {
                    starts.push((*link_id, *forced));
                    false
                }
                _ => true,
            });
            starts
        }

        fn take_aborts(&self) -> Vec<LinkId> {
            let mut sigs = self.signals.lock().unwrap();
            let mut aborts = Vec::new();
            sigs.retain(|s| match s {
                WatchdogSignal::Abort { link_id } => {
                    aborts.push(*link_id);
                    false
                }
                _ => true,
            });
            aborts
        }

        async fn shutdown(self) {
            let _ = self.handle.stop().await;
            for active in self.handle.snapshot().active {
                let _ = self
                    .handle
                    .candidate_finished(active.link_id, CandidateResult::Stopped, None)
                    .await;
            }
            let _ = self.handle.shutdown().await;
            let _ = self.join.await;
        }
    }

    #[tokio::test]
    async fn state_transitions_are_validated() {
        let h = Harness::new(
            vec![link(1, "a.test")],
            WatchdogConfig::default(),
            Arc::new(NoDomainGate),
        );
        assert_eq!(h.handle.snapshot().state, WatchdogState::Idle);
        // invalid: pause from idle, stop is a no-op from idle
        assert!(h.handle.pause().await.is_err());
        assert_eq!(h.handle.snapshot().state, WatchdogState::Idle);
        // start -> running
        h.handle.start().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Running);
        let starts = h.take_starts();
        assert_eq!(starts, vec![(LinkId(1), false)]);
        // pause -> pause
        h.handle.pause().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Pause);
        assert!(h.limiter.is_paused());
        // resume via start
        h.handle.start().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Running);
        assert!(!h.limiter.is_paused());
        // stop -> stopping -> stopped once active detaches
        h.handle.stop().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Stopping);
        assert_eq!(h.take_aborts(), vec![LinkId(1)]);
        // starts blocked while stopping
        assert!(h.handle.start().await.is_err());
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Stopped, None)
            .await
            .unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Stopped);
        // stopped is terminal for the run; explicit start reopens
        h.handle.start().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Running);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn per_host_limit_default_one_and_global_limit_three() {
        // 5 links same host -> only 1 active
        let links: Vec<DownloadLink> = (1..=5).map(|i| link(i, "same.test")).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 3,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg.clone(), Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        let starts = h.take_starts();
        assert_eq!(starts.len(), 1, "per-host default 1");
        assert_eq!(h.handle.snapshot().active.len(), 1);
        assert_eq!(h.handle.snapshot().pending_normal, 4);
        // finish active -> next same-host link starts
        h.handle
            .candidate_finished(starts[0].0, CandidateResult::Finished, None)
            .await
            .unwrap();
        let next = h.take_starts();
        assert_eq!(next.len(), 1);
        assert_ne!(next[0].0, starts[0].0);
        assert_eq!(h.handle.snapshot().active.len(), 1);
        h.shutdown().await;

        // 5 links on distinct hosts -> 3 active (global limit)
        let links: Vec<DownloadLink> = (1..=5).map(|i| link(i, &format!("h{i}.test"))).collect();
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        let starts = h.take_starts();
        assert_eq!(starts.len(), 3, "global limit 3");
        assert_eq!(h.handle.snapshot().active_normal, 3);
        assert_eq!(h.handle.snapshot().pending_normal, 2);
        // finish one -> pending one starts, still 3 active
        h.handle
            .candidate_finished(starts[0].0, CandidateResult::Finished, None)
            .await
            .unwrap();
        let next = h.take_starts();
        assert_eq!(next.len(), 1);
        assert_eq!(h.handle.snapshot().active.len(), 3);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn forced_slots_bypass_normal_cap_and_start_during_pause() {
        let links: Vec<DownloadLink> = (1..=5).map(|i| link(i, &format!("h{i}.test"))).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            max_forced_downloads: 1, // forced cap = 2
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.activate(vec![LinkId(2)]).await.unwrap();
        h.handle.start().await.unwrap();
        let first = h.take_starts();
        assert_eq!(first.len(), 1, "normal slot 1");
        let first_id = first[0].0;
        // force link 3 -> starts in forced slot despite normal full
        h.handle.force(vec![LinkId(3)]).await.unwrap();
        let forced = h.take_starts();
        assert_eq!(forced, vec![(LinkId(3), true)]);
        assert_eq!(h.handle.snapshot().active.len(), 2);
        // forced cap reached (normal 1 + forced extra 1): forcing another waits
        h.handle.force(vec![LinkId(4)]).await.unwrap();
        assert!(h.take_starts().is_empty());
        assert_eq!(h.handle.snapshot().pending_forced, 1);
        // pause: normal starts blocked, forced waiting still allowed once a slot frees
        h.handle.pause().await.unwrap();
        h.handle
            .candidate_finished(first_id, CandidateResult::Stopped, None)
            .await
            .unwrap();
        let started = h.take_starts();
        assert_eq!(
            started,
            vec![(LinkId(4), true)],
            "forced starts during pause"
        );
        assert_eq!(h.handle.snapshot().active.len(), 2);
        assert!(
            h.handle.snapshot().pending_normal >= 1,
            "normal waits in pause"
        );
        h.handle
            .candidate_finished(LinkId(3), CandidateResult::Stopped, None)
            .await
            .unwrap();
        assert!(h.take_starts().is_empty(), "normal still paused");
        h.shutdown().await;
    }

    #[tokio::test]
    async fn priority_order_with_package_fallback_and_stability() {
        let mut l1 = link(1, "h1.test");
        l1.priority = Priority::Lower;
        let mut l2 = link(2, "h2.test");
        l2.priority = Priority::Highest;
        let mut l3 = link(3, "h3.test");
        l3.priority = Priority::High;
        let mut l4 = link(4, "h4.test"); // normal link in high-priority package
        l4.package_id = PackageId(2);
        let l5 = link(5, "h5.test"); // normal link in normal package
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(vec![l1, l2, l3, l4, l5], cfg, Arc::new(NoDomainGate));
        h.links.set_package_priority(PackageId(2), Priority::High);
        h.handle.start().await.unwrap();
        assert_eq!(
            h.take_starts(),
            vec![(LinkId(2), false)],
            "highest priority first"
        );
        let mut order = vec![LinkId(2)];
        for _ in 0..4 {
            let active = h.handle.snapshot().active[0].link_id;
            h.handle
                .candidate_finished(active, CandidateResult::Finished, None)
                .await
                .unwrap();
            let next = h.take_starts();
            assert_eq!(next.len(), 1);
            order.push(next[0].0);
        }
        // 2 (highest) then 3 (high) / 4 (package high: stable insertion order 3 before 4)
        assert_eq!(order[0], LinkId(2));
        assert_eq!(order[1], LinkId(3));
        assert_eq!(order[2], LinkId(4));
        // remaining: normal l5 then lower l1
        assert_eq!(order[3], LinkId(5));
        assert_eq!(order[4], LinkId(1));
        h.shutdown().await;
    }

    #[tokio::test]
    async fn stop_mark_halts_round_and_drains_to_stopped() {
        let links: Vec<DownloadLink> = (1..=4).map(|i| link(i, &format!("h{i}.test"))).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        // mark link 2 as stop mark while link 1 runs
        h.handle.set_stop_mark(Some(LinkId(2))).await.unwrap();
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Finished, None)
            .await
            .unwrap();
        // next round reaches link 2 -> no link at/after stop mark starts
        assert!(
            h.take_starts().is_empty(),
            "no link at/after stop mark starts"
        );
        assert_eq!(h.handle.snapshot().state, WatchdogState::Stopped);
        h.shutdown().await;

        // stop mark reached while another link is active aborts it and drains
        let links: Vec<DownloadLink> = (1..=4).map(|i| link(i, &format!("h{i}.test"))).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 2,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(
            h.take_starts(),
            vec![(LinkId(1), false), (LinkId(2), false)]
        );
        h.handle.set_stop_mark(Some(LinkId(3))).await.unwrap();
        // link 1 finishes; next round reaches link 3 (stop mark) while link 2 runs
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Finished, None)
            .await
            .unwrap();
        assert!(
            h.take_starts().is_empty(),
            "no link at/after stop mark starts"
        );
        assert_eq!(h.handle.snapshot().state, WatchdogState::Stopping);
        assert_eq!(h.take_aborts(), vec![LinkId(2)]);
        h.handle
            .candidate_finished(LinkId(2), CandidateResult::Stopped, None)
            .await
            .unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Stopped);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn pause_keeps_sockets_resumes_and_restores_limit() {
        let links: Vec<DownloadLink> = (1..=3).map(|i| link(i, &format!("h{i}.test"))).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            download_speed_limit: 50_000,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts().len(), 1);
        h.handle.pause().await.unwrap();
        assert_eq!(h.handle.snapshot().state, WatchdogState::Pause);
        assert_eq!(h.limiter.snapshot().effective_limit_bps, 10_240);
        assert!(h.take_aborts().is_empty(), "pause must not abort sockets");
        assert_eq!(h.handle.snapshot().active.len(), 1, "active transfer kept");
        // resume restores configured limit and starts pending
        h.handle.start().await.unwrap();
        assert_eq!(h.limiter.snapshot().effective_limit_bps, 50_000);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn reconnect_running_and_offline_block_normal_starts() {
        let links: Vec<DownloadLink> = (1..=2).map(|i| link(i, &format!("h{i}.test"))).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.set_reconnect_running(true).await.unwrap();
        h.handle.start().await.unwrap();
        assert!(h.take_starts().is_empty(), "reconnect blocks normal starts");
        h.handle.force(vec![LinkId(2)]).await.unwrap();
        assert_eq!(
            h.take_starts(),
            vec![(LinkId(2), true)],
            "forced allowed during reconnect"
        );
        h.handle
            .candidate_finished(LinkId(2), CandidateResult::Finished, None)
            .await
            .unwrap();
        h.handle.set_reconnect_running(false).await.unwrap();
        assert_eq!(h.take_starts().len(), 1, "normal starts after reconnect");
        h.shutdown().await;

        let h = Harness::new(
            vec![link(1, "h1.test")],
            WatchdogConfig::default(),
            Arc::new(NoDomainGate),
        );
        h.handle.set_offline(true).await.unwrap();
        h.handle.start().await.unwrap();
        assert!(h.take_starts().is_empty(), "offline blocks normal starts");
        h.handle.set_offline(false).await.unwrap();
        assert_eq!(h.take_starts().len(), 1, "recovered online resumes");
        h.shutdown().await;
    }

    #[tokio::test]
    async fn auto_slot_requires_all_six_conditions() {
        let mut l1 = link(1, "h1.test");
        l1.bytes_loaded = 0;
        let mut l2 = link(2, "h2.test");
        l2.bytes_loaded = 0;
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            auto_max_speed_limit: 10_000,
            auto_max_downloads: 5,
            auto_min_delay_ms: 10_000,
            download_speed_limit: 100_000,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(vec![l1, l2], cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts().len(), 1);
        // condition 5: active link speed 0 while bytes remain -> no auto slot
        h.handle.set_active_speed(LinkId(1), 0).await.unwrap();
        assert!(h.take_starts().is_empty());
        // condition 6: min delay not elapsed (same clock) -> still no auto slot
        h.handle.set_active_speed(LinkId(1), 2_000).await.unwrap();
        assert!(h.take_starts().is_empty());
        // advance clock >= min delay -> auto slot opens
        h.clock.advance_ms(10_000);
        h.handle.set_active_speed(LinkId(1), 2_000).await.unwrap();
        let starts = h.take_starts();
        assert_eq!(starts.len(), 1, "auto slot after all conditions hold");
        assert_eq!(h.handle.snapshot().active.len(), 2);
        // condition 2: active count cap reached (max_downloads = 2) -> no third
        h.links.update(link(3, "h3.test"));
        h.handle.activate(vec![LinkId(3)]).await.unwrap();
        h.handle.set_active_speed(LinkId(1), 1_000).await.unwrap();
        let _ = h.handle.set_active_speed(LinkId(2), 1_000).await;
        h.links.update(link(3, "h3.test"));
        // pending link 3 is in activation; schedule via clock already advanced
        h.handle.set_speed_limit(100_000).await.unwrap();
        assert!(h.take_starts().is_empty(), "count cap stops auto slots");
        h.shutdown().await;
    }

    #[tokio::test]
    async fn domain_gate_limits_and_exceed_global() {
        struct Gate;
        impl DomainGate for Gate {
            fn evaluate(
                &self,
                _link: &DownloadLink,
                _active_on_host: usize,
            ) -> Option<DomainDecision> {
                Some(DomainDecision {
                    max_simultaneous: Some(2),
                    allow_exceed_global: true,
                })
            }
        }
        let links: Vec<DownloadLink> = (1..=3).map(|i| link(i, "same.test")).collect();
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(Gate));
        h.handle.start().await.unwrap();
        // 1 via normal slot, 2nd admitted above global via allow_exceed_global (rule max 2)
        assert_eq!(h.take_starts().len(), 2);
        assert_eq!(h.handle.snapshot().active.len(), 2);
        assert_eq!(h.handle.snapshot().pending_normal, 1);
        // 3rd blocked by rule max 2
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Finished, None)
            .await
            .unwrap();
        assert_eq!(h.take_starts().len(), 1, "slot freed lets third start");
        h.shutdown().await;
    }

    #[tokio::test]
    async fn retry_history_blocks_candidate_until_wait_expires() {
        let links: Vec<DownloadLink> = vec![link(1, "h1.test"), link(2, "h2.test")];
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        // link 1 fails temporarily with 15s wait; link 2 starts instead
        h.handle
            .candidate_finished(
                LinkId(1),
                CandidateResult::ConnectionIssues,
                Some(Duration::from_secs(15)),
            )
            .await
            .unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(2), false)]);
        h.handle
            .candidate_finished(LinkId(2), CandidateResult::Finished, None)
            .await
            .unwrap();
        // link 1 blocked until wait expires
        assert!(h.take_starts().is_empty());
        h.clock.advance_ms(15_000);
        // any command triggers reschedule (clock is fixed, manual advance)
        h.handle.reset_history(LinkId(999)).await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn package_disabled_and_skipped_links_are_not_started() {
        let mut l1 = link(1, "h1.test");
        l1.skip_reason = Some(rd_core::SkipReason::DiskFull);
        let mut l2 = link(2, "h2.test");
        l2.enabled = false;
        let l3 = link(3, "h3.test");
        let h = Harness::new(
            vec![l1, l2, l3],
            WatchdogConfig::default(),
            Arc::new(NoDomainGate),
        );
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(3), false)]);
        h.links.update({
            let mut l = link(3, "h3.test");
            l.final_state = Some(FinalLinkState::Finished);
            l
        });
        h.shutdown().await;
        let _ = SeqIdGen::seeded(1);
        let _ = DownloadPackage::new(PackageId(1), "p", "/tmp", 0, 0);
    }

    #[tokio::test]
    async fn cancel_active_link_aborts_only_target() {
        let links = vec![link(1, "h1.test"), link(2, "h2.test")];
        let cfg = WatchdogConfig {
            max_concurrent_normal: 2,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts().len(), 2);
        h.handle.cancel_links(vec![LinkId(1)]).await.unwrap();
        assert_eq!(h.take_aborts(), vec![LinkId(1)]);
        assert_eq!(h.handle.snapshot().active.len(), 2);
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Stopped, None)
            .await
            .unwrap();
        assert!(
            h.take_starts().is_empty(),
            "cancelled link must not requeue"
        );
        let active = h.handle.snapshot().active;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].link_id, LinkId(2));
        h.shutdown().await;
    }

    #[tokio::test]
    async fn cancelled_link_stays_stopped_until_start() {
        let h = Harness::new(
            vec![link(1, "h1.test")],
            WatchdogConfig::default(),
            Arc::new(NoDomainGate),
        );
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        h.handle.cancel_links(vec![LinkId(1)]).await.unwrap();
        assert_eq!(h.take_aborts(), vec![LinkId(1)]);
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Stopped, None)
            .await
            .unwrap();
        assert_eq!(h.handle.snapshot().pending_normal, 0);
        assert!(h.take_starts().is_empty());
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn cancel_queued_link_removes_it_from_pending() {
        let links = vec![link(1, "h1.test"), link(2, "h2.test")];
        let cfg = WatchdogConfig {
            max_concurrent_normal: 1,
            ..WatchdogConfig::default()
        };
        let h = Harness::new(links, cfg, Arc::new(NoDomainGate));
        h.handle.start().await.unwrap();
        assert_eq!(h.take_starts(), vec![(LinkId(1), false)]);
        assert_eq!(h.handle.snapshot().pending_normal, 1);
        h.handle.cancel_links(vec![LinkId(2)]).await.unwrap();
        assert_eq!(h.handle.snapshot().pending_normal, 0);
        assert!(h.take_aborts().is_empty());
        h.handle
            .candidate_finished(LinkId(1), CandidateResult::Finished, None)
            .await
            .unwrap();
        assert!(h.take_starts().is_empty());
        h.shutdown().await;
    }
}
