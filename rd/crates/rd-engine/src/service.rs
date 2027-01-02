//! Engine facade: composes the download list, watchdog scheduler and link tasks
//! behind one handle (docs/rust-gpui/06-download-engine.md §1, §14).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rd_config::ConfigService;
use rd_core::{
    topics, AccountPermission, CandidateResult, Clock, DownloadLink, EventBus, FinalLinkState,
    IdGen, IfFileExistsAction, LinkId, PackageId, ServiceError, SharedClock, SkipReason,
    SystemClock,
};
use rd_http::{BrowserProfile, HttpClient, HttpEngine};
use rd_plugin_api::{
    AccountHandle, HostPlugin, MemoryPluginConfigStore, PluginConfigStore, PluginContext,
    PluginEnvironment, PluginRegistry,
};
use rd_store::Store;
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::checksum::Checksummer;
use crate::limiter::SpeedLimiter;
use crate::list::{
    AddLinks, AddLinksResult, DownloadListHandle, DownloadListService, LinkProvider, ListDeps,
    ListSnapshot, NewPackage, RangeUpdate, StorePersistence,
};
use crate::mirror::{apply_mirror_finalization, is_mirror, MirrorConfig};
use crate::task::{
    run_link_task, FreeSpaceProvider, LinkTaskResult, SkipExistsPrompt, StatvfsFreeSpace,
    TaskConfig, TaskDeps, TaskInput, TaskOutcome, DEFAULT_BUFFER_BYTES,
    DEFAULT_PROGRESS_EMIT_INTERVAL_MS, DEFAULT_RESUME_SAVE_INTERVAL_MS,
};
use crate::watchdog::{
    DomainGate, DownloadWatchdog, NoDomainGate, SignalSink, WatchdogConfig, WatchdogDeps,
    WatchdogHandle, WatchdogSignal, WatchdogSnapshot, WatchdogState,
};

/// Composition inputs for [`DownloadEngine::spawn`]. Unset fields fall back to
/// `rd-config` values, then to contract defaults.
#[derive(Default)]
pub struct EngineDeps {
    /// Resolved application paths (default folder, temp dir).
    pub paths: Option<rd_config::AppPaths>,
    /// Optional state store (enables list persistence, progress and resume hints).
    pub store: Option<Arc<Store>>,
    pub config: Option<Arc<ConfigService>>,
    pub events: Option<Arc<EventBus>>,
    pub clock: Option<SharedClock>,
    pub ids: Option<Arc<dyn IdGen>>,
    /// HTTP client (defaults to the real reqwest engine).
    pub http: Option<Arc<dyn HttpClient>>,
    pub registry: Option<Arc<PluginRegistry>>,
    /// Account provider for plugin account handles.
    pub accounts: Option<Arc<dyn rd_core::AccountProvider>>,
    pub plugin_config: Option<Arc<dyn PluginConfigStore>>,
    /// Scratch directory for plugins.
    pub temp_dir: Option<PathBuf>,
    /// Default download folder when a package has none.
    pub default_folder: Option<PathBuf>,
    /// Shared speed limiter (overrides configured limit).
    pub limiter: Option<SpeedLimiter>,
    pub free_space: Option<Arc<dyn FreeSpaceProvider>>,
    pub exists_prompt: Option<Arc<dyn crate::task::ExistsPrompt>>,
    pub domain_gate: Option<Arc<dyn DomainGate>>,
    /// Global `IfFileExistsAction` override.
    pub if_file_exists: Option<IfFileExistsAction>,
    /// Global `MaxChunksPerFile` override (1..=20).
    pub max_chunks: Option<u32>,
    /// Normal concurrency override.
    pub max_concurrent_normal: Option<usize>,
    /// Extra forced slots override.
    pub max_forced: Option<usize>,
    /// Per-host concurrency override.
    pub max_per_host: Option<usize>,
    /// Speed limit override in bytes/sec (0 = unlimited).
    pub speed_limit: Option<u64>,
}

struct MasterDeps {
    task_deps: Arc<TaskDeps>,
    registry: Option<Arc<PluginRegistry>>,
    accounts: Option<Arc<dyn rd_core::AccountProvider>>,
    plugin_config: Arc<dyn PluginConfigStore>,
    default_folder: PathBuf,
    list: DownloadListHandle,
    watchdog: WatchdogHandle,
    mirror: MirrorConfig,
}

/// Join handles for the engine tasks.
pub struct EngineJoin {
    pub list: JoinHandle<()>,
    pub watchdog: JoinHandle<()>,
    pub master: JoinHandle<()>,
}

impl EngineJoin {
    pub async fn join(self) -> Result<(), ServiceError> {
        self.list
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.watchdog
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.master
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        Ok(())
    }
}

/// Handle to the running download engine.
#[derive(Clone)]
pub struct EngineHandle {
    list: DownloadListHandle,
    watchdog: WatchdogHandle,
    limiter: SpeedLimiter,
    master_tx: mpsc::UnboundedSender<MasterCommand>,
    store: Option<Arc<Store>>,
}

impl std::fmt::Debug for EngineHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngineHandle")
    }
}

impl EngineHandle {
    /// Download list handle (advanced wiring/tests).
    #[must_use]
    pub fn list_handle(&self) -> DownloadListHandle {
        self.list.clone()
    }

    /// Watchdog handle (advanced wiring/tests).
    #[must_use]
    pub fn watchdog_handle(&self) -> WatchdogHandle {
        self.watchdog.clone()
    }

    #[must_use]
    pub fn snapshot(&self) -> ListSnapshot {
        self.list.snapshot()
    }

    /// Latest list snapshot (alias).
    #[must_use]
    pub fn list(&self) -> ListSnapshot {
        self.list.snapshot()
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ListSnapshot> {
        self.list.subscribe()
    }

    #[must_use]
    pub fn watchdog_snapshot(&self) -> WatchdogSnapshot {
        self.watchdog.snapshot()
    }

    #[must_use]
    pub fn subscribe_watchdog(&self) -> watch::Receiver<WatchdogSnapshot> {
        self.watchdog.subscribe()
    }

    #[must_use]
    pub fn speed(&self) -> crate::limiter::SpeedSnapshot {
        self.limiter.snapshot()
    }

    pub async fn add_package(&self, pkg: NewPackage) -> Result<PackageId, ServiceError> {
        self.list.add_package(pkg).await
    }

    /// Add links into an existing or new package.
    pub async fn add_links(&self, req: AddLinks) -> Result<AddLinksResult, ServiceError> {
        self.list.add_links(req).await
    }

    /// Remove links, cancelling active tasks.
    pub async fn remove_links(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        let (tx, rx) = oneshot::channel();
        let _ = self.master_tx.send(MasterCommand::CancelLinks {
            links: links.clone(),
            reply: tx,
        });
        let _ = rx.await;
        self.watchdog.deactivate(links.clone()).await?;
        self.list.remove_links(links).await
    }

    /// Remove packages and their links.
    pub async fn remove_packages(&self, packages: Vec<PackageId>) -> Result<(), ServiceError> {
        let snapshot = self.list.snapshot();
        let ids: Vec<LinkId> = snapshot
            .packages
            .iter()
            .filter(|p| packages.contains(&p.id))
            .flat_map(|p| snapshot.link_order.get(&p.id).cloned().unwrap_or_default())
            .collect();
        for &id in &ids {
            let (tx, rx) = oneshot::channel();
            let _ = self.master_tx.send(MasterCommand::CancelLinks {
                links: vec![id],
                reply: tx,
            });
            let _ = rx.await;
        }
        self.watchdog.deactivate(ids).await?;
        self.list.remove_packages(packages).await
    }

    pub async fn set_enabled(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        enabled: bool,
    ) -> Result<(), ServiceError> {
        self.list.set_enabled(packages, links, enabled).await
    }

    pub async fn set_priority(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        priority: rd_core::Priority,
    ) -> Result<(), ServiceError> {
        self.list.set_priority(packages, links, priority).await
    }

    pub async fn set_folder(
        &self,
        package_id: PackageId,
        folder: String,
    ) -> Result<(), ServiceError> {
        self.list.set_folder(package_id, folder).await
    }

    /// Reopen packages/links for another run.
    pub async fn reopen(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
    ) -> Result<(), ServiceError> {
        self.list.reopen(packages, links).await
    }

    /// Start downloading all eligible links (also resumes from pause).
    pub async fn start(&self) -> Result<(), ServiceError> {
        // Persist pending structural rows before tasks write progress/ranges.
        self.list.flush().await?;
        let snapshot = self.list.snapshot();
        let pkg_enabled: BTreeMap<PackageId, bool> = snapshot
            .packages
            .iter()
            .map(|p| (p.id, p.enabled))
            .collect();
        let ids: Vec<LinkId> = snapshot
            .ordered_links()
            .into_iter()
            .filter(|l| {
                l.enabled
                    && l.final_state.is_none()
                    && l.skip_reason.is_none()
                    && pkg_enabled.get(&l.package_id).copied().unwrap_or(true)
            })
            .map(|l| l.id)
            .collect();
        self.watchdog.activate(ids).await?;
        self.watchdog.start().await
    }

    /// Pause running transfers (`RUNNING -> PAUSE`).
    pub async fn pause(&self) -> Result<(), ServiceError> {
        self.watchdog.pause().await
    }

    /// Abort selected links without stopping the session; queued links are dropped.
    pub async fn cancel_links(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.watchdog.cancel_links(links).await
    }

    /// Stop the session, aborting active tasks and waiting for detach.
    pub async fn stop(&self) -> Result<(), ServiceError> {
        let state = self.watchdog.snapshot().state;
        if matches!(state, WatchdogState::Idle | WatchdogState::Stopped) {
            return Ok(());
        }
        self.watchdog.stop().await?;
        let mut rx = self.watchdog.subscribe();
        let wait = async {
            loop {
                if rx.borrow().state == WatchdogState::Stopped {
                    return Ok(());
                }
                if rx.changed().await.is_err() {
                    return Err(ServiceError::Shutdown);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .map_err(|_| {
                ServiceError::Internal("timed out waiting for watchdog stop".to_string())
            })?
    }

    /// Force links to start in forced slots.
    pub async fn force(&self, links: Vec<LinkId>) -> Result<(), ServiceError> {
        self.watchdog.force(links).await
    }

    pub async fn set_stop_mark(&self, link: Option<LinkId>) -> Result<(), ServiceError> {
        self.watchdog.set_stop_mark(link).await
    }

    pub async fn set_speed_limit(&self, bps: u64) -> Result<(), ServiceError> {
        self.watchdog.set_speed_limit(bps).await
    }

    /// Wait until no link tasks are active and the watchdog is quiescent.
    pub async fn wait_idle(&self) -> Result<(), ServiceError> {
        let (tx, rx) = oneshot::channel();
        self.master_tx
            .send(MasterCommand::WaitIdle { reply: tx })
            .map_err(|_| ServiceError::Shutdown)?;
        rx.await.map_err(|_| ServiceError::Shutdown)
    }

    /// Flush pending structural list writes.
    pub async fn flush(&self) -> Result<(), ServiceError> {
        self.list.flush().await
    }

    /// Stop the engine, flush list/store and shut down owner tasks.
    pub async fn shutdown(&self) -> Result<(), ServiceError> {
        let stop_result = self.stop().await;
        let flush_result = self.list.flush().await;
        let (tx, rx) = oneshot::channel();
        let _ = self.master_tx.send(MasterCommand::Shutdown { reply: tx });
        let _ = rx.await;
        let _ = self.watchdog.shutdown().await;
        let list_result = self.list.shutdown().await;
        let store_result = match &self.store {
            Some(store) => store
                .clean_shutdown()
                .map_err(|err| ServiceError::Storage(err.to_string())),
            None => Ok(()),
        };
        flush_result
            .and(list_result)
            .and(stop_result)
            .and(store_result)
    }
}

/// Download engine constructor.
pub struct DownloadEngine;

impl DownloadEngine {
    /// Spawn the engine tasks and return its handle and join handles.
    pub fn spawn(deps: EngineDeps) -> (EngineHandle, EngineJoin) {
        let events = deps.events.unwrap_or_else(|| EventBus::new(1024));
        let clock: SharedClock = deps.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let ids: Arc<dyn IdGen> = deps
            .ids
            .unwrap_or_else(|| Arc::new(rd_core::SeqIdGen::seeded(1)));
        let http: Arc<dyn HttpClient> =
            deps.http.unwrap_or_else(|| Arc::new(HttpEngine::reqwest()));
        let config = deps.config.clone();

        let cfg_normal = deps
            .max_concurrent_normal
            .unwrap_or_else(|| {
                cfg_i64(config.as_deref(), "MaxSimultaneDownloads", 3).clamp(1, 20) as usize
            })
            .clamp(1, 20);
        let cfg_forced = deps.max_forced.unwrap_or_else(|| {
            cfg_i64(config.as_deref(), "MaxForcedDownloads", 5).clamp(1, 40) as usize
        });
        let cfg_per_host = deps
            .max_per_host
            .unwrap_or_else(|| {
                cfg_i64(config.as_deref(), "MaxSimultaneDownloadsPerHost", 1).clamp(1, 40) as usize
            })
            .max(1);
        let max_chunks = deps
            .max_chunks
            .unwrap_or_else(|| {
                cfg_i64(config.as_deref(), "MaxChunksPerFile", 1).clamp(1, 20) as u32
            })
            .clamp(1, 20);
        let forced_free_space = (cfg_i64(config.as_deref(), "ForcedFreeSpaceOnDisk", 128).max(0)
            as u64)
            .saturating_mul(1024 * 1024);
        let speed_limit_enabled = config
            .as_ref()
            .and_then(|c| {
                c.get_typed::<bool>("general", "DownloadSpeedLimitEnabled")
                    .ok()
                    .flatten()
            })
            .unwrap_or(false);
        let cfg_speed_limit = if speed_limit_enabled {
            cfg_i64(config.as_deref(), "DownloadSpeedLimit", 51_200).max(0) as u64
        } else {
            0
        };
        let pause_speed = cfg_i64(config.as_deref(), "PauseSpeed", 10_240).max(0) as u64;
        let if_file_exists = deps.if_file_exists.unwrap_or_else(|| {
            config
                .as_ref()
                .and_then(|c| {
                    c.get_typed::<IfFileExistsAction>("general", "IfFileExistsAction")
                        .ok()
                        .flatten()
                })
                .unwrap_or(IfFileExistsAction::AskForEachFile)
        });
        let auto_max_speed =
            cfg_i64(config.as_deref(), "AutoMaxDownloadsSpeedLimit", 0).max(0) as u64;
        let auto_max_downloads = cfg_i64(
            config.as_deref(),
            "AutoMaxDownloadsSpeedLimitMaxDownloads",
            5,
        )
        .max(0) as usize;
        let auto_min_delay = cfg_i64(
            config.as_deref(),
            "AutoMaxDownloadsSpeedLimitMinDelay",
            10_000,
        )
        .max(0);
        let mirror = MirrorConfig {
            size_equality_permille: cfg_i64(
                config.as_deref(),
                "MirrorDetectionFileSizeEquality",
                10_000,
            )
            .clamp(1, 10_000) as u16,
            case_insensitive: cfg_bool(
                config.as_deref(),
                "ForceMirrorDetectionCaseInsensitive",
                true,
            ),
            verify_size: cfg_bool(
                config.as_deref(),
                "ForceMirrorDetectionFileSizeCheck",
                false,
            ),
        };

        let default_folder = deps
            .default_folder
            .clone()
            .or_else(|| deps.paths.as_ref().map(|p| p.default_download_dir()))
            .unwrap_or_else(|| std::env::temp_dir().join("rd-downloads"));
        let temp_dir = deps
            .temp_dir
            .clone()
            .or_else(|| deps.paths.as_ref().map(|p| p.tmp_dir()))
            .unwrap_or_else(std::env::temp_dir);

        let limiter = deps
            .limiter
            .unwrap_or_else(|| SpeedLimiter::with_clock(cfg_speed_limit, clock.clone()));
        limiter.set_pause_speed(pause_speed);
        let effective_speed_limit = limiter.effective_limit();

        let list_deps = ListDeps {
            persistence: deps.store.clone().map(|store| {
                Arc::new(StorePersistence::new(store)) as Arc<dyn crate::list::ListPersistence>
            }),
            events: events.clone(),
            clock: clock.clone(),
            ids: ids.clone(),
            default_folder: default_folder.to_string_lossy().into_owned(),
        };
        let (list, list_join) = DownloadListService::spawn(list_deps);

        let (signal_tx, signal_rx) = mpsc::unbounded_channel::<WatchdogSignal>();
        let sink: SignalSink = Arc::new(move |signal| {
            let _ = signal_tx.send(signal);
        });
        let links_provider: Arc<dyn LinkProvider> = Arc::new(list.clone());
        let mut watchdog_deps = WatchdogDeps::new(
            links_provider,
            events.clone(),
            clock.clone(),
            limiter.clone(),
            sink,
        );
        watchdog_deps.gate = deps.domain_gate.unwrap_or_else(|| Arc::new(NoDomainGate));
        watchdog_deps.config = WatchdogConfig {
            max_concurrent_normal: cfg_normal,
            max_forced_downloads: cfg_forced,
            max_per_host: cfg_per_host,
            auto_max_speed_limit: auto_max_speed,
            auto_max_downloads,
            auto_min_delay_ms: auto_min_delay,
            download_speed_limit: effective_speed_limit,
        };
        let (watchdog, watchdog_join) = DownloadWatchdog::spawn(watchdog_deps);

        let task_deps = Arc::new(TaskDeps {
            http,
            store: deps.store.clone(),
            events: events.clone(),
            clock: clock.clone(),
            config: TaskConfig {
                max_chunks,
                buffer_bytes: DEFAULT_BUFFER_BYTES,
                forced_free_space,
                if_file_exists,
                apply_last_modified: true,
                resume_save_interval_ms: DEFAULT_RESUME_SAVE_INTERVAL_MS,
                progress_emit_interval_ms: DEFAULT_PROGRESS_EMIT_INTERVAL_MS,
            },
            limiter: limiter.clone(),
            checksummer: Checksummer::new(1),
            free_space: deps
                .free_space
                .unwrap_or_else(|| Arc::new(StatvfsFreeSpace)),
            exists_prompt: deps
                .exists_prompt
                .unwrap_or_else(|| Arc::new(SkipExistsPrompt)),
            profile: BrowserProfile::new(),
            temp_dir,
            progress_hook: None,
        });

        let master_deps = MasterDeps {
            task_deps,
            registry: deps.registry,
            accounts: deps.accounts,
            plugin_config: deps
                .plugin_config
                .unwrap_or_else(|| Arc::new(MemoryPluginConfigStore::new())),
            default_folder,
            list: list.clone(),
            watchdog: watchdog.clone(),
            mirror,
        };

        let (master_tx, master_rx) = mpsc::unbounded_channel::<MasterCommand>();
        let master_join = tokio::spawn(async move {
            master_loop(master_deps, signal_rx, master_rx).await;
        });

        let handle = EngineHandle {
            list,
            watchdog,
            limiter,
            master_tx,
            store: deps.store,
        };
        (
            handle,
            EngineJoin {
                list: list_join,
                watchdog: watchdog_join,
                master: master_join,
            },
        )
    }
}

fn cfg_i64(config: Option<&ConfigService>, key: &str, default: i64) -> i64 {
    config
        .and_then(|c| c.get("general", key))
        .and_then(|v| v.as_i64())
        .unwrap_or(default)
}

fn cfg_bool(config: Option<&ConfigService>, key: &str, default: bool) -> bool {
    config
        .and_then(|c| c.get("general", key))
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

enum MasterCommand {
    WaitIdle {
        reply: oneshot::Sender<()>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
    CancelLinks {
        links: Vec<LinkId>,
        reply: oneshot::Sender<()>,
    },
}

async fn master_loop(
    deps: MasterDeps,
    mut signal_rx: mpsc::UnboundedReceiver<WatchdogSignal>,
    mut cmd_rx: mpsc::UnboundedReceiver<MasterCommand>,
) {
    let mut join_set: JoinSet<LinkTaskResult> = JoinSet::new();
    let mut cancels: BTreeMap<LinkId, CancellationToken> = BTreeMap::new();
    let mut active: usize = 0;
    let mut idle_waiters: Vec<oneshot::Sender<()>> = Vec::new();
    let mut shutdown_reply: Option<oneshot::Sender<()>> = None;
    let mut stopping = false;
    let mut signals_open = true;

    loop {
        tokio::select! {
            biased;
            signal = signal_rx.recv(), if signals_open && !stopping => {
                match signal {
                    Some(WatchdogSignal::Start { link_id, .. }) => {
                        if !cancels.contains_key(&link_id) {
                            if let Some((id, token)) = spawn_link(&deps, &link_id, &mut join_set).await {
                                cancels.insert(id, token);
                                active += 1;
                            } else {
                                let _ = deps.watchdog.candidate_finished(link_id, CandidateResult::Stopped, None).await;
                            }
                        }
                    }
                    Some(WatchdogSignal::Abort { link_id }) => {
                        if let Some(token) = cancels.get(&link_id) {
                            token.cancel();
                        }
                    }
                    None => signals_open = false,
                }
            }
            joined = join_set.join_next(), if !join_set.is_empty() => {
                match joined {
                    Some(Ok(result)) => {
                        active = active.saturating_sub(1);
                        cancels.remove(&result.link.id);
                        handle_task_done(&deps, result).await;
                    }
                    Some(Err(err)) => {
                        active = active.saturating_sub(1);
                        tracing::error!(error = %err, "link task panicked");
                    }
                    None => {}
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(MasterCommand::WaitIdle { reply }) => {
                        if active == 0 && join_set.is_empty() && signal_rx.is_empty() {
                            let _ = reply.send(());
                        } else {
                            idle_waiters.push(reply);
                        }
                    }
                    Some(MasterCommand::CancelLinks { links, reply }) => {
                        for id in links {
                            if let Some(token) = cancels.get(&id) {
                                token.cancel();
                            }
                        }
                        let _ = reply.send(());
                    }
                    Some(MasterCommand::Shutdown { reply }) => {
                        stopping = true;
                        for token in cancels.values() {
                            token.cancel();
                        }
                        shutdown_reply = Some(reply);
                    }
                    None => break,
                }
            }
        }
        if active == 0 && join_set.is_empty() && (signal_rx.is_empty() || stopping) {
            for waiter in idle_waiters.drain(..) {
                let _ = waiter.send(());
            }
            if stopping {
                if let Some(reply) = shutdown_reply.take() {
                    let _ = reply.send(());
                }
                break;
            }
        }
    }
}

async fn spawn_link(
    deps: &MasterDeps,
    link_id: &LinkId,
    join_set: &mut JoinSet<LinkTaskResult>,
) -> Option<(LinkId, CancellationToken)> {
    let snapshot = deps.list.snapshot();
    let link = snapshot.links.get(link_id).cloned()?;
    let folder = snapshot
        .folder_for(link.package_id)
        .map(PathBuf::from)
        .unwrap_or_else(|| deps.default_folder.clone());
    let plugin = resolve_plugin(&deps.registry, &link);
    let account = pick_account(&deps.accounts, &link).await;
    let cancel = CancellationToken::new();
    let plugin_ctx = if plugin.is_some() {
        Some(Arc::new(
            PluginContext::new(
                link.plugin_id.clone(),
                PluginEnvironment::Download,
                deps.task_deps.http.clone(),
                deps.plugin_config.clone(),
                deps.task_deps.clock.clone(),
                deps.task_deps.temp_dir.clone(),
            )
            .with_cancel(cancel.clone()),
        ))
    } else {
        None
    };
    let resume_hint = deps
        .task_deps
        .store
        .as_ref()
        .and_then(|store| store.get_link_resume_ranges(*link_id).ok().flatten());
    let input = TaskInput {
        link: link.clone(),
        folder,
        plugin,
        plugin_ctx,
        account,
        resume_hint,
    };
    let task_deps = deps.task_deps.clone();
    let token = cancel.clone();
    join_set.spawn(async move { run_link_task(input, task_deps, token).await });
    Some((*link_id, cancel))
}

fn resolve_plugin(
    registry: &Option<Arc<PluginRegistry>>,
    link: &DownloadLink,
) -> Option<Arc<dyn HostPlugin>> {
    let registry = registry.as_ref()?;
    if let Some(plugin) = registry.host_plugin_by_id(&link.plugin_id) {
        return Some(plugin);
    }
    url::Url::parse(&link.url)
        .ok()
        .and_then(|url| registry.host_plugin_for(&url))
}

async fn pick_account(
    accounts: &Option<Arc<dyn rd_core::AccountProvider>>,
    link: &DownloadLink,
) -> Option<AccountHandle> {
    let provider = accounts.as_ref()?;
    let cache = provider.account_cache(&link.hoster, &link.plugin_id).await;
    let entry = cache
        .entries
        .into_iter()
        .find(|e| e.permission == AccountPermission::Ok)?;
    let mut handle = AccountHandle::new(
        entry.account_id,
        link.hoster.clone(),
        "",
        entry.account_type,
    );
    handle.multihost = false;
    handle.traffic_left = entry.traffic_left;
    Some(handle)
}

fn outcome_result(outcome: &TaskOutcome) -> (CandidateResult, Option<Duration>) {
    match outcome {
        TaskOutcome::Finished { .. } => (CandidateResult::Finished, None),
        TaskOutcome::Stopped { .. } => (CandidateResult::Stopped, None),
        TaskOutcome::Skipped { reason, .. } => match reason {
            SkipReason::NoAccount => (CandidateResult::AccountRequired, None),
            _ => (CandidateResult::Skipped, None),
        },
        TaskOutcome::Failed { result, wait, .. } => (*result, *wait),
    }
}

async fn handle_task_done(deps: &MasterDeps, result: LinkTaskResult) {
    let link_id = result.link.id;
    let range_update = match &result.ranges {
        Some(ranges) => RangeUpdate::Set(ranges.clone()),
        None => RangeUpdate::Clear,
    };
    if let Err(err) = deps
        .list
        .update_link(result.link.clone(), range_update)
        .await
    {
        tracing::warn!(error = %err, "failed to update link with task result");
    }
    let (candidate, wait) = outcome_result(&result.outcome);
    if matches!(result.outcome, TaskOutcome::Finished { .. }) {
        finalize_mirrors(deps, &result.link).await;
    }
    if let Err(err) = deps
        .watchdog
        .candidate_finished(link_id, candidate, wait)
        .await
    {
        tracing::warn!(error = %err, "candidate_finished failed");
    }
}

async fn finalize_mirrors(deps: &MasterDeps, primary: &DownloadLink) {
    let snapshot = deps.list.snapshot();
    let links: Vec<DownloadLink> = snapshot.ordered_links().into_iter().cloned().collect();
    for other in links {
        if other.id == primary.id || other.final_state.is_some() {
            continue;
        }
        if !is_mirror(primary, &other, &deps.mirror) {
            continue;
        }
        let mut mirror = other.clone();
        if !apply_mirror_finalization(primary, &mut mirror) {
            continue;
        }
        let _ = deps
            .list
            .update_link(mirror.clone(), RangeUpdate::Clear)
            .await;
        if let Some(store) = &deps.task_deps.store {
            if let Err(err) = store.upsert_link(&mirror) {
                tracing::warn!(error = %err, "mirror upsert_link failed");
            }
            if let Err(err) =
                store.update_link_progress(mirror.id, mirror.bytes_loaded, mirror.status, None)
            {
                tracing::warn!(error = %err, "mirror update_link_progress failed");
            }
        }
        let _ = deps.watchdog.deactivate(vec![mirror.id]).await;
        deps.task_deps.events.publish_simple(
            topics::DOWNLOADS_FINISHED,
            json!({
                "link_id": mirror.id.0,
                "package_id": mirror.package_id.0,
                "final_state": FinalLinkState::FinishedMirror.as_storage_str(),
                "hash_info": mirror.hash_info,
                "bytes_loaded": mirror.bytes_loaded,
                "archive_hint": serde_json::Value::Null,
                "ts_ms": deps.task_deps.clock.now_ms(),
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::compute_bytes_hash;
    use crate::list::NewLink;
    use crate::test_support::{pattern_bytes, FixtureServer};
    use rd_core::testkit::FixedClock;
    use rd_core::{HashInfo, HashKind, LinkStatus, SeqIdGen};
    use std::time::Duration;

    struct TempPaths {
        _home: rd_core::testkit::TempHome,
        store: Arc<Store>,
        folder: PathBuf,
    }

    fn temp_paths() -> TempPaths {
        let home = rd_core::testkit::TempHome::new().unwrap();
        let paths = rd_config::AppPaths::from_home(home.root());
        let store = Arc::new(Store::open(&paths).unwrap());
        let folder = home.path("dl");
        TempPaths {
            _home: home,
            store,
            folder,
        }
    }

    fn engine_deps(
        events: Arc<EventBus>,
        clock: SharedClock,
        store: Arc<Store>,
        folder: PathBuf,
        max_chunks: u32,
    ) -> EngineDeps {
        EngineDeps {
            store: Some(store),
            events: Some(events),
            clock: Some(clock),
            ids: Some(Arc::new(SeqIdGen::seeded(1000))),
            http: Some(Arc::new(HttpEngine::reqwest())),
            default_folder: Some(folder),
            limiter: Some(SpeedLimiter::new(0)),
            free_space: Some(Arc::new(|_: &std::path::Path| Some(u64::MAX))),
            exists_prompt: Some(Arc::new(SkipExistsPrompt)),
            max_chunks: Some(max_chunks),
            if_file_exists: Some(IfFileExistsAction::OverwriteFile),
            ..Default::default()
        }
    }

    fn link_req(url: &str, size: u64) -> NewLink {
        NewLink {
            url: url.to_string(),
            name: Some("file.bin".to_string()),
            plugin_id: Some(rd_core::PluginId::hoster("directhttp")),
            hoster: None,
            size: Some(size as i64),
            final_filename: None,
            priority: None,
            enabled: None,
        }
    }

    async fn wait_for_final(handle: &EngineHandle, timeout: Duration) -> ListSnapshot {
        let wait = async {
            loop {
                let snap = handle.snapshot();
                if snap
                    .links
                    .values()
                    .all(|l| l.final_state.is_some() || l.skip_reason.is_some())
                {
                    return snap;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .expect("download did not reach final state")
    }

    #[tokio::test]
    async fn engine_download_end_to_end_with_checksum() {
        let tp = temp_paths();
        let data = pattern_bytes(256 * 1024);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(256);
        let clock = FixedClock::shared(50_000);
        let deps = engine_deps(
            events.clone(),
            clock,
            tp.store.clone(),
            tp.folder.clone(),
            2,
        );
        let (engine, join) = DownloadEngine::spawn(deps);
        let added = engine
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "pkg".into(),
                    download_folder: Some(tp.folder.to_string_lossy().into_owned()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![link_req(&server.url("file.bin"), data.len() as u64)],
            })
            .await
            .unwrap();
        let id = added.link_ids[0];
        let mut link = engine.list_handle().get_link(id).await.unwrap().unwrap();
        let expected = compute_bytes_hash(&data, HashKind::Sha256).unwrap();
        link.hash_info = Some(HashInfo {
            kind: HashKind::Sha256,
            hex: expected.clone(),
            trustworthy: true,
            forced: false,
        });
        link.chunks = 2;
        engine
            .list_handle()
            .update_link(link, RangeUpdate::Keep)
            .await
            .unwrap();

        engine.start().await.unwrap();
        engine.wait_idle().await.unwrap();
        let snap = wait_for_final(&engine, Duration::from_secs(5)).await;
        let done = &snap.links[&id];
        assert_eq!(done.status, LinkStatus::FINISHED);
        assert_eq!(
            done.final_state,
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        assert_eq!(done.verified_size, Some(data.len() as i64));
        assert_eq!(done.bytes_loaded, data.len() as i64);
        assert!(done.finished_at.is_some());
        let final_path = tp.folder.join("file.bin");
        assert_eq!(std::fs::read(&final_path).unwrap(), data);
        assert!(!tp.folder.join("file.bin.part").exists());
        let stored = tp.store.get_link(id).unwrap().unwrap();
        assert_eq!(
            stored.final_state,
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        engine.shutdown().await.unwrap();
        let _ = join.join().await;
    }

    #[tokio::test]
    async fn engine_stop_then_new_engine_resumes_with_range_request() {
        let tp = temp_paths();
        let data = pattern_bytes(512 * 1024);
        let server =
            FixtureServer::with_throttle(data.clone(), false, 16 * 1024, Duration::from_millis(1));
        let events = EventBus::new(512);
        let clock = FixedClock::shared(60_000);
        let deps = engine_deps(
            events.clone(),
            clock.clone(),
            tp.store.clone(),
            tp.folder.clone(),
            2,
        );
        let (engine, join) = DownloadEngine::spawn(deps);
        let added = engine
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "pkg".into(),
                    download_folder: Some(tp.folder.to_string_lossy().into_owned()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![link_req(&server.url("file.bin"), data.len() as u64)],
            })
            .await
            .unwrap();
        let id = added.link_ids[0];
        let expected = compute_bytes_hash(&data, HashKind::Sha256).unwrap();
        let mut link = engine.list_handle().get_link(id).await.unwrap().unwrap();
        link.hash_info = Some(HashInfo {
            kind: HashKind::Sha256,
            hex: expected.clone(),
            trustworthy: true,
            forced: false,
        });
        link.chunks = 2;
        engine
            .list_handle()
            .update_link(link, RangeUpdate::Keep)
            .await
            .unwrap();

        let mut sub = events.subscribe();
        engine.start().await.unwrap();
        let loaded = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ev = sub.recv().await.unwrap();
                if ev.topic == topics::DOWNLOADS_PROGRESS
                    && ev.payload["bytes_loaded"].as_i64().unwrap_or(0) > 0
                {
                    return ev.payload["bytes_loaded"].as_i64().unwrap() as u64;
                }
            }
        })
        .await
        .expect("progress event");
        engine.stop().await.unwrap();
        engine.wait_idle().await.unwrap();
        let snap = engine.snapshot();
        let stopped_link = snap.links[&id].clone();
        assert_eq!(stopped_link.final_state, None);
        assert_eq!(stopped_link.skip_reason, None);
        assert!(
            stopped_link.bytes_loaded > 0,
            "partial progress persisted (loaded={loaded})"
        );
        let loaded_after = stopped_link.bytes_loaded as u64;
        assert!(loaded_after >= loaded);
        assert!(tp.folder.join("file.bin.part").exists());
        engine.shutdown().await.unwrap();
        let _ = join.join().await;

        // restart with a new engine instance against the same store/home
        let first_phase_requests = server.requests().len();
        assert!(first_phase_requests >= 1);
        let bytes_before = server.bytes_sent();
        server.clear_requests();
        let events2 = EventBus::new(256);
        let clock2 = FixedClock::shared(60_000);
        let deps2 = engine_deps(events2, clock2, tp.store.clone(), tp.folder.clone(), 2);
        let (engine2, join2) = DownloadEngine::spawn(deps2);
        engine2.start().await.unwrap();
        engine2.wait_idle().await.unwrap();
        let snap2 = wait_for_final(&engine2, Duration::from_secs(5)).await;
        let done = &snap2.links[&id];
        assert_eq!(
            done.final_state,
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        assert_eq!(std::fs::read(tp.folder.join("file.bin")).unwrap(), data);
        let requests = server.requests();
        assert!(!requests.is_empty(), "resume must issue range requests");
        let first_range = requests[0]
            .range_start()
            .expect("resume request must carry a Range header");
        assert_eq!(
            first_range, loaded_after,
            "Range must start at loaded offset {loaded_after}"
        );
        // no previously written bytes re-downloaded (< 1 chunk replay)
        let chunk_size = (data.len() as u64).div_ceil(2);
        let phase2_bytes = server.bytes_sent() - bytes_before;
        let remaining = data.len() as u64 - loaded_after;
        assert!(
            phase2_bytes <= remaining + chunk_size,
            "phase2 served {phase2_bytes} bytes, remaining {remaining}, chunk {chunk_size}"
        );
        engine2.shutdown().await.unwrap();
        let _ = join2.join().await;
    }

    #[tokio::test]
    async fn engine_start_and_finish_single_link() {
        let tp = temp_paths();
        let data = pattern_bytes(64 * 1024);
        let server = FixtureServer::start(data, false);
        let events = EventBus::new(256);
        let clock = FixedClock::shared(1_000);
        let mut deps = engine_deps(events, clock, tp.store.clone(), tp.folder.clone(), 1);
        deps.max_concurrent_normal = Some(1);
        deps.max_per_host = Some(1);
        let (engine, join) = DownloadEngine::spawn(deps);
        let added = engine
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "pkg".into(),
                    download_folder: Some(tp.folder.to_string_lossy().into_owned()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![link_req(&server.url("file.bin"), 64 * 1024)],
            })
            .await
            .unwrap();
        let id = added.link_ids[0];
        engine.start().await.unwrap();
        engine.wait_idle().await.unwrap();
        let snap = engine.snapshot();
        assert_eq!(snap.links[&id].final_state, Some(FinalLinkState::Finished));
        engine.shutdown().await.unwrap();
        let _ = join.join().await;
    }

    #[tokio::test]
    async fn engine_cancel_link_aborts_without_requeue_and_start_resumes() {
        let tp = temp_paths();
        let data = pattern_bytes(512 * 1024);
        let server =
            FixtureServer::with_throttle(data.clone(), false, 16 * 1024, Duration::from_millis(1));
        let events = EventBus::new(512);
        let clock = FixedClock::shared(70_000);
        let deps = engine_deps(
            events.clone(),
            clock,
            tp.store.clone(),
            tp.folder.clone(),
            1,
        );
        let (engine, join) = DownloadEngine::spawn(deps);
        let added = engine
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "pkg".into(),
                    download_folder: Some(tp.folder.to_string_lossy().into_owned()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![link_req(&server.url("file.bin"), data.len() as u64)],
            })
            .await
            .unwrap();
        let id = added.link_ids[0];
        let mut sub = events.subscribe();
        engine.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ev = sub.recv().await.unwrap();
                if ev.topic == topics::DOWNLOADS_PROGRESS
                    && ev.payload["bytes_loaded"].as_i64().unwrap_or(0) > 0
                {
                    return;
                }
            }
        })
        .await
        .expect("progress event");

        engine.cancel_links(vec![id]).await.unwrap();
        let wait = async {
            loop {
                let snap = engine.snapshot();
                let link = &snap.links[&id];
                if engine.watchdog_snapshot().active.is_empty()
                    && link.status == LinkStatus::empty()
                    && link.final_state.is_none()
                {
                    return link.bytes_loaded;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let loaded = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("link task should detach after cancel");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let snap = engine.snapshot();
        assert!(engine.watchdog_snapshot().active.is_empty(), "no requeue");
        assert_eq!(snap.links[&id].bytes_loaded, loaded, "no new progress");
        assert_eq!(snap.links[&id].final_state, None);

        engine.start().await.unwrap();
        engine.wait_idle().await.unwrap();
        let snap = wait_for_final(&engine, Duration::from_secs(5)).await;
        assert_eq!(snap.links[&id].final_state, Some(FinalLinkState::Finished));
        engine.shutdown().await.unwrap();
        let _ = join.join().await;
    }
}
