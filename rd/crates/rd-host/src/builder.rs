//! Composition root: `RuntimeBuilder` assembles every service for `rd-daemon` and `rd-gpui`
//! (docs/rust-gpui/03 §2, §6.3, §6.8; 17 §7).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rd_accounts::{AccountHandle, AccountManager, InMemoryAccountRepository, ManagerDeps};
use rd_api::config::Cnl2Config;
use rd_api::{ApiBackend, ApiConfig, Cnl2Server, OriginConfirmer, RemoteApi, StaticConfirmer};
use rd_automation::PackagizerHandle;
use rd_config::general;
use rd_config::{AppPaths, ChangeOutcome, ConfigError, ConfigService, ConfigSnapshot};
use rd_core::domain::LinkCollectingJob;
use rd_core::{
    AccountProvider, Availability, EventBus, IdGen, JobId, LinkFilterHook, LinkId, LinkOrigin,
    PackageId, PackagizerHook, Priority, ServiceError, SharedClock, SystemClock, TimeIdGen,
};
use rd_crawler::{
    AutoAction, ConfirmBatch, LinkGrabberHandle, LinkGrabberService, LinkGrabberSnapshot,
};
use rd_engine::{
    AddLinks, DownloadEngine, EngineDeps, EngineHandle, EngineJoin, ListSnapshot, NewLink,
    NewPackage, WatchdogSnapshot,
};
use rd_http::{HttpClient, HttpEngine};
use rd_plugin_api::{
    LoadedPlugin, MemoryPluginConfigStore, PluginConfigStore, PluginRegistry, PluginRuntime,
};
use rd_reconnect::ReconnectService;
use rd_security::KeyStore;
use rd_store::Store;
use serde_json::{json, Value};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::account_checker::AccountCheckerAdapter;
use crate::api::HostBackend;

/// Application home passphrase env var for the local key store.
pub const KEY_PASSPHRASE_ENV: &str = "RD_KEY_PASSPHRASE";

/// Returns the keystore passphrase from `RD_KEY_PASSPHRASE`, or a per-home random
/// passphrase persisted at `<home>/key.pass` (0600). Never falls back to a literal.
fn resolve_key_passphrase(home: &std::path::Path) -> Result<String, HostError> {
    if let Ok(value) = std::env::var(KEY_PASSPHRASE_ENV) {
        if !value.is_empty() {
            return Ok(value);
        }
    }
    let path = home.join("key.pass");
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.len() < 32 {
                return Err(HostError::Internal(format!(
                    "key passphrase file {} is invalid (too short)",
                    path.display()
                )));
            }
            Ok(trimmed.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let bytes: [u8; 32] = rand::random();
            let pass: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            rd_store::atomic_write(&path, pass.as_bytes())?;
            Ok(pass)
        }
        Err(e) => Err(HostError::Internal(format!(
            "cannot read key passphrase file {}: {e}",
            path.display()
        ))),
    }
}

/// Host composition failure.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("store error: {0}")]
    Store(#[from] rd_store::StoreError),
    #[error("security error: {0}")]
    Security(#[from] rd_security::SecurityError),
    #[error("automation error: {0}")]
    Automation(String),
    #[error("crawler error: {0}")]
    Crawler(#[from] rd_crawler::CrawlerError),
    #[error("engine error: {0}")]
    Engine(#[from] ServiceError),
    #[error("accounts error: {0}")]
    Accounts(#[from] rd_accounts::AccountsError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Unclassified internal failure.
    #[error("{0}")]
    Internal(String),
}

/// Download-list cleanup targets (doc 16 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadCleanup {
    /// Links with a finished final state.
    Finished,
    /// Links with a failed final state.
    Failed,
    Disabled,
}

/// Linkgrabber cleanup targets (doc 16 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrabberCleanup {
    /// Disabled and offline links.
    All,
    Disabled,
    /// Duplicate links; the crawler drops duplicates on add, so this is a no-op.
    Dupes,
    Offline,
    /// Links of incomplete archives (not exposed by the current crawler snapshot).
    IncompleteArchives,
}

fn validate_name(name: &str) -> Result<String, HostError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(HostError::Engine(ServiceError::InvalidInput(
            "name must not be empty".to_string(),
        )));
    }
    if trimmed.contains(['/', '\\', '\0']) {
        return Err(HostError::Engine(ServiceError::InvalidInput(
            "name must not contain path separators".to_string(),
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_folder(folder: &str) -> Result<String, HostError> {
    let trimmed = folder.trim();
    if trimmed.is_empty() {
        return Err(HostError::Engine(ServiceError::InvalidInput(
            "download folder must not be empty".to_string(),
        )));
    }
    Ok(trimmed.to_string())
}

fn read_subdirectories(path: &str) -> Result<Vec<String>, HostError> {
    if path.chars().any(|c| c == '\0' || c.is_control()) || path.trim().is_empty() {
        return Err(HostError::Engine(ServiceError::InvalidInput(
            "folder path is empty or contains control characters".to_string(),
        )));
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path.trim())? {
        let entry = entry?;
        if entry.path().is_dir() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn normalize_comment(comment: Option<String>) -> Option<String> {
    comment
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// Boolean startup gates exposed as watch channels (docs 17 §7.2).
#[derive(Debug, Clone)]
pub struct GateState {
    pub home_ready: bool,
    pub config_loaded: bool,
    pub runtime_started: bool,
    pub db_migrated: bool,
    pub plugins_loaded: bool,
    pub api_ready: bool,
}

/// Startup gate receivers.
#[derive(Clone)]
pub struct Gates {
    home_ready: watch::Receiver<bool>,
    config_loaded: watch::Receiver<bool>,
    runtime_started: watch::Receiver<bool>,
    db_migrated: watch::Receiver<bool>,
    plugins_loaded: watch::Receiver<bool>,
    api_ready: watch::Receiver<bool>,
}

impl Gates {
    #[must_use]
    pub fn home_ready(&self) -> watch::Receiver<bool> {
        self.home_ready.clone()
    }
    #[must_use]
    pub fn config_loaded(&self) -> watch::Receiver<bool> {
        self.config_loaded.clone()
    }
    #[must_use]
    pub fn runtime_started(&self) -> watch::Receiver<bool> {
        self.runtime_started.clone()
    }
    #[must_use]
    pub fn db_migrated(&self) -> watch::Receiver<bool> {
        self.db_migrated.clone()
    }
    #[must_use]
    pub fn plugins_loaded(&self) -> watch::Receiver<bool> {
        self.plugins_loaded.clone()
    }
    #[must_use]
    pub fn api_ready(&self) -> watch::Receiver<bool> {
        self.api_ready.clone()
    }
    #[must_use]
    pub fn state(&self) -> GateState {
        GateState {
            home_ready: *self.home_ready.borrow(),
            config_loaded: *self.config_loaded.borrow(),
            runtime_started: *self.runtime_started.borrow(),
            db_migrated: *self.db_migrated.borrow(),
            plugins_loaded: *self.plugins_loaded.borrow(),
            api_ready: *self.api_ready.borrow(),
        }
    }
    /// True once every gate except `api_ready` is open.
    #[must_use]
    pub fn runtime_ready(&self) -> bool {
        *self.home_ready.borrow()
            && *self.config_loaded.borrow()
            && *self.runtime_started.borrow()
            && *self.db_migrated.borrow()
            && *self.plugins_loaded.borrow()
    }
}

struct GateSenders {
    home_ready: watch::Sender<bool>,
    config_loaded: watch::Sender<bool>,
    runtime_started: watch::Sender<bool>,
    db_migrated: watch::Sender<bool>,
    plugins_loaded: watch::Sender<bool>,
    api_ready: watch::Sender<bool>,
}

impl GateSenders {
    fn new() -> (Self, Gates) {
        let (home_tx, home_rx) = watch::channel(false);
        let (config_tx, config_rx) = watch::channel(false);
        let (runtime_tx, runtime_rx) = watch::channel(false);
        let (db_tx, db_rx) = watch::channel(false);
        let (plugins_tx, plugins_rx) = watch::channel(false);
        let (api_tx, api_rx) = watch::channel(false);
        (
            Self {
                home_ready: home_tx,
                config_loaded: config_tx,
                runtime_started: runtime_tx,
                db_migrated: db_tx,
                plugins_loaded: plugins_tx,
                api_ready: api_tx,
            },
            Gates {
                home_ready: home_rx,
                config_loaded: config_rx,
                runtime_started: runtime_rx,
                db_migrated: db_rx,
                plugins_loaded: plugins_rx,
                api_ready: api_rx,
            },
        )
    }
}

fn set_gate(sender: &watch::Sender<bool>) {
    let _ = sender.send(true);
}

/// Read-only snapshot streamed to the UI.
#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub downloads: ListSnapshot,
    pub linkgrabber: Arc<LinkGrabberSnapshot>,
    pub accounts: rd_accounts::AccountsSnapshot,
    pub config: Arc<ConfigSnapshot>,
    pub watchdog: WatchdogSnapshot,
    pub crate_versions: Value,
    pub gates: GateState,
}

/// Result of a graceful shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// True when every step completed inside the budget.
    pub clean: bool,
    /// True when config flush succeeded.
    pub config_flushed: bool,
    /// True when `clean_shutdown` was recorded.
    pub clean_db: bool,
    /// Elapsed milliseconds.
    pub elapsed_ms: u64,
    /// Non-fatal errors collected during shutdown.
    pub errors: Vec<String>,
}

/// Resolves application paths from an explicit home, `RD_HOME`, or platform defaults.
pub fn resolve_home(explicit: Option<&Path>) -> Result<AppPaths, HostError> {
    Ok(AppPaths::resolve(explicit)?)
}

/// Product/host crate versions.
#[must_use]
pub fn crate_versions() -> Value {
    let mut value = rd_core::crate_versions();
    if let Some(map) = value.as_object_mut() {
        map.insert("host".to_string(), json!(env!("CARGO_PKG_VERSION")));
    }
    value
}

/// Summary of the active general configuration for startup logging.
#[must_use]
pub fn config_summary(cfg: &ConfigService) -> Value {
    json!({
        "MaxSimultaneDownloads": cfg.get_key(&general::MAX_SIMULTANE_DOWNLOADS),
        "MaxForcedDownloads": cfg.get_key(&general::MAX_FORCED_DOWNLOADS),
        "MaxSimultaneDownloadsPerHost": cfg.get_key(&general::MAX_SIMULTANE_DOWNLOADS_PER_HOST),
        "MaxChunksPerFile": cfg.get_key(&general::MAX_CHUNKS_PER_FILE),
        "MaxPluginRetries": cfg.get_key(&general::MAX_PLUGIN_RETRIES),
        "DownloadSpeedLimit": cfg.get_key(&general::DOWNLOAD_SPEED_LIMIT),
        "ForcedFreeSpaceOnDisk": cfg.get_key(&general::FORCED_FREE_SPACE_ON_DISK),
        "LinkCheckThreads": cfg.get_key(&general::LINK_CHECK_THREADS),
        "CrawlerThreads": cfg.get_key(&general::CRAWLER_THREADS),
        "DefaultDownloadFolder": cfg.get_key(&general::DEFAULT_DOWNLOAD_FOLDER),
        "IfFileExistsAction": cfg.get_key(&general::IF_FILE_EXISTS_ACTION),
        "RemoteAPIEnabled": cfg.get_key(&rd_config::keys::api::REMOTE_API_ENABLED),
        "RemoteAPIPort": cfg.get_key(&rd_config::keys::api::REMOTE_API_PORT),
    })
}

/// Builder for [`Host`].
pub struct RuntimeBuilder {
    home: Option<PathBuf>,
    http: Option<Arc<dyn HttpClient>>,
    clock: Option<SharedClock>,
    ids: Option<Arc<dyn IdGen>>,
    bus: Option<Arc<EventBus>>,
}

impl Default for RuntimeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            home: None,
            http: None,
            clock: None,
            ids: None,
            bus: None,
        }
    }

    /// Explicit home directory (overrides `RD_HOME`).
    #[must_use]
    pub fn home(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Inject an HTTP client (tests use the fixture engine).
    #[must_use]
    pub fn with_http(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http = Some(http);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: SharedClock) -> Self {
        self.clock = Some(clock);
        self
    }

    #[must_use]
    pub fn with_ids(mut self, ids: Arc<dyn IdGen>) -> Self {
        self.ids = Some(ids);
        self
    }

    #[must_use]
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.bus = Some(bus);
        self
    }

    /// Assembles the runtime and starts every service.
    pub async fn build(self) -> Result<Host, HostError> {
        Host::start_with(self).await
    }

    /// Alias for [`RuntimeBuilder::build`].
    pub async fn start(self) -> Result<Host, HostError> {
        self.build().await
    }
}

/// A cheap cloneable handle to a running host.
#[derive(Clone)]
pub struct HostHandle {
    inner: Arc<HostInner>,
}

impl HostHandle {
    /// Add raw text (URLs or local files) to the linkgrabber.
    pub async fn add_links_text(
        &self,
        text: impl Into<String>,
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        self.inner.add_links_text(text, origin).await
    }

    /// Add local files (containers or local links) as `file://` inputs.
    pub async fn add_files(
        &self,
        paths: &[PathBuf],
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        self.inner.add_files(paths, origin).await
    }

    pub async fn confirm_crawl(&self, ids: Vec<LinkId>) -> Result<Vec<LinkId>, HostError> {
        self.inner.confirm_crawl(ids).await
    }

    /// Remove download links (cancelling active tasks).
    pub async fn remove_links(&self, ids: Vec<LinkId>) -> Result<(), HostError> {
        self.inner.engine.remove_links(ids).await?;
        Ok(())
    }

    pub async fn remove_packages(&self, ids: Vec<PackageId>) -> Result<(), HostError> {
        self.inner.engine.remove_packages(ids).await?;
        Ok(())
    }

    /// Remove download links/packages, optionally trashing finished files first.
    pub async fn delete_downloads(
        &self,
        links: Vec<LinkId>,
        packages: Vec<PackageId>,
        delete_files: bool,
    ) -> Result<(), HostError> {
        self.inner
            .delete_downloads(links, packages, delete_files)
            .await
    }

    /// Abort active downloads for the given links without stopping the engine.
    pub async fn cancel_links(&self, links: Vec<LinkId>) -> Result<(), HostError> {
        self.inner.engine.cancel_links(links).await?;
        Ok(())
    }

    pub async fn set_links_enabled(
        &self,
        ids: Vec<LinkId>,
        enabled: bool,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .set_enabled(Vec::new(), ids, enabled)
            .await?;
        Ok(())
    }

    pub async fn set_packages_enabled(
        &self,
        ids: Vec<PackageId>,
        enabled: bool,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .set_enabled(ids, Vec::new(), enabled)
            .await?;
        Ok(())
    }

    pub async fn set_links_priority(
        &self,
        ids: Vec<LinkId>,
        priority: Priority,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .set_priority(Vec::new(), ids, priority)
            .await?;
        Ok(())
    }

    pub async fn set_link_priority(&self, id: LinkId, priority: Priority) -> Result<(), HostError> {
        self.set_links_priority(vec![id], priority).await
    }

    pub async fn set_package_priority(
        &self,
        id: PackageId,
        priority: Priority,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .set_priority(vec![id], Vec::new(), priority)
            .await?;
        Ok(())
    }

    /// Rename a link; when no final file exists the forced filename follows.
    pub async fn rename_link(&self, id: LinkId, name: String) -> Result<(), HostError> {
        let name = validate_name(&name)?;
        self.inner
            .engine
            .list_handle()
            .rename_link(id, name)
            .await?;
        Ok(())
    }

    pub async fn rename_package(&self, id: PackageId, name: String) -> Result<(), HostError> {
        let name = validate_name(&name)?;
        self.inner
            .engine
            .list_handle()
            .rename_package(id, name)
            .await?;
        Ok(())
    }

    pub async fn set_package_folder(&self, id: PackageId, folder: String) -> Result<(), HostError> {
        let folder = validate_folder(&folder)?;
        self.inner.engine.set_folder(id, folder).await?;
        Ok(())
    }

    pub async fn set_link_comment(
        &self,
        id: LinkId,
        comment: Option<String>,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .list_handle()
            .set_link_comment(id, normalize_comment(comment))
            .await?;
        Ok(())
    }

    pub async fn set_package_comment(
        &self,
        id: PackageId,
        comment: Option<String>,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .list_handle()
            .set_package_comment(id, normalize_comment(comment))
            .await?;
        Ok(())
    }

    /// Set a link chunk count, clamped to 0..=20.
    pub async fn set_link_chunks(&self, id: LinkId, chunks: u32) -> Result<(), HostError> {
        self.inner
            .engine
            .list_handle()
            .set_link_chunks(id, chunks.min(20))
            .await?;
        Ok(())
    }

    /// Move links into an existing package, keeping ids and progress.
    pub async fn move_links_to_package(
        &self,
        links: Vec<LinkId>,
        package_id: PackageId,
    ) -> Result<(), HostError> {
        self.inner
            .engine
            .list_handle()
            .move_links(links, package_id)
            .await?;
        Ok(())
    }

    /// Move links into a new package and return its id.
    pub async fn move_links_to_new_package(
        &self,
        links: Vec<LinkId>,
        name: String,
    ) -> Result<PackageId, HostError> {
        let name = validate_name(&name)?;
        let package_id = self
            .inner
            .engine
            .add_package(NewPackage {
                name,
                download_folder: None,
                priority: None,
                enabled: None,
            })
            .await?;
        self.inner
            .engine
            .list_handle()
            .move_links(links, package_id)
            .await?;
        Ok(package_id)
    }

    /// Remove finished, failed or disabled download links and packages left empty.
    pub async fn cleanup_links(&self, cleanup: DownloadCleanup) -> Result<usize, HostError> {
        let snapshot = self.inner.engine.snapshot();
        let matched: Vec<LinkId> = snapshot
            .links
            .values()
            .filter(|link| match cleanup {
                DownloadCleanup::Finished => {
                    link.final_state.is_some_and(|state| state.is_finished())
                }
                DownloadCleanup::Failed => link.final_state.is_some_and(|state| state.is_failed()),
                DownloadCleanup::Disabled => !link.enabled,
            })
            .map(|link| link.id)
            .collect();
        if matched.is_empty() {
            return Ok(0);
        }
        let affected: BTreeSet<PackageId> = matched
            .iter()
            .filter_map(|id| snapshot.links.get(id))
            .map(|link| link.package_id)
            .collect();
        let count = matched.len();
        self.inner.engine.remove_links(matched).await?;
        let after = self.inner.engine.snapshot();
        let empty: Vec<PackageId> = affected
            .into_iter()
            .filter(|id| after.package(*id).is_some() && after.links_in_package(*id).is_empty())
            .collect();
        if !empty.is_empty() {
            self.inner.engine.remove_packages(empty).await?;
        }
        Ok(count)
    }

    /// Force a link through forced download slots.
    pub async fn force_link(&self, id: LinkId) -> Result<(), HostError> {
        self.inner.engine.force(vec![id]).await?;
        Ok(())
    }

    pub async fn set_stop_mark(&self, link: Option<LinkId>) -> Result<(), HostError> {
        self.inner.engine.set_stop_mark(link).await?;
        Ok(())
    }

    pub async fn linkgrabber_remove_links(&self, ids: Vec<LinkId>) -> Result<(), HostError> {
        self.inner.crawler.remove_links(ids).await?;
        Ok(())
    }

    pub async fn linkgrabber_remove_package(&self, id: PackageId) -> Result<(), HostError> {
        self.inner.crawler.remove_package(id).await?;
        Ok(())
    }

    pub async fn linkgrabber_set_enabled(
        &self,
        links: Vec<LinkId>,
        packages: Vec<PackageId>,
        enabled: bool,
    ) -> Result<(), HostError> {
        self.inner
            .crawler
            .set_enabled(links, packages, enabled)
            .await?;
        Ok(())
    }

    pub async fn linkgrabber_set_priority(
        &self,
        links: Vec<LinkId>,
        packages: Vec<PackageId>,
        priority: Priority,
    ) -> Result<(), HostError> {
        self.inner
            .crawler
            .set_priority(links, packages, priority)
            .await?;
        Ok(())
    }

    /// Clear the linkgrabber list and cancel running jobs.
    pub async fn clear_linkgrabber(&self) -> Result<(), HostError> {
        self.inner.crawler.clear().await?;
        Ok(())
    }

    /// Remove linkgrabber links matching a cleanup mode and packages left empty.
    pub async fn cleanup_linkgrabber(&self, cleanup: GrabberCleanup) -> Result<usize, HostError> {
        match cleanup {
            GrabberCleanup::IncompleteArchives => {
                return Err(HostError::Engine(ServiceError::InvalidInput(
                    "incomplete archive cleanup is not exposed by rd-host".to_string(),
                )));
            }
            GrabberCleanup::Dupes => return Ok(0),
            _ => {}
        }
        let snapshot = self.inner.crawler.query().await?;
        let matched: Vec<LinkId> = snapshot
            .links
            .iter()
            .filter(|link| {
                let disabled = !link.enabled
                    || link
                        .package_id
                        .and_then(|pid| snapshot.package(pid))
                        .is_some_and(|pkg| !pkg.enabled);
                let offline = link.availability == Availability::Offline;
                match cleanup {
                    GrabberCleanup::All => disabled || offline,
                    GrabberCleanup::Disabled => disabled,
                    GrabberCleanup::Offline => offline,
                    GrabberCleanup::Dupes | GrabberCleanup::IncompleteArchives => false,
                }
            })
            .map(|link| link.id)
            .collect();
        if matched.is_empty() {
            return Ok(0);
        }
        let affected: BTreeSet<PackageId> = matched
            .iter()
            .filter_map(|id| snapshot.link(*id))
            .filter_map(|link| link.package_id)
            .collect();
        let count = matched.len();
        self.inner.crawler.remove_links(matched).await?;
        let after = self.inner.crawler.query().await?;
        for package_id in affected {
            if after.package(package_id).is_some()
                && !after
                    .links
                    .iter()
                    .any(|link| link.package_id == Some(package_id))
            {
                self.inner.crawler.remove_package(package_id).await?;
            }
        }
        Ok(count)
    }

    pub async fn start_downloads(&self) -> Result<(), HostError> {
        self.inner.start_downloads().await
    }

    pub async fn pause_downloads(&self) -> Result<(), HostError> {
        self.inner.pause_downloads().await
    }

    pub async fn stop_downloads(&self) -> Result<(), HostError> {
        self.inner.stop_downloads().await
    }

    #[must_use]
    pub fn config_get(&self, namespace: &str, key: &str) -> Option<Value> {
        self.inner.config.get(namespace, key)
    }

    pub fn config_set(
        &self,
        namespace: &str,
        key: &str,
        value: Value,
    ) -> Result<ChangeOutcome, ConfigError> {
        self.inner.config.set(namespace, key, value)
    }

    /// Flush config, crawler and download lists now.
    pub async fn flush(&self) -> Result<(), HostError> {
        self.inner.flush().await
    }

    #[must_use]
    pub fn snapshot(&self) -> HostSnapshot {
        self.inner.snapshot()
    }

    /// Snapshot stream for the UI bridge.
    #[must_use]
    pub fn subscribe_snapshot(&self) -> watch::Receiver<HostSnapshot> {
        self.inner.snapshot_tx.subscribe()
    }

    #[must_use]
    pub fn gates(&self) -> &Gates {
        &self.inner.gates
    }

    /// True while a shutdown has been requested (`api.shutdown` or host shutdown).
    #[must_use]
    pub fn shutdown_requested(&self) -> CancellationToken {
        self.inner.shutdown_token.clone()
    }

    #[must_use]
    pub fn paths(&self) -> &AppPaths {
        &self.inner.paths
    }

    /// Download engine handle for advanced actions (force, list handles).
    #[must_use]
    pub fn engine_handle(&self) -> EngineHandle {
        self.inner.engine.clone()
    }
}

/// Running RDownloader host: owns every service handle and the shutdown coordinator.
pub struct Host {
    inner: Arc<HostInner>,
}

impl Host {
    async fn start_with(builder: RuntimeBuilder) -> Result<Self, HostError> {
        let RuntimeBuilder {
            home,
            http,
            clock,
            ids,
            bus,
        } = builder;

        let paths = AppPaths::resolve(home.as_deref())?;
        paths.ensure_dirs()?;
        let (gates_tx, gates) = GateSenders::new();
        set_gate(&gates_tx.home_ready);

        let config = Arc::new(ConfigService::open(paths.clone())?);
        set_gate(&gates_tx.config_loaded);

        let events = bus.unwrap_or_else(EventBus::shared_default);
        let clock: SharedClock = clock.unwrap_or_else(|| Arc::new(SystemClock));
        let ids: Arc<dyn IdGen> = ids.unwrap_or_else(|| Arc::new(TimeIdGen::new(clock.clone(), 0)));
        set_gate(&gates_tx.runtime_started);

        let passphrase = resolve_key_passphrase(paths.home())?;
        let key = KeyStore::open_or_create(paths.home(), &passphrase)?;
        let store = Arc::new(Store::open_with_key(&paths, key)?);
        set_gate(&gates_tx.db_migrated);

        let mut registry = rd_plugins::try_registry()
            .map_err(|e| HostError::Internal(format!("builtin plugin registry failed: {e}")))?;
        let (declared, errors) = rd_plugin_decl::load_plugins_dir(&paths.plugins_dir());
        for err in &errors {
            tracing::warn!(
                plugin = ?err.plugin_id,
                dir = %err.dir.display(),
                reason = %err.message,
                "declarative plugin quarantined"
            );
        }
        for item in &declared {
            let Some(runtime) = item.runtime() else {
                continue;
            };
            let manifest = item.descriptor().manifest.clone();
            let loaded = match runtime {
                PluginRuntime::Host(plugin) => LoadedPlugin::host(manifest, plugin),
                PluginRuntime::Decrypter(plugin) => LoadedPlugin::decrypter(manifest, plugin),
                PluginRuntime::Container(plugin) => LoadedPlugin::container(manifest, plugin),
            };
            match loaded {
                Ok(plugin) => match registry.register(plugin) {
                    Ok(next) => registry = next,
                    Err(err) => {
                        tracing::warn!(%err, "plugin registry register rejected plugin");
                        registry = rd_plugins::try_registry().unwrap_or_default();
                    }
                },
                Err(err) => tracing::warn!(%err, "declarative plugin rejected"),
            }
        }
        #[cfg(feature = "plugin-wasm")]
        {
            let installed = rd_plugin_wasm::list_installed(&paths.plugins_dir());
            tracing::info!(count = installed.len(), "wasm plugins listed");
        }
        let registry = Arc::new(registry);
        let http: Arc<dyn HttpClient> = http.unwrap_or_else(|| Arc::new(HttpEngine::reqwest()));

        let configured_folder = config.get_key(&general::DEFAULT_DOWNLOAD_FOLDER);
        let default_folder = if configured_folder.trim().is_empty() {
            paths.default_download_dir().to_string_lossy().into_owned()
        } else {
            configured_folder
        };

        let packagizer = Arc::new(
            PackagizerHandle::open_with_default_folder(store.clone(), default_folder.clone())
                .map_err(|e| HostError::Automation(e.to_string()))?
                .with_config(config.clone()),
        );
        let packagizer_hook: Arc<dyn PackagizerHook> = packagizer.clone();
        let filter_hook: Arc<dyn LinkFilterHook> = packagizer.clone();

        let auto_action_slot: Arc<OnceLock<Weak<HostInner>>> = Arc::new(OnceLock::new());
        let crawler_deps = rd_crawler::LinkGrabberDeps::new(
            registry.clone(),
            http.clone(),
            events.clone(),
            clock.clone(),
            ids.clone(),
        )
        .with_config_service(Arc::clone(&config))
        .with_store(store.clone() as Arc<dyn rd_crawler::CrawledStore>)
        .with_packagizer(packagizer_hook)
        .with_link_filter(filter_hook)
        .with_auto_action(Arc::new(HostAutoAction {
            slot: Arc::clone(&auto_action_slot),
        }));
        let (crawler, crawler_task) = LinkGrabberService::spawn(crawler_deps);

        let accounts_repo = Arc::new(InMemoryAccountRepository::new());
        let plugin_config: Arc<dyn PluginConfigStore> = Arc::new(MemoryPluginConfigStore::new());
        let checker = Arc::new(AccountCheckerAdapter::new(
            registry.clone(),
            http.clone(),
            clock.clone(),
            store.key_store(),
            plugin_config,
            paths.tmp_dir(),
        ));
        let accounts = AccountManager::spawn(
            ManagerDeps::new(clock.clone(), events.clone(), accounts_repo)
                .with_ids(ids.clone())
                .with_checker(checker),
        );
        let accounts_provider: Arc<dyn AccountProvider> = Arc::new(accounts.clone());

        let engine_deps = EngineDeps {
            paths: Some(paths.clone()),
            store: Some(store.clone()),
            config: Some(config.clone()),
            events: Some(events.clone()),
            clock: Some(clock.clone()),
            ids: Some(ids.clone()),
            http: Some(http.clone()),
            registry: Some(registry.clone()),
            accounts: Some(accounts_provider),
            temp_dir: Some(paths.tmp_dir()),
            default_folder: Some(PathBuf::from(&default_folder)),
            ..Default::default()
        };
        let (engine, engine_join) = DownloadEngine::spawn(engine_deps);

        let reconnect = Mutex::new(
            ReconnectService::new(clock.clone(), rd_reconnect::ReconnectSettings::default())
                .with_event_bus(events.clone()),
        );

        set_gate(&gates_tx.plugins_loaded);

        let versions = crate_versions();
        let initial = HostSnapshot {
            downloads: engine.snapshot(),
            linkgrabber: crawler.snapshot(),
            accounts: accounts.snapshot(),
            config: config.snapshot(),
            watchdog: engine.watchdog_snapshot(),
            crate_versions: versions.clone(),
            gates: gates.state(),
        };
        let (snapshot_tx, _) = watch::channel(initial);

        let inner = Arc::new(HostInner {
            paths: paths.clone(),
            config: config.clone(),
            store: store.clone(),
            clock,
            ids,
            registry: registry.clone(),
            crawler: crawler.clone(),
            engine: engine.clone(),
            accounts: accounts.clone(),
            reconnect,
            gates: gates.clone(),
            snapshot_tx,
            shutdown_token: CancellationToken::new(),
            api_tasks: Mutex::new(Vec::new()),
            engine_join: Mutex::new(Some(engine_join)),
            crawler_task: Mutex::new(Some(crawler_task)),
            shutdown_lock: AsyncMutex::new(None),
            crate_versions: versions,
        });
        let _ = auto_action_slot.set(Arc::downgrade(&inner));

        spawn_snapshot_task(&inner);
        start_api_servers(&inner, &config).await;
        set_gate(&gates_tx.api_ready);

        Ok(Self { inner })
    }

    /// Cloneable handle for UI, API and forwarded CLI actions.
    #[must_use]
    pub fn handle(&self) -> HostHandle {
        HostHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    pub async fn add_links_text(
        &self,
        text: impl Into<String>,
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        self.inner.add_links_text(text, origin).await
    }

    /// Add local files as `file://` inputs.
    pub async fn add_files(
        &self,
        paths: &[PathBuf],
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        self.inner.add_files(paths, origin).await
    }

    pub async fn confirm_crawl(&self, ids: Vec<LinkId>) -> Result<Vec<LinkId>, HostError> {
        self.inner.confirm_crawl(ids).await
    }

    pub async fn start_downloads(&self) -> Result<(), HostError> {
        self.inner.start_downloads().await
    }

    pub async fn pause_downloads(&self) -> Result<(), HostError> {
        self.inner.pause_downloads().await
    }

    pub async fn stop_downloads(&self) -> Result<(), HostError> {
        self.inner.stop_downloads().await
    }

    #[must_use]
    pub fn config_get(&self, namespace: &str, key: &str) -> Option<Value> {
        self.inner.config.get(namespace, key)
    }

    pub fn config_set(
        &self,
        namespace: &str,
        key: &str,
        value: Value,
    ) -> Result<ChangeOutcome, ConfigError> {
        self.inner.config.set(namespace, key, value)
    }

    #[must_use]
    pub fn config_service(&self) -> Arc<ConfigService> {
        self.inner.config.clone()
    }

    #[must_use]
    pub fn config_summary(&self) -> Value {
        config_summary(&self.inner.config)
    }

    pub fn add_extraction_passwords(&self, passwords: &[String]) -> Result<usize, HostError> {
        self.inner.add_extraction_passwords(passwords)
    }

    /// Import a legacy JDownloader home directory into this store.
    pub fn import_legacy(
        &self,
        legacy_home: &Path,
        dry_run: bool,
    ) -> Result<rd_store::ImportReport, HostError> {
        self.inner.import_legacy(legacy_home, dry_run)
    }

    pub fn request_reconnect(&self) -> Result<(), HostError> {
        self.inner.request_reconnect()
    }

    /// Flush config, crawler and download lists.
    pub async fn flush(&self) -> Result<(), HostError> {
        self.inner.flush().await
    }

    #[must_use]
    pub fn snapshot(&self) -> HostSnapshot {
        self.inner.snapshot()
    }

    #[must_use]
    pub fn subscribe_snapshot(&self) -> watch::Receiver<HostSnapshot> {
        self.inner.snapshot_tx.subscribe()
    }

    #[must_use]
    pub fn gates(&self) -> &Gates {
        &self.inner.gates
    }

    #[must_use]
    pub fn paths(&self) -> &AppPaths {
        &self.inner.paths
    }

    /// Wait until crawl jobs settle or the timeout elapses; returns true when settled.
    pub async fn wait_crawl_settle(&self, timeout: Duration) -> bool {
        self.inner.wait_crawl_settle(timeout).await
    }

    /// Token cancelled when shutdown is requested (API `shutdown` or host shutdown).
    #[must_use]
    pub fn shutdown_requested(&self) -> CancellationToken {
        self.inner.shutdown_token.clone()
    }

    /// Download engine handle for advanced actions (force, list handles).
    #[must_use]
    pub fn engine_handle(&self) -> EngineHandle {
        self.inner.engine.clone()
    }

    /// Graceful shutdown within 5 s: stop engine, flush lists/config, mark clean DB.
    pub async fn shutdown(self) -> ShutdownReport {
        self.inner.shutdown().await
    }
}

fn spawn_snapshot_task(inner: &Arc<HostInner>) {
    let engine = inner.engine.clone();
    let crawler = inner.crawler.clone();
    let accounts = inner.accounts.clone();
    let config = inner.config.clone();
    let gates = inner.gates.clone();
    let versions = inner.crate_versions.clone();
    let tx = inner.snapshot_tx.clone();
    let cancel = inner.shutdown_token.clone();
    let mut engine_rx = engine.subscribe();
    let mut watchdog_rx = engine.subscribe_watchdog();
    let mut crawler_rx = crawler.subscribe();
    let mut accounts_rx = accounts.subscribe();
    let mut config_rx = config.watch();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = engine_rx.changed() => {}
                _ = watchdog_rx.changed() => {}
                _ = crawler_rx.changed() => {}
                _ = accounts_rx.changed() => {}
                _ = config_rx.changed() => {}
            }
            let snapshot = HostSnapshot {
                downloads: engine.snapshot(),
                linkgrabber: crawler.snapshot(),
                accounts: accounts.snapshot(),
                config: config.snapshot(),
                watchdog: engine.watchdog_snapshot(),
                crate_versions: versions.clone(),
                gates: gates.state(),
            };
            tx.send_replace(snapshot);
        }
    });
}

struct HostAutoAction {
    slot: Arc<OnceLock<Weak<HostInner>>>,
}

impl AutoAction for HostAutoAction {
    fn on_confirm_ready(&self, batch: &ConfirmBatch) {
        if batch.link_ids.is_empty() {
            return;
        }
        let Some(inner) = self.slot.get().and_then(Weak::upgrade) else {
            return;
        };
        let ids = batch.link_ids.clone();
        let auto_start = batch.auto_start;
        tokio::spawn(async move {
            if let Err(err) = inner.confirm_crawl(ids).await {
                tracing::warn!(%err, "auto-confirm failed");
                return;
            }
            if auto_start {
                if let Err(err) = inner.start_downloads().await {
                    tracing::warn!(%err, "auto-start failed");
                }
            }
        });
    }
}

fn remote_api_config(config: &ConfigService) -> ApiConfig {
    ApiConfig {
        enabled: config.get_key(&rd_config::keys::api::REMOTE_API_ENABLED),
        port: config
            .get_key(&rd_config::keys::api::REMOTE_API_PORT)
            .clamp(1, 65_535) as u16,
        token: config
            .get_key(&rd_config::keys::api::REMOTE_API_TOKEN)
            .into(),
        ..ApiConfig::default()
    }
}

async fn start_api_servers(inner: &Arc<HostInner>, config: &Arc<ConfigService>) {
    let backend: Arc<dyn ApiBackend> = Arc::new(HostBackend::new(Arc::clone(inner)));

    let api_config = remote_api_config(config);
    let api_port = api_config.port;

    if api_config.enabled {
        match RemoteApi::bind(&api_config).await {
            Ok(listener) => {
                let server = RemoteApi::new(api_config, Arc::clone(&backend));
                let handle = tokio::spawn(async move {
                    if let Err(err) = server.serve(listener).await {
                        tracing::warn!(%err, "remote api server stopped");
                    }
                });
                inner
                    .api_tasks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(handle);
                tracing::info!(port = api_port, "remote api listening");
            }
            Err(err) => tracing::warn!(%err, "remote api listener failed to start"),
        }
    }

    let raw = config.snapshot();
    let api_ns = raw.namespaces.get("api");
    let extern_enabled = api_ns
        .and_then(|ns| {
            ns.values
                .get("ExternInterfaceEnabled")
                .or_else(|| ns.unknown.get("ExternInterfaceEnabled"))
        })
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if extern_enabled {
        let cnl2_config = Cnl2Config::default();
        match Cnl2Server::bind(&cnl2_config).await {
            Ok(listener) => {
                let confirmer: Arc<dyn OriginConfirmer> = Arc::new(StaticConfirmer::new(false));
                let server =
                    Cnl2Server::new(cnl2_config, Arc::clone(&backend), confirmer, "rd-host");
                let handle = tokio::spawn(async move {
                    if let Err(err) = server.serve(listener).await {
                        tracing::warn!(%err, "cnl2 server stopped");
                    }
                });
                inner
                    .api_tasks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(handle);
                tracing::info!("cnl2 listening on loopback");
            }
            Err(err) => tracing::warn!(%err, "cnl2 listener unavailable"),
        }
    }
}

pub(crate) struct HostInner {
    pub(crate) paths: AppPaths,
    pub(crate) config: Arc<ConfigService>,
    pub(crate) store: Arc<Store>,
    pub(crate) clock: SharedClock,
    pub(crate) ids: Arc<dyn IdGen>,
    pub(crate) registry: Arc<PluginRegistry>,
    pub(crate) crawler: LinkGrabberHandle,
    pub(crate) engine: EngineHandle,
    pub(crate) accounts: AccountHandle,
    reconnect: Mutex<ReconnectService>,
    gates: Gates,
    snapshot_tx: watch::Sender<HostSnapshot>,
    pub(crate) shutdown_token: CancellationToken,
    api_tasks: Mutex<Vec<JoinHandle<()>>>,
    engine_join: Mutex<Option<EngineJoin>>,
    crawler_task: Mutex<Option<rd_crawler::LinkGrabberTask>>,
    shutdown_lock: AsyncMutex<Option<ShutdownReport>>,
    crate_versions: Value,
}

impl HostInner {
    pub(crate) async fn add_links_text(
        &self,
        text: impl Into<String>,
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        let job = LinkCollectingJob::new(self.ids.next_job(), origin, text, self.clock.now_ms());
        let id = job.id;
        self.crawler.add_job(job).await?;
        Ok(id)
    }

    pub(crate) async fn add_files(
        &self,
        paths: &[PathBuf],
        origin: LinkOrigin,
    ) -> Result<JobId, HostError> {
        if paths.is_empty() {
            return Err(HostError::Internal("no files supplied".to_string()));
        }
        let mut lines = Vec::with_capacity(paths.len());
        for path in paths {
            let absolute = if path.is_absolute() {
                path.clone()
            } else {
                std::env::current_dir()?.join(path)
            };
            let uri = url::Url::from_file_path(&absolute).map_err(|_| {
                HostError::Internal(format!(
                    "path cannot be converted to a file url: {}",
                    path.display()
                ))
            })?;
            lines.push(uri.to_string());
        }
        self.add_links_text(lines.join("\n"), origin).await
    }

    pub(crate) async fn confirm_crawl(&self, ids: Vec<LinkId>) -> Result<Vec<LinkId>, HostError> {
        let snapshot = self.crawler.query().await?;
        let selected: Vec<LinkId> = if ids.is_empty() {
            snapshot.links.iter().map(|link| link.id).collect()
        } else {
            ids
        };
        if selected.is_empty() {
            return Ok(Vec::new());
        }
        // Remember package grouping/name/folder before the crawler drops the entries.
        let mut group_of: BTreeMap<LinkId, Option<rd_core::PackageId>> = BTreeMap::new();
        let mut packages: BTreeMap<
            Option<rd_core::PackageId>,
            (String, Option<String>, Priority, bool),
        > = BTreeMap::new();
        for id in &selected {
            let Some(link) = snapshot.link(*id) else {
                continue;
            };
            let pkg_id = link.package_id;
            match pkg_id.and_then(|pid| snapshot.package(pid)) {
                Some(pkg) => {
                    packages.entry(pkg_id).or_insert((
                        pkg.name.clone(),
                        pkg.download_folder.clone(),
                        pkg.priority,
                        pkg.enabled,
                    ));
                }
                None => {
                    packages.entry(pkg_id).or_insert((
                        "Package".to_string(),
                        None,
                        Priority::Normal,
                        true,
                    ));
                }
            }
            group_of.insert(*id, pkg_id);
        }

        let moved = self.crawler.move_to_download_list(selected).await?;
        let mut by_group: BTreeMap<Option<rd_core::PackageId>, Vec<NewLink>> = BTreeMap::new();
        for link in moved {
            let group = group_of.get(&link.id).copied().flatten();
            by_group.entry(group).or_default().push(NewLink {
                url: link.url,
                name: Some(link.name),
                plugin_id: Some(link.plugin_id),
                hoster: Some(link.hoster),
                size: link.size,
                final_filename: link.final_filename,
                priority: Some(link.priority),
                enabled: Some(link.enabled),
            });
        }

        let mut added = Vec::new();
        for (group, links) in by_group {
            let (name, folder, priority, enabled) = packages
                .remove(&group)
                .unwrap_or_else(|| ("Package".to_string(), None, Priority::Normal, true));
            let package_id = self
                .engine
                .add_package(NewPackage {
                    name,
                    download_folder: folder,
                    priority: Some(priority),
                    enabled: Some(enabled),
                })
                .await?;
            let result = self
                .engine
                .add_links(AddLinks {
                    package_id: Some(package_id),
                    package: None,
                    links,
                })
                .await?;
            added.extend(result.link_ids);
        }
        Ok(added)
    }

    pub(crate) async fn start_downloads(&self) -> Result<(), HostError> {
        self.engine.start().await?;
        Ok(())
    }

    pub(crate) async fn pause_downloads(&self) -> Result<(), HostError> {
        self.engine.pause().await?;
        Ok(())
    }

    pub(crate) async fn stop_downloads(&self) -> Result<(), HostError> {
        self.engine.stop().await?;
        Ok(())
    }

    pub(crate) async fn delete_downloads(
        &self,
        links: Vec<LinkId>,
        packages: Vec<PackageId>,
        delete_files: bool,
    ) -> Result<(), HostError> {
        if delete_files {
            self.trash_download_files(&links, &packages)?;
        }
        if !links.is_empty() {
            self.engine.remove_links(links).await?;
        }
        if !packages.is_empty() {
            self.engine.remove_packages(packages).await?;
        }
        Ok(())
    }

    /// Move finished final files of the selected links into the OS trash.
    pub(crate) fn trash_download_files(
        &self,
        links: &[LinkId],
        packages: &[PackageId],
    ) -> Result<(), HostError> {
        let snapshot = self.engine.snapshot();
        for link in snapshot.links.values() {
            if !links.contains(&link.id) && !packages.contains(&link.package_id) {
                continue;
            }
            if !link.final_state.is_some_and(|s| s.is_finished()) {
                continue;
            }
            let Some(pkg) = snapshot.package(link.package_id) else {
                continue;
            };
            if pkg.download_folder.is_empty() {
                continue;
            }
            let filename = link
                .final_filename
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(&link.name);
            let mut components = std::path::Path::new(filename).components();
            let Some(std::path::Component::Normal(name)) = components.next() else {
                tracing::warn!(link = ?link.id, filename, "skipping trash for unsafe filename");
                continue;
            };
            if components.next().is_some() {
                tracing::warn!(link = ?link.id, filename, "skipping trash for unsafe filename");
                continue;
            }
            let path = std::path::Path::new(&pkg.download_folder).join(name);
            crate::trash::trash_file(&path)?;
        }
        Ok(())
    }

    pub(crate) fn add_extraction_passwords(
        &self,
        passwords: &[String],
    ) -> Result<usize, HostError> {
        let mut current: Vec<String> = match self.store.get_setting("extraction.Passwords")? {
            Some(value) => match serde_json::from_value(value) {
                Ok(passwords) => passwords,
                Err(err) => {
                    tracing::warn!(%err, "stored extraction password list is malformed");
                    return Err(HostError::Internal(format!(
                        "stored extraction password list is malformed: {err}"
                    )));
                }
            },
            None => Vec::new(),
        };
        for password in passwords {
            if !password.is_empty() && !current.contains(password) {
                current.push(password.clone());
            }
        }
        self.store
            .set_setting("extraction.Passwords", &json!(current))?;
        Ok(current.len())
    }

    pub(crate) fn import_legacy(
        &self,
        legacy_home: &Path,
        dry_run: bool,
    ) -> Result<rd_store::ImportReport, HostError> {
        Ok(rd_store::import_dir(&self.store, legacy_home, dry_run))
    }

    pub(crate) fn request_reconnect(&self) -> Result<(), HostError> {
        let mut reconnect = self.reconnect.lock().unwrap_or_else(|e| e.into_inner());
        reconnect
            .request()
            .map_err(|e| HostError::Internal(format!("reconnect request failed: {e}")))
    }

    pub(crate) async fn flush(&self) -> Result<(), HostError> {
        self.config.flush()?;
        self.engine.flush().await?;
        self.crawler.flush().await?;
        Ok(())
    }

    pub(crate) async fn wait_crawl_settle(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // `query` is ordered behind queued AddJob commands; the watch snapshot may lag.
            let Ok(snapshot) = self.crawler.query().await else {
                return false;
            };
            let active = snapshot.jobs.iter().any(|job| {
                matches!(
                    job.status,
                    rd_crawler::JobStatus::Queued | rd_crawler::JobStatus::Running
                )
            });
            if !active || tokio::time::Instant::now() >= deadline {
                return !active;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub(crate) fn snapshot(&self) -> HostSnapshot {
        HostSnapshot {
            downloads: self.engine.snapshot(),
            linkgrabber: self.crawler.snapshot(),
            accounts: self.accounts.snapshot(),
            config: self.config.snapshot(),
            watchdog: self.engine.watchdog_snapshot(),
            crate_versions: self.crate_versions.clone(),
            gates: self.gates.state(),
        }
    }

    pub(crate) async fn shutdown(&self) -> ShutdownReport {
        let mut guard = self.shutdown_lock.lock().await;
        if let Some(report) = guard.as_ref() {
            return report.clone();
        }
        let started = Instant::now();
        let deadline = started + Duration::from_secs(5);
        let mut errors: Vec<String> = Vec::new();
        self.shutdown_token.cancel();

        let tasks = std::mem::take(&mut *self.api_tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in tasks {
            task.abort();
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, self.engine.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => errors.push(format!("engine shutdown: {err}")),
            Err(_) => errors.push("engine shutdown timed out".to_string()),
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let crawler_result = tokio::time::timeout(remaining, async {
            let flush = self.crawler.flush().await;
            let shutdown = self.crawler.shutdown().await;
            (flush, shutdown)
        })
        .await;
        match crawler_result {
            Ok((flush, shutdown)) => {
                if let Err(err) = flush {
                    errors.push(format!("crawler flush: {err}"));
                }
                if let Err(err) = shutdown {
                    errors.push(format!("crawler shutdown: {err}"));
                }
            }
            Err(_) => errors.push("crawler shutdown timed out".to_string()),
        }

        let engine_join = self
            .engine_join
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(join) = engine_join {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if tokio::time::timeout(remaining, join.join()).await.is_err() {
                errors.push("engine tasks did not stop in time".to_string());
            }
        }
        let crawler_task = self
            .crawler_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(task) = crawler_task {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if tokio::time::timeout(remaining, task.join()).await.is_err() {
                errors.push("crawler task did not stop in time".to_string());
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if tokio::time::timeout(remaining, self.accounts.shutdown())
            .await
            .map(|result| result.is_err())
            .unwrap_or(true)
        {
            errors.push("accounts did not stop in time".to_string());
        }

        let config_flushed = match self.config.flush() {
            Ok(()) => true,
            Err(err) => {
                errors.push(format!("config flush: {err}"));
                false
            }
        };
        let clean_db = match self.store.clean_shutdown() {
            Ok(()) => true,
            Err(err) => {
                errors.push(format!("clean shutdown mark: {err}"));
                false
            }
        };
        let report = ShutdownReport {
            clean: errors.is_empty(),
            config_flushed,
            clean_db,
            elapsed_ms: started.elapsed().as_millis() as u64,
            errors,
        };
        *guard = Some(report.clone());
        report
    }
}

impl HostHandle {
    #[must_use]
    pub fn home(&self) -> &Path {
        self.inner.paths.home()
    }

    #[must_use]
    pub fn config_service(&self) -> Arc<ConfigService> {
        self.inner.config.clone()
    }

    /// Wait until crawl jobs settle or the timeout elapses.
    pub async fn wait_crawl_settle(&self, timeout: Duration) -> bool {
        self.inner.wait_crawl_settle(timeout).await
    }

    pub fn add_extraction_passwords(&self, passwords: &[String]) -> Result<usize, HostError> {
        self.inner.add_extraction_passwords(passwords)
    }

    pub fn import_legacy(
        &self,
        legacy_home: &Path,
        dry_run: bool,
    ) -> Result<rd_store::ImportReport, HostError> {
        self.inner.import_legacy(legacy_home, dry_run)
    }

    pub fn request_reconnect(&self) -> Result<(), HostError> {
        self.inner.request_reconnect()
    }

    /// Lists the immediate subdirectories of `path` (entry names, sorted).
    pub fn list_subdirectories(&self, path: &str) -> Result<Vec<String>, HostError> {
        read_subdirectories(path)
    }
}

/// Extracts matched links from a `HostSnapshot` (convenience for UI/tests).
#[must_use]
pub fn snapshot_link_count(snapshot: &HostSnapshot) -> (usize, usize) {
    (
        snapshot.linkgrabber.links.len(),
        snapshot.downloads.links.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::testkit::TempHome;
    use rd_http::testkit::{fixture_engine, FixtureResponse, FixtureTransport};
    use rd_http::Method;

    fn fixture_http() -> Arc<dyn HttpClient> {
        let transport = Arc::new(FixtureTransport::new());
        transport.always(
            Method::Head,
            "http://fixture.test/*",
            FixtureResponse::ok()
                .header("Content-Length", "5")
                .header("Accept-Ranges", "bytes"),
        );
        Arc::new(fixture_engine(&transport))
    }

    async fn wait_for_linkgrabber(host: &Host, expected: usize) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if host.snapshot().linkgrabber.links.len() >= expected {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_starts_adds_link_and_shuts_down_clean() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");

        assert!(host.paths().state_db().exists());
        assert!(host.paths().cfg_dir().exists());
        assert!(host.gates().runtime_ready());
        assert!(*host.gates().api_ready().borrow());

        let job = host
            .add_links_text("http://fixture.test/file.bin", LinkOrigin::StartParameter)
            .await
            .expect("job accepted");
        assert!(job.0 > 0);
        assert!(
            wait_for_linkgrabber(&host, 1).await,
            "link crawled into linkgrabber"
        );
        let snapshot = host.snapshot();
        let link = &snapshot.linkgrabber.links[0];
        assert_eq!(link.url, "http://fixture.test/file.bin");
        assert_eq!(link.name, "file.bin");
        assert!(snapshot.crate_versions.get("version").is_some());

        host.flush().await.expect("flush");
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
        assert!(report.config_flushed);
        assert!(report.clean_db);
        assert!(report.elapsed_ms < 5_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn config_set_clamps_rejects_and_persists_to_general_json() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");

        let err = host
            .config_set("general", "MaxSimultaneDownloads", json!(999))
            .expect_err("out of range rejected");
        assert!(matches!(err, ConfigError::Invalid { .. }), "{err}");
        host.config_set("general", "MaxSimultaneDownloads", json!(6))
            .expect("valid set");
        assert_eq!(
            host.config_get("general", "MaxSimultaneDownloads"),
            Some(json!(6))
        );

        host.shutdown().await;
        let file = home.cfg_dir().join("general.json");
        assert!(file.exists(), "general.json written on shutdown");
        let raw: Value =
            serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("json");
        assert_eq!(raw["values"]["MaxSimultaneDownloads"], json!(6));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirm_crawl_moves_link_into_download_list() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");
        host.add_links_text(
            "http://fixture.test/confirm.bin",
            LinkOrigin::AddLinksDialog,
        )
        .await
        .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let link_id = host.snapshot().linkgrabber.links[0].id;
        let added = host.confirm_crawl(vec![link_id]).await.expect("confirm");
        assert_eq!(added.len(), 1, "engine added one link");
        let snapshot = host.snapshot();
        assert!(
            snapshot.linkgrabber.links.is_empty(),
            "link moved out of linkgrabber"
        );
        assert_eq!(snapshot.downloads.links.len(), 1);
        assert!(host.shutdown().await.clean);
    }

    #[test]
    fn remote_api_config_reads_configured_token() {
        let home = TempHome::new().expect("temp home");
        let paths = AppPaths::resolve(Some(home.root())).expect("paths");
        let config = ConfigService::open(paths).expect("config");
        let default = remote_api_config(&config);
        assert!(default.token.expose_secret().is_empty());
        config
            .set_key(&rd_config::keys::api::REMOTE_API_ENABLED, true)
            .expect("enable api");
        config
            .set_key(&rd_config::keys::api::REMOTE_API_PORT, 4000)
            .expect("api port");
        config
            .set_key(
                &rd_config::keys::api::REMOTE_API_TOKEN,
                "secret-token".to_string(),
            )
            .expect("api token");
        let api = remote_api_config(&config);
        assert!(api.enabled);
        assert_eq!(api.port, 4000);
        assert_eq!(api.token.expose_secret(), "secret-token");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_add_links_autostart_confirms_and_starts_download() {
        let home = TempHome::new().expect("temp home");
        let download_dir = home.root().join("downloads");
        std::fs::create_dir_all(home.cfg_dir()).expect("cfg dir");
        std::fs::write(
            home.cfg_dir().join("general.json"),
            json!({"values": {"DefaultDownloadFolder": download_dir.to_string_lossy()}})
                .to_string(),
        )
        .expect("seed general config");

        let transport = Arc::new(FixtureTransport::new());
        transport.always(
            Method::Head,
            "http://fixture.test/*",
            FixtureResponse::ok()
                .header("Content-Length", "5")
                .header("Accept-Ranges", "bytes"),
        );
        transport.always(
            Method::Get,
            "http://fixture.test/*",
            FixtureResponse::ok()
                .header("Content-Length", "5")
                .body(b"hello".to_vec()),
        );
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(Arc::new(fixture_engine(&transport)))
            .build()
            .await
            .expect("host starts");

        let backend = HostBackend::new(Arc::clone(&host.inner));
        backend
            .add_links(rd_api::AddLinksRequest {
                urls: vec!["http://fixture.test/auto.bin".to_string()],
                autostart: true,
                source: "cnl2".to_string(),
                ..Default::default()
            })
            .await
            .expect("add links");

        assert!(
            wait_until(&host, |snapshot| {
                snapshot.linkgrabber.links.is_empty() && snapshot.downloads.links.len() == 1
            })
            .await,
            "auto-confirm moved link into download list"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let started = loop {
            if transport.recorded().iter().any(|req| {
                req.method == Method::Get && req.url.as_str() == "http://fixture.test/auto.bin"
            }) {
                break true;
            }
            if tokio::time::Instant::now() >= deadline {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(started, "auto-start issued a download request");
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_snapshot_stream_updates_on_link_add() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        let mut rx = handle.subscribe_snapshot();
        handle
            .add_links_text("http://fixture.test/other.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let changed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                rx.changed().await.expect("changed");
                if rx.borrow().linkgrabber.links.len() == 1 {
                    break;
                }
            }
        })
        .await;
        assert!(changed.is_ok(), "snapshot stream published the link");
        host.shutdown().await;
    }

    async fn wait_until<F>(host: &Host, predicate: F) -> bool
    where
        F: Fn(&HostSnapshot) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if predicate(&host.snapshot()) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handle_download_list_actions_persist() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        handle
            .add_links_text("http://fixture.test/rename.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let crawled_id = host.snapshot().linkgrabber.links[0].id;
        let added = handle
            .confirm_crawl(vec![crawled_id])
            .await
            .expect("confirm");
        assert_eq!(added.len(), 1);
        let link_id = added[0];
        let package_id = host.snapshot().downloads.links[&link_id].package_id;

        handle
            .rename_link(link_id, "final.bin".to_string())
            .await
            .expect("rename link");
        let link = host.snapshot().downloads.links[&link_id].clone();
        assert_eq!(link.name, "final.bin");
        assert_eq!(link.forced_filename.as_deref(), Some("final.bin"));
        assert!(handle
            .rename_link(link_id, "bad/name".to_string())
            .await
            .is_err());

        handle
            .set_links_enabled(vec![link_id], false)
            .await
            .expect("disable link");
        assert!(!host.snapshot().downloads.links[&link_id].enabled);

        handle
            .set_links_priority(vec![link_id], Priority::High)
            .await
            .expect("link priority");
        assert_eq!(
            host.snapshot().downloads.links[&link_id].priority,
            Priority::High
        );
        handle
            .set_link_priority(link_id, Priority::Highest)
            .await
            .expect("single link priority");
        assert_eq!(
            host.snapshot().downloads.links[&link_id].priority,
            Priority::Highest
        );

        handle
            .set_link_comment(link_id, Some("  keep me  ".to_string()))
            .await
            .expect("link comment");
        assert_eq!(
            host.snapshot().downloads.links[&link_id].comment.as_deref(),
            Some("keep me")
        );
        handle
            .set_link_comment(link_id, None)
            .await
            .expect("clear link comment");
        assert!(host.snapshot().downloads.links[&link_id].comment.is_none());

        handle
            .set_link_chunks(link_id, 99)
            .await
            .expect("clamp chunks");
        assert_eq!(host.snapshot().downloads.links[&link_id].chunks, 20);
        handle
            .set_link_chunks(link_id, 3)
            .await
            .expect("set chunks");
        assert_eq!(host.snapshot().downloads.links[&link_id].chunks, 3);

        handle
            .rename_package(package_id, "Renamed Pack".to_string())
            .await
            .expect("rename package");
        assert!(host
            .snapshot()
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id && pkg.name == "Renamed Pack"));
        handle
            .set_package_folder(package_id, "/tmp/rd-alt".to_string())
            .await
            .expect("package folder");
        assert!(host
            .snapshot()
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id && pkg.download_folder == "/tmp/rd-alt"));
        assert!(handle
            .set_package_folder(package_id, " ".to_string())
            .await
            .is_err());
        handle
            .set_package_priority(package_id, Priority::Low)
            .await
            .expect("package priority");
        assert!(host
            .snapshot()
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id && pkg.priority == Priority::Low));
        handle
            .set_package_comment(package_id, Some("pack note".to_string()))
            .await
            .expect("package comment");
        assert!(host
            .snapshot()
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id && pkg.comment.as_deref() == Some("pack note")));
        handle
            .set_packages_enabled(vec![package_id], false)
            .await
            .expect("disable package");
        assert!(host
            .snapshot()
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id && !pkg.enabled));

        host.flush().await.expect("flush");
        let stored_link = host
            .inner
            .store
            .get_link(link_id)
            .expect("store link")
            .expect("link row");
        assert_eq!(stored_link.name, "final.bin");
        assert_eq!(stored_link.forced_filename.as_deref(), Some("final.bin"));
        assert!(!stored_link.enabled);
        assert_eq!(stored_link.priority, Priority::Highest);
        assert!(stored_link.comment.is_none());
        assert_eq!(stored_link.chunks, 3);
        let stored_pkg = host
            .inner
            .store
            .list_packages()
            .expect("store packages")
            .into_iter()
            .find(|pkg| pkg.id == package_id)
            .expect("package row");
        assert_eq!(stored_pkg.name, "Renamed Pack");
        assert_eq!(stored_pkg.download_folder, "/tmp/rd-alt");
        assert_eq!(stored_pkg.priority, Priority::Low);
        assert_eq!(stored_pkg.comment.as_deref(), Some("pack note"));
        assert!(!stored_pkg.enabled);

        let target_pkg = handle
            .engine_handle()
            .add_package(NewPackage {
                name: "Target".to_string(),
                download_folder: None,
                priority: None,
                enabled: None,
            })
            .await
            .expect("target package");
        handle
            .move_links_to_package(vec![link_id], target_pkg)
            .await
            .expect("move link");
        let snapshot = host.snapshot();
        assert_eq!(snapshot.downloads.links[&link_id].package_id, target_pkg);
        assert!(snapshot
            .downloads
            .link_order
            .get(&target_pkg)
            .is_some_and(|ids| ids.contains(&link_id)));
        host.flush().await.expect("flush move");
        let moved = host
            .inner
            .store
            .get_link(link_id)
            .expect("store link")
            .expect("link row");
        assert_eq!(moved.package_id, target_pkg);
        assert!(host
            .inner
            .store
            .list_links_by_package(target_pkg)
            .expect("package links")
            .iter()
            .any(|link| link.id == link_id));

        let new_pkg = handle
            .move_links_to_new_package(vec![link_id], "Fresh Pack".to_string())
            .await
            .expect("move to new package");
        let snapshot = host.snapshot();
        assert_eq!(snapshot.downloads.links[&link_id].package_id, new_pkg);
        assert!(snapshot
            .downloads
            .packages
            .iter()
            .any(|pkg| pkg.id == new_pkg && pkg.name == "Fresh Pack"));

        handle.force_link(link_id).await.expect("force link");
        assert!(host.snapshot().watchdog.forced_links.contains(&link_id));
        handle
            .set_stop_mark(Some(link_id))
            .await
            .expect("set stop mark");
        assert_eq!(host.snapshot().watchdog.stop_mark, Some(link_id));
        handle.set_stop_mark(None).await.expect("clear stop mark");
        assert_eq!(host.snapshot().watchdog.stop_mark, None);

        let cleanup_pkg = handle
            .engine_handle()
            .add_package(NewPackage {
                name: "Cleanup".to_string(),
                download_folder: None,
                priority: None,
                enabled: None,
            })
            .await
            .expect("cleanup package");
        let cleanup_links = handle
            .engine_handle()
            .add_links(AddLinks {
                package_id: Some(cleanup_pkg),
                package: None,
                links: vec![
                    NewLink {
                        url: "http://fixture.test/disabled.bin".to_string(),
                        name: None,
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: Some(false),
                    },
                    NewLink {
                        url: "http://fixture.test/done.bin".to_string(),
                        name: None,
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: None,
                    },
                    NewLink {
                        url: "http://fixture.test/fail.bin".to_string(),
                        name: None,
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: None,
                    },
                    NewLink {
                        url: "http://fixture.test/keep.bin".to_string(),
                        name: None,
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: None,
                    },
                ],
            })
            .await
            .expect("cleanup links");
        let disabled_id = cleanup_links.link_ids[0];
        let done_id = cleanup_links.link_ids[1];
        let fail_id = cleanup_links.link_ids[2];
        let keep_id = cleanup_links.link_ids[3];
        let list = handle.engine_handle().list_handle();
        let mut done = list.get_link(done_id).await.expect("get").expect("link");
        done.final_state = Some(rd_core::FinalLinkState::Finished);
        list.update_link(done, rd_engine::RangeUpdate::Keep)
            .await
            .expect("mark finished");
        let mut failed = list.get_link(fail_id).await.expect("get").expect("link");
        failed.final_state = Some(rd_core::FinalLinkState::Failed);
        list.update_link(failed, rd_engine::RangeUpdate::Keep)
            .await
            .expect("mark failed");

        let removed = handle
            .cleanup_links(DownloadCleanup::Disabled)
            .await
            .expect("cleanup disabled");
        assert!(removed >= 2);
        let snapshot = host.snapshot();
        assert!(!snapshot.downloads.links.contains_key(&disabled_id));
        assert!(!snapshot.downloads.links.contains_key(&link_id));
        assert!(snapshot.downloads.links.contains_key(&done_id));
        assert_eq!(
            handle
                .cleanup_links(DownloadCleanup::Finished)
                .await
                .expect("cleanup finished"),
            1
        );
        assert!(!host.snapshot().downloads.links.contains_key(&done_id));
        assert_eq!(
            handle
                .cleanup_links(DownloadCleanup::Failed)
                .await
                .expect("cleanup failed"),
            1
        );
        assert!(!host.snapshot().downloads.links.contains_key(&fail_id));
        assert!(host.snapshot().downloads.links.contains_key(&keep_id));

        handle
            .remove_links(vec![keep_id])
            .await
            .expect("remove link");
        assert!(!host.snapshot().downloads.links.contains_key(&keep_id));
        handle
            .remove_packages(vec![cleanup_pkg])
            .await
            .expect("remove package");
        assert!(host.snapshot().downloads.package(cleanup_pkg).is_none());

        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handle_linkgrabber_actions_delegate_to_crawler() {
        let home = TempHome::new().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.root())
            .with_http(fixture_http())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        handle
            .add_links_text("http://fixture.test/lg.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let link_id = host.snapshot().linkgrabber.links[0].id;

        handle
            .linkgrabber_set_enabled(vec![link_id], Vec::new(), false)
            .await
            .expect("disable crawled link");
        assert!(
            wait_until(&host, |snapshot| snapshot
                .linkgrabber
                .link(link_id)
                .is_some_and(|link| !link.enabled))
            .await
        );
        handle
            .linkgrabber_set_priority(vec![link_id], Vec::new(), Priority::High)
            .await
            .expect("crawled priority");
        assert!(
            wait_until(&host, |snapshot| snapshot.linkgrabber.priority(link_id)
                == Some(Priority::High))
            .await
        );
        assert_eq!(
            handle
                .cleanup_linkgrabber(GrabberCleanup::Disabled)
                .await
                .expect("cleanup disabled"),
            1
        );
        assert!(
            wait_until(&host, |snapshot| snapshot.linkgrabber.links.is_empty()
                && snapshot.linkgrabber.packages.is_empty())
            .await
        );
        assert!(matches!(
            handle
                .cleanup_linkgrabber(GrabberCleanup::IncompleteArchives)
                .await,
            Err(HostError::Engine(ServiceError::InvalidInput(_)))
        ));

        handle
            .add_links_text("http://fixture.test/lg2.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let link_id = host.snapshot().linkgrabber.links[0].id;
        handle
            .linkgrabber_remove_links(vec![link_id])
            .await
            .expect("remove crawled link");
        assert!(wait_until(&host, |snapshot| snapshot.linkgrabber.links.is_empty()).await);

        handle
            .add_links_text("http://fixture.test/lg3.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let package_id = host.snapshot().linkgrabber.links[0]
            .package_id
            .expect("crawled package");
        handle
            .linkgrabber_remove_package(package_id)
            .await
            .expect("remove crawled package");
        assert!(
            wait_until(&host, |snapshot| snapshot.linkgrabber.packages.is_empty()
                && snapshot.linkgrabber.links.is_empty())
            .await
        );

        handle
            .add_links_text("http://fixture.test/lg4.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        handle.clear_linkgrabber().await.expect("clear linkgrabber");
        assert!(wait_until(&host, |snapshot| snapshot.linkgrabber.links.is_empty()).await);

        handle
            .add_links_text("http://fixture.test/lg5.bin", LinkOrigin::AddLinksDialog)
            .await
            .expect("job accepted");
        assert!(wait_for_linkgrabber(&host, 1).await);
        let package_id = host.snapshot().linkgrabber.links[0]
            .package_id
            .expect("crawled package");
        handle
            .linkgrabber_set_enabled(Vec::new(), vec![package_id], false)
            .await
            .expect("disable crawled package");
        assert!(
            wait_until(&host, |snapshot| snapshot
                .linkgrabber
                .package(package_id)
                .is_some_and(|pkg| !pkg.enabled))
            .await
        );

        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    #[test]
    fn list_subdirectories_lists_only_directories_sorted() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("zeta")).expect("zeta");
        std::fs::create_dir(dir.path().join("Alpha")).expect("Alpha");
        std::fs::write(dir.path().join("file.txt"), b"x").expect("file");
        let root = dir.path().to_string_lossy().into_owned();

        assert_eq!(
            read_subdirectories(&root).expect("list"),
            vec!["Alpha".to_string(), "zeta".to_string()]
        );
        assert!(read_subdirectories(&format!("{root}/missing")).is_err());
        assert!(read_subdirectories(&format!("{root}/file.txt")).is_err());
        assert!(read_subdirectories("").is_err());
        assert!(read_subdirectories("  ").is_err());
        assert!(read_subdirectories(&format!("{root}\n")).is_err());
    }
}
