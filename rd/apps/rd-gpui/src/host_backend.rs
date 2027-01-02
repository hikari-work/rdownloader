//! Adapter projecting `rd-host` snapshots into [`AppState`] and forwarding
//! [`UiCommand`] mutations to the owning host service tasks.
//!
//! `rd-gpui` never touches `rd-store` or `rd-http`; this module is the only
//! place that names `rd-host`.

use std::collections::HashSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rd_core::{AccountInfo, LinkId, LinkOrigin, PackageId, ServiceError};
use rd_host::{GrabberCleanup, HostHandle, HostSnapshot};
use serde_json::Value;
use tokio::runtime::Handle as RuntimeHandle;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::bridge::{AppBackend, CleanupMode, UiCommand};
use crate::state::{AppState, EngineState, HostStatus};
use crate::table::NodeId;

/// Projects one host snapshot into the immutable UI state.
#[must_use]
pub fn project_host_snapshot(snapshot: &HostSnapshot) -> AppState {
    let mut state = AppState::empty();
    let downloads = &snapshot.downloads;
    state.packages = downloads.packages.clone();
    state.links = downloads.links.clone();

    let linkgrabber = &snapshot.linkgrabber;
    state.linkgrabber.packages = linkgrabber.packages.clone();
    state.linkgrabber.links = linkgrabber
        .links
        .iter()
        .map(|link| (link.id, link.clone()))
        .collect();
    state.linkgrabber.active_jobs = linkgrabber
        .jobs
        .iter()
        .filter(|job| job.finished.is_none())
        .count();

    for (namespace, ns) in &snapshot.config.namespaces {
        for (key, value) in ns.values.iter().chain(ns.unknown.iter()) {
            state
                .config
                .entry(format!("{namespace}.{key}"))
                .or_insert_with(|| value.clone());
        }
    }

    state.accounts = snapshot
        .accounts
        .accounts
        .iter()
        .map(|account| AccountInfo {
            hoster: account.hoster.clone(),
            account_type: account.account_type,
            valid: account.enabled && account.error == rd_core::AccountError::None,
            error: account.error,
            error_string: account.error_string.clone(),
            status_string: account.status.clone(),
            traffic_left: account.traffic_left,
            traffic_max: account.traffic_max,
            traffic_reset_time: account.traffic_reset_time,
            valid_until: account.valid_until,
            tmp_disabled_until: account.tmp_disabled_until,
            concurrent_use_possible: account.concurrent_use_possible,
            supported_hosts: account.supported_hosts.clone(),
            last_checked: Some(account.last_update),
            ..AccountInfo::default()
        })
        .collect();

    let watchdog = &snapshot.watchdog;
    let watchdog_state = serde_json::to_value(watchdog.state).unwrap_or(Value::Null);
    let engine = match watchdog_state.as_str() {
        Some("RUNNING") => EngineState::Running,
        Some("PAUSE") => EngineState::Paused,
        _ => EngineState::Stopped,
    };
    let speed_bps = watchdog
        .active
        .iter()
        .map(|active| active.bytes_per_sec.min(i64::MAX as u64) as i64)
        .sum();
    state.status = HostStatus {
        engine,
        speed_bps,
        crawler_active: state.linkgrabber.active_jobs > 0,
        linkcheck_active: false,
        linkcheck_checks: 0,
        skipped_links: watchdog.pending_normal + watchdog.pending_forced,
        auto_confirm: None,
        reconnect_active: watchdog.reconnect_running,
        clipboard_monitor: state
            .config_value("gui", "ClipboardMonitored")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        silent_mode: state
            .config_value("gui", "silent_mode")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        speed_limiter_active: watchdog.speed_limit > 0
            || state
                .config_value("general", "DownloadSpeedLimitEnabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        global_premium: snapshot.accounts.use_available_accounts,
        always_on_top: state
            .config_value("gui", "always_on_top")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        update_available: false,
    };
    state.has_tray = false;
    state.trash_available = rd_host::trash::available();
    state.loading = false;
    state.revision = downloads
        .version
        .saturating_add(linkgrabber.version)
        .saturating_add(snapshot.config.version);
    state
}

/// Resolved node ids split by owning list.
#[derive(Default)]
struct NodeTargets {
    download_links: Vec<LinkId>,
    download_packages: Vec<PackageId>,
    grabber_links: Vec<LinkId>,
    grabber_packages: Vec<PackageId>,
}

/// [`AppBackend`] backed by a running `rd-host` handle.
pub struct HostBackend {
    host: HostHandle,
    state: watch::Sender<Arc<AppState>>,
    runtime: RuntimeHandle,
    watcher: JoinHandle<()>,
}

impl Drop for HostBackend {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}

impl HostBackend {
    /// Wraps a running host and starts forwarding its snapshot stream.
    #[must_use]
    pub fn new(host: HostHandle, runtime: RuntimeHandle) -> Arc<Self> {
        let initial = Arc::new(project_host_snapshot(&host.snapshot()));
        let (state, _) = watch::channel(initial);
        let mut snapshots = host.subscribe_snapshot();
        let tx = state.clone();
        let watcher = runtime.spawn(async move {
            while snapshots.changed().await.is_ok() {
                let snapshot = snapshots.borrow_and_update().clone();
                tx.send_replace(Arc::new(project_host_snapshot(&snapshot)));
            }
        });
        Arc::new(Self {
            host,
            state,
            runtime,
            watcher,
        })
    }

    fn spawn_host<F>(&self, future: F)
    where
        F: Future<Output = Result<(), rd_host::HostError>> + Send + 'static,
    {
        self.runtime.spawn(async move {
            if let Err(err) = future.await {
                eprintln!("rdownloader: host command failed: {err}");
            }
        });
    }

    fn resolve_nodes(&self, nodes: &[NodeId]) -> NodeTargets {
        let state = self.snapshot();
        let mut targets = NodeTargets::default();
        for node in nodes {
            match *node {
                NodeId::Link(id) => {
                    if state.links.contains_key(&id) {
                        targets.download_links.push(id);
                    } else if state.linkgrabber.links.contains_key(&id) {
                        targets.grabber_links.push(id);
                    }
                }
                NodeId::Package(id) => {
                    if state.packages.iter().any(|pkg| pkg.id == id) {
                        targets.download_packages.push(id);
                    } else if state.linkgrabber.packages.iter().any(|pkg| pkg.id == id) {
                        targets.grabber_packages.push(id);
                    }
                }
            }
        }
        targets
    }

    fn confirm_ids(&self, selection: Option<Vec<NodeId>>) -> Option<Vec<LinkId>> {
        let nodes = selection?;
        let state = self.snapshot();
        let mut ids = Vec::with_capacity(nodes.len());
        for node in nodes {
            match node {
                NodeId::Link(id) => ids.push(id),
                NodeId::Package(package) => ids.extend(
                    state
                        .linkgrabber
                        .links
                        .values()
                        .filter(|link| link.package_id == Some(package))
                        .map(|link| link.id),
                ),
            }
        }
        Some(ids)
    }
}

impl AppBackend for HostBackend {
    fn snapshot(&self) -> Arc<AppState> {
        self.state.borrow().clone()
    }

    fn send(&self, command: UiCommand) -> Result<(), ServiceError> {
        match command {
            UiCommand::AddLinks(request) => {
                let host = self.host.clone();
                self.spawn_host(async move {
                    host.add_links_text(request.text, LinkOrigin::AddLinksDialog)
                        .await
                        .map(|_| ())
                });
                Ok(())
            }
            UiCommand::PasteLinks { text, .. } => {
                let host = self.host.clone();
                self.spawn_host(async move {
                    host.add_links_text(text, LinkOrigin::PasteLinksAction)
                        .await
                        .map(|_| ())
                });
                Ok(())
            }
            UiCommand::ClipboardLinks { text } => {
                let host = self.host.clone();
                self.spawn_host(async move {
                    host.add_links_text(text, LinkOrigin::Clipboard)
                        .await
                        .map(|_| ())
                });
                Ok(())
            }
            UiCommand::AddContainer { input, password } => {
                if let Some(password) = password.as_deref().filter(|p| !p.is_empty()) {
                    self.host
                        .add_extraction_passwords(&[password.to_string()])
                        .map_err(|err| ServiceError::Internal(err.to_string()))?;
                }
                let host = self.host.clone();
                self.spawn_host(async move {
                    if input.contains("://") {
                        host.add_links_text(input, LinkOrigin::AddContainerAction)
                            .await
                            .map(|_| ())
                    } else {
                        host.add_files(&[PathBuf::from(input)], LinkOrigin::AddContainerAction)
                            .await
                            .map(|_| ())
                    }
                });
                Ok(())
            }
            UiCommand::StartDownloads => {
                let host = self.host.clone();
                self.spawn_host(async move { host.start_downloads().await });
                Ok(())
            }
            UiCommand::PauseDownloads => {
                let host = self.host.clone();
                self.spawn_host(async move { host.pause_downloads().await });
                Ok(())
            }
            UiCommand::StopDownloads => {
                let host = self.host.clone();
                self.spawn_host(async move { host.stop_downloads().await });
                Ok(())
            }
            UiCommand::CancelDownloads(nodes) => {
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                    return Err(ServiceError::Internal(
                        "cancel downloads applies to the download list only".to_string(),
                    ));
                }
                let state = self.snapshot();
                let mut link_ids = download_links;
                if !download_packages.is_empty() {
                    link_ids.extend(
                        state
                            .links
                            .values()
                            .filter(|link| download_packages.contains(&link.package_id))
                            .map(|link| link.id),
                    );
                }
                link_ids.retain(|id| state.links.get(id).is_some_and(AppState::is_link_active));
                link_ids.sort_unstable();
                link_ids.dedup();
                if link_ids.is_empty() {
                    return Ok(());
                }
                let host = self.host.clone();
                self.spawn_host(async move { host.cancel_links(link_ids).await });
                Ok(())
            }
            UiCommand::ConfirmLinks(selection) => {
                let has_selection = selection.is_some();
                let ids = self.confirm_ids(selection).unwrap_or_default();
                if has_selection && ids.is_empty() {
                    return Ok(());
                }
                let host = self.host.clone();
                self.spawn_host(async move { host.confirm_crawl(ids).await.map(|_| ()) });
                Ok(())
            }
            UiCommand::SetConfig {
                namespace,
                key,
                value,
            } => self
                .host
                .config_set(&namespace, &key, value)
                .map(|_| ())
                .map_err(|err| ServiceError::Config(err.to_string())),
            UiCommand::ResetConfig { namespace, key } => self
                .host
                .config_service()
                .reset(&namespace, &key)
                .map(|_| ())
                .map_err(|err| ServiceError::Config(err.to_string())),
            UiCommand::SetLinkFilter(enabled) => self
                .host
                .config_set("linkfilter", "LinkFilterEnabled", Value::Bool(enabled))
                .map(|_| ())
                .map_err(|err| ServiceError::Config(err.to_string())),
            UiCommand::Reconnect => self
                .host
                .request_reconnect()
                .map_err(|err| ServiceError::Internal(err.to_string())),
            UiCommand::DeleteSelection {
                nodes,
                delete_files,
                final_selection,
            } => {
                if final_selection {
                    return Err(ServiceError::Internal(
                        "deleting paths outside the list is not exposed by the current rd-host handle"
                            .to_string(),
                    ));
                }
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                let host = self.host.clone();
                self.spawn_host(async move {
                    if !download_links.is_empty() || !download_packages.is_empty() {
                        host.delete_downloads(download_links, download_packages, delete_files)
                            .await?;
                    }
                    if !grabber_links.is_empty() {
                        host.linkgrabber_remove_links(grabber_links).await?;
                    }
                    for package_id in grabber_packages {
                        host.linkgrabber_remove_package(package_id).await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::Rename { node, name } => {
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&[node]);
                if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                    return Err(ServiceError::Internal(
                        "renaming linkgrabber entries is not exposed by the current rd-host handle"
                            .to_string(),
                    ));
                }
                let host = self.host.clone();
                match node {
                    NodeId::Link(id) if download_links.contains(&id) => {
                        self.spawn_host(async move { host.rename_link(id, name).await });
                        Ok(())
                    }
                    NodeId::Package(id) if download_packages.contains(&id) => {
                        self.spawn_host(async move { host.rename_package(id, name).await });
                        Ok(())
                    }
                    _ => Err(ServiceError::NotFound(format!("node {node:?}"))),
                }
            }
            UiCommand::SetPriority { nodes, priority } => {
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                let host = self.host.clone();
                self.spawn_host(async move {
                    if !download_links.is_empty() {
                        host.set_links_priority(download_links, priority).await?;
                    }
                    for package_id in download_packages {
                        host.set_package_priority(package_id, priority).await?;
                    }
                    if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                        host.linkgrabber_set_priority(grabber_links, grabber_packages, priority)
                            .await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::SetEnabled { nodes, enabled } => {
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                let host = self.host.clone();
                self.spawn_host(async move {
                    if !download_links.is_empty() {
                        host.set_links_enabled(download_links, enabled).await?;
                    }
                    if !download_packages.is_empty() {
                        host.set_packages_enabled(download_packages, enabled)
                            .await?;
                    }
                    if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                        host.linkgrabber_set_enabled(grabber_links, grabber_packages, enabled)
                            .await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::SetChunks { nodes, chunks } => {
                let state = self.snapshot();
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                    return Err(ServiceError::Internal(
                        "setting chunks on linkgrabber entries is not exposed by the current rd-host handle"
                            .to_string(),
                    ));
                }
                let mut link_ids = download_links;
                let mut seen: HashSet<LinkId> = link_ids.iter().copied().collect();
                for package_id in &download_packages {
                    for link in state.links.values() {
                        if link.package_id == *package_id && seen.insert(link.id) {
                            link_ids.push(link.id);
                        }
                    }
                }
                let host = self.host.clone();
                self.spawn_host(async move {
                    for id in link_ids {
                        host.set_link_chunks(id, u32::from(chunks)).await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::SetComment { nodes, comment } => {
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                    return Err(ServiceError::Internal(
                        "setting comments on linkgrabber entries is not exposed by the current rd-host handle"
                            .to_string(),
                    ));
                }
                let host = self.host.clone();
                self.spawn_host(async move {
                    for id in download_links {
                        host.set_link_comment(id, comment.clone()).await?;
                    }
                    for package_id in download_packages {
                        host.set_package_comment(package_id, comment.clone())
                            .await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::SetDownloadFolder { nodes, folder } => {
                let state = self.snapshot();
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                    return Err(ServiceError::Internal(
                        "setting folders on linkgrabber entries is not exposed by the current rd-host handle"
                            .to_string(),
                    ));
                }
                let mut package_ids = download_packages;
                for link_id in download_links {
                    if let Some(link) = state.links.get(&link_id) {
                        if !package_ids.contains(&link.package_id) {
                            package_ids.push(link.package_id);
                        }
                    }
                }
                let host = self.host.clone();
                self.spawn_host(async move {
                    for package_id in package_ids {
                        host.set_package_folder(package_id, folder.clone()).await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::ForceDownload(nodes) => {
                let state = self.snapshot();
                let NodeTargets {
                    download_links: mut link_ids,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                for package_id in &download_packages {
                    link_ids.extend(
                        state
                            .links
                            .values()
                            .filter(|link| link.package_id == *package_id)
                            .map(|link| link.id),
                    );
                }
                if link_ids.is_empty() {
                    if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                        return Err(ServiceError::Internal(
                            "force download applies to the download list only".to_string(),
                        ));
                    }
                    return Ok(());
                }
                let host = self.host.clone();
                self.spawn_host(async move {
                    for id in link_ids {
                        host.force_link(id).await?;
                    }
                    Ok(())
                });
                Ok(())
            }
            UiCommand::SetStopMark(nodes) => {
                if nodes.is_empty() {
                    let host = self.host.clone();
                    self.spawn_host(async move { host.set_stop_mark(None).await });
                    return Ok(());
                }
                let state = self.snapshot();
                let NodeTargets {
                    download_links,
                    download_packages,
                    grabber_links,
                    grabber_packages,
                } = self.resolve_nodes(&nodes);
                let link = download_links.first().copied().or_else(|| {
                    download_packages.iter().find_map(|package_id| {
                        state
                            .links
                            .values()
                            .find(|link| link.package_id == *package_id)
                            .map(|link| link.id)
                    })
                });
                let Some(link) = link else {
                    if !grabber_links.is_empty() || !grabber_packages.is_empty() {
                        return Err(ServiceError::Internal(
                            "stop mark applies to the download list only".to_string(),
                        ));
                    }
                    return Ok(());
                };
                let host = self.host.clone();
                self.spawn_host(async move { host.set_stop_mark(Some(link)).await });
                Ok(())
            }
            UiCommand::ClearLinkgrabber => {
                let host = self.host.clone();
                self.spawn_host(async move { host.clear_linkgrabber().await });
                Ok(())
            }
            UiCommand::CleanupLinkgrabber(mode) => {
                let cleanup = match mode {
                    CleanupMode::All => GrabberCleanup::All,
                    CleanupMode::Disabled => GrabberCleanup::Disabled,
                    CleanupMode::Dupes => GrabberCleanup::Dupes,
                    CleanupMode::Offline => GrabberCleanup::Offline,
                    CleanupMode::IncompleteArchives => {
                        return Err(ServiceError::Internal(
                            "incomplete archive cleanup is not exposed by the current rd-host handle"
                                .to_string(),
                        ));
                    }
                };
                let host = self.host.clone();
                self.spawn_host(async move { host.cleanup_linkgrabber(cleanup).await.map(|_| ()) });
                Ok(())
            }
            UiCommand::SetAutoConfirm(enabled) => self
                .host
                .config_set("linkgrabber", "auto_confirm_enabled", Value::Bool(enabled))
                .map(|_| ())
                .map_err(|err| ServiceError::Config(err.to_string())),
            UiCommand::SetAutoStart(enabled) => self
                .host
                .config_set("linkgrabber", "auto_start_enabled", Value::Bool(enabled))
                .map(|_| ())
                .map_err(|err| ServiceError::Config(err.to_string())),
            UiCommand::RequestSnapshot => Ok(()),
            UiCommand::CheckForUpdates => Ok(()),
            UiCommand::OpenDownloadFolder(folder) => {
                if folder.trim().is_empty() {
                    return Err(ServiceError::InvalidInput(
                        "download folder path is empty".to_string(),
                    ));
                }
                let opener = if cfg!(target_os = "windows") {
                    "explorer"
                } else if cfg!(target_os = "macos") {
                    "open"
                } else {
                    "xdg-open"
                };
                std::process::Command::new(opener)
                    .arg(&folder)
                    .spawn()
                    .map(|_| ())
                    .map_err(|err| {
                        ServiceError::Internal(format!("failed to open folder {folder}: {err}"))
                    })
            }
            other => Err(ServiceError::Internal(format!(
                "command is not exposed by the current rd-host handle: {other:?}"
            ))),
        }
    }

    fn subscribe(&self) -> watch::Receiver<Arc<AppState>> {
        self.state.subscribe()
    }

    fn list_subdirectories(
        &self,
        path: String,
    ) -> oneshot::Receiver<Result<Vec<String>, ServiceError>> {
        let (tx, rx) = oneshot::channel();
        let host = self.host.clone();
        self.runtime.spawn_blocking(move || {
            let result = host
                .list_subdirectories(&path)
                .map_err(|err| ServiceError::Internal(err.to_string()));
            let _ = tx.send(result);
        });
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{
        CrawledLink, CrawledPackage, DownloadLink, DownloadPackage, FinalLinkState, LinkStatus,
        PluginId,
    };
    use rd_core::{CrawledPackageKind, JobId, PackageId, Priority};
    use rd_crawler::{JobStatus, LinkGrabberJob, LinkGrabberSnapshot};
    use rd_engine::{ActiveSummary, ListSnapshot, WatchdogSnapshot, WatchdogState};
    use rd_host::{GateState, RuntimeBuilder};
    use serde_json::json;

    fn synthetic_snapshot() -> HostSnapshot {
        let now = 1_700_000_000_000i64;
        let plugin = PluginId::parse("hoster:directhttp").expect("plugin id");
        let mut downloads = ListSnapshot {
            version: 3,
            ..ListSnapshot::default()
        };
        downloads.packages.push(DownloadPackage::new(
            PackageId(1),
            "Pack",
            "/downloads",
            0,
            now,
        ));
        let mut link = DownloadLink::new(
            LinkId(10),
            PackageId(1),
            "https://example.test/a.bin",
            plugin.clone(),
            now,
        );
        link.size = Some(1000);
        link.bytes_loaded = 250;
        downloads.links.insert(link.id, link);

        let mut crawled = CrawledLink::new(LinkId(20), "https://example.test/b.bin", plugin, now);
        crawled.package_id = Some(PackageId(2));
        let linkgrabber = LinkGrabberSnapshot {
            version: 5,
            packages: vec![CrawledPackage::new(
                PackageId(2),
                "Crawled",
                CrawledPackageKind::Normal,
                0,
                now,
            )],
            links: vec![crawled],
            unhandled: Vec::new(),
            flags: Default::default(),
            priorities: Default::default(),
            jobs: vec![LinkGrabberJob {
                id: JobId(1),
                origin: LinkOrigin::AddLinksDialog,
                status: JobStatus::Running,
                total: 1,
                added: 1,
                dupes: 0,
                filtered: 0,
                unhandled: 0,
                auto_confirm: true,
                auto_start: false,
                created: now,
                finished: None,
            }],
            auto_confirm: true,
            auto_start: false,
            save_enabled: true,
        };

        let watchdog = WatchdogSnapshot {
            state: WatchdogState::Running,
            active: vec![ActiveSummary {
                link_id: LinkId(10),
                host: "example.test".to_string(),
                forced: false,
                started_at_ms: now,
                bytes_per_sec: 2048,
            }],
            pending_normal: 2,
            pending_forced: 1,
            reconnect_running: true,
            speed_limit: 1024,
            ..WatchdogSnapshot::default()
        };

        let mut snapshot = HostSnapshot {
            downloads,
            linkgrabber: Arc::new(linkgrabber),
            accounts: Default::default(),
            config: Arc::new(Default::default()),
            watchdog,
            crate_versions: Value::Null,
            gates: GateState {
                home_ready: true,
                config_loaded: true,
                runtime_started: true,
                db_migrated: true,
                plugins_loaded: true,
                api_ready: true,
            },
        };
        {
            let config = Arc::make_mut(&mut snapshot.config);
            config.version = 7;
            let general = config.namespaces.entry("general".to_string()).or_default();
            general
                .values
                .insert("MaxSimultaneDownloads".to_string(), json!(4));
            let gui = config.namespaces.entry("gui".to_string()).or_default();
            gui.values
                .insert("ClipboardMonitored".to_string(), json!(true));
            gui.unknown.insert("LegacyKey".to_string(), json!("kept"));
        }
        snapshot
    }

    #[test]
    fn projection_maps_downloads_linkgrabber_config_and_status() {
        let state = project_host_snapshot(&synthetic_snapshot());
        assert_eq!(state.packages.len(), 1);
        assert_eq!(state.links.len(), 1);
        assert_eq!(state.links[&LinkId(10)].bytes_loaded, 250);
        assert_eq!(state.linkgrabber.packages.len(), 1);
        assert_eq!(state.linkgrabber.links.len(), 1);
        assert_eq!(state.linkgrabber.active_jobs, 1);
        assert_eq!(
            state.config_value("general", "MaxSimultaneDownloads"),
            Some(&json!(4))
        );
        assert_eq!(state.config_value("gui", "LegacyKey"), Some(&json!("kept")));
        assert_eq!(state.status.engine, EngineState::Running);
        assert_eq!(state.status.speed_bps, 2048);
        assert!(state.status.crawler_active);
        assert_eq!(state.status.skipped_links, 3);
        assert!(state.status.reconnect_active);
        assert!(state.status.clipboard_monitor);
        assert!(state.status.speed_limiter_active);
        assert!(state.status.global_premium);
        assert_eq!(state.revision, 3 + 5 + 7);
        assert!(!state.loading);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_backend_maps_commands_to_host_handle() {
        let home = tempfile::tempdir().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.path())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        let backend = HostBackend::new(handle.clone(), tokio::runtime::Handle::current());

        backend
            .send(UiCommand::SetConfig {
                namespace: "general".to_string(),
                key: "MaxSimultaneDownloads".to_string(),
                value: json!(6),
            })
            .expect("set config");
        assert_eq!(
            handle.config_get("general", "MaxSimultaneDownloads"),
            Some(json!(6))
        );

        backend
            .send(UiCommand::ResetConfig {
                namespace: "general".to_string(),
                key: "MaxSimultaneDownloads".to_string(),
            })
            .expect("reset config");
        assert_eq!(
            handle.config_get("general", "MaxSimultaneDownloads"),
            Some(json!(3))
        );

        backend
            .send(UiCommand::SetLinkFilter(false))
            .expect("set link filter");
        assert_eq!(
            handle.config_get("linkfilter", "LinkFilterEnabled"),
            Some(json!(false))
        );

        backend
            .send(UiCommand::AddLinks(crate::bridge::AddLinksRequest {
                text: "not a link".to_string(),
                destination: home.path().to_string_lossy().into_owned(),
                package_name: None,
                archive_password: None,
                download_password: None,
                priority: Priority::Normal,
                comment: None,
                extract: false,
                deep_analyse: false,
                overwrite_packagizer: false,
            }))
            .expect("add links");
        handle
            .wait_crawl_settle(std::time::Duration::from_secs(2))
            .await;

        let engine = handle.engine_handle();
        let package_id = engine
            .add_package(rd_engine::NewPackage {
                name: "Initial".to_string(),
                download_folder: Some(home.path().to_string_lossy().into_owned()),
                priority: None,
                enabled: None,
            })
            .await
            .expect("package");
        let link_id = engine
            .add_links(rd_engine::AddLinks {
                package_id: Some(package_id),
                package: None,
                links: vec![rd_engine::NewLink {
                    url: "http://fixture.test/file.bin".to_string(),
                    name: Some("file.bin".to_string()),
                    plugin_id: None,
                    hoster: None,
                    size: None,
                    final_filename: None,
                    priority: None,
                    enabled: None,
                }],
            })
            .await
            .expect("links")
            .link_ids[0];
        assert!(
            wait_host(&handle, |snapshot| snapshot
                .downloads
                .links
                .contains_key(&link_id))
            .await,
            "host snapshot saw seeded link"
        );
        assert!(
            wait_backend(&backend, |state| state.links.contains_key(&link_id)).await,
            "backend snapshot saw seeded link"
        );

        backend
            .send(UiCommand::CancelDownloads(vec![NodeId::Link(link_id)]))
            .expect("cancel link");
        assert!(handle.snapshot().downloads.links.contains_key(&link_id));

        backend
            .send(UiCommand::SetEnabled {
                nodes: vec![NodeId::Link(link_id)],
                enabled: false,
            })
            .expect("disable link");
        assert!(
            wait_backend(&backend, |state| !state.links[&link_id].enabled).await,
            "link disabled"
        );
        assert!(!handle.snapshot().downloads.links[&link_id].enabled);

        backend
            .send(UiCommand::SetPriority {
                nodes: vec![NodeId::Link(link_id)],
                priority: Priority::High,
            })
            .expect("set priority");
        assert!(
            wait_backend(&backend, |state| state.links[&link_id].priority
                == Priority::High)
            .await,
            "link priority applied"
        );

        backend
            .send(UiCommand::Rename {
                node: NodeId::Link(link_id),
                name: "renamed.bin".to_string(),
            })
            .expect("rename link");
        assert!(
            wait_backend(&backend, |state| {
                state.links[&link_id].name == "renamed.bin"
                    && state.links[&link_id].forced_filename.as_deref() == Some("renamed.bin")
            })
            .await,
            "link renamed"
        );

        backend
            .send(UiCommand::Rename {
                node: NodeId::Package(package_id),
                name: "Renamed Pack".to_string(),
            })
            .expect("rename package");
        assert!(
            wait_backend(&backend, |state| {
                state
                    .packages
                    .iter()
                    .any(|pkg| pkg.id == package_id && pkg.name == "Renamed Pack")
            })
            .await,
            "package renamed"
        );

        backend
            .send(UiCommand::SetChunks {
                nodes: vec![NodeId::Package(package_id)],
                chunks: 3,
            })
            .expect("set package chunks");
        assert!(
            wait_backend(&backend, |state| state.links[&link_id].chunks == 3).await,
            "package chunks applied to child link"
        );

        backend
            .send(UiCommand::SetChunks {
                nodes: vec![NodeId::Link(link_id)],
                chunks: 6,
            })
            .expect("set link chunks");
        assert!(
            wait_backend(&backend, |state| state.links[&link_id].chunks == 6).await,
            "link chunks applied"
        );

        backend
            .send(UiCommand::CheckForUpdates)
            .expect("check for updates");
        assert!(matches!(
            backend.send(UiCommand::OpenDownloadFolder(String::new())),
            Err(ServiceError::InvalidInput(_))
        ));

        backend
            .send(UiCommand::AddContainer {
                input: home.path().join("pack.dlc").to_string_lossy().into_owned(),
                password: Some("secret".to_string()),
            })
            .expect("add container with password");

        backend
            .send(UiCommand::SetComment {
                nodes: vec![NodeId::Link(link_id)],
                comment: Some("note".to_string()),
            })
            .expect("set comment");
        assert!(
            wait_backend(&backend, |state| {
                state.links[&link_id].comment.as_deref() == Some("note")
            })
            .await,
            "link comment applied"
        );

        backend
            .send(UiCommand::SetDownloadFolder {
                nodes: vec![NodeId::Package(package_id)],
                folder: "/downloads/alt".to_string(),
            })
            .expect("set folder");
        assert!(
            wait_backend(&backend, |state| {
                state
                    .packages
                    .iter()
                    .any(|pkg| pkg.id == package_id && pkg.download_folder == "/downloads/alt")
            })
            .await,
            "package folder applied"
        );

        backend
            .send(UiCommand::ForceDownload(vec![NodeId::Link(link_id)]))
            .expect("force link");
        assert!(
            wait_host(&handle, |snapshot| snapshot
                .watchdog
                .forced_links
                .contains(&link_id))
            .await,
            "link forced"
        );

        backend
            .send(UiCommand::SetStopMark(vec![NodeId::Link(link_id)]))
            .expect("stop mark");
        assert!(
            wait_host(&handle, |snapshot| snapshot.watchdog.stop_mark
                == Some(link_id))
            .await,
            "stop mark set"
        );

        backend
            .send(UiCommand::DeleteSelection {
                nodes: vec![NodeId::Link(link_id)],
                delete_files: false,
                final_selection: false,
            })
            .expect("delete link");
        assert!(
            wait_backend(&backend, |state| !state.links.contains_key(&link_id)).await,
            "link removed"
        );

        let unsupported = backend.send(UiCommand::DeleteSelection {
            nodes: vec![NodeId::Package(package_id)],
            delete_files: false,
            final_selection: true,
        });
        assert!(matches!(unsupported, Err(ServiceError::Internal(_))));

        assert!(backend.send(UiCommand::ClearLinkgrabber).is_ok());

        drop(backend);
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_backend_cancel_rejects_grabber_nodes() {
        let home = tempfile::tempdir().expect("temp home");
        let host = RuntimeBuilder::new()
            .home(home.path())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        let backend = HostBackend::new(handle.clone(), tokio::runtime::Handle::current());
        handle
            .add_links_text(
                "http://fixture.test/grabber.bin",
                LinkOrigin::AddLinksDialog,
            )
            .await
            .expect("add grabber link");
        handle
            .wait_crawl_settle(std::time::Duration::from_secs(2))
            .await;
        assert!(
            wait_backend(&backend, |state| !state.linkgrabber.links.is_empty()).await,
            "grabber link present"
        );
        let grabber_id = *backend
            .snapshot()
            .linkgrabber
            .links
            .keys()
            .next()
            .expect("grabber id");
        let error = backend
            .send(UiCommand::CancelDownloads(vec![NodeId::Link(grabber_id)]))
            .expect_err("grabber node rejected");
        assert!(matches!(error, ServiceError::Internal(_)));
        drop(backend);
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    struct XdgDataHomeGuard(Option<std::ffi::OsString>);

    impl Drop for XdgDataHomeGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => std::env::set_var("XDG_DATA_HOME", value),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_backend_delete_selection_trashes_finished_files() {
        let home = tempfile::tempdir().expect("temp home");
        let data_home = tempfile::tempdir().expect("temp data home");
        let _guard = XdgDataHomeGuard(std::env::var_os("XDG_DATA_HOME"));
        std::env::set_var("XDG_DATA_HOME", data_home.path());

        let dl_folder = home.path().join("downloads");
        std::fs::create_dir_all(&dl_folder).expect("downloads folder");
        let host = RuntimeBuilder::new()
            .home(home.path())
            .build()
            .await
            .expect("host starts");
        let handle = host.handle();
        let backend = HostBackend::new(handle.clone(), tokio::runtime::Handle::current());
        let engine = handle.engine_handle();
        let package_id = engine
            .add_package(rd_engine::NewPackage {
                name: "Finished".to_string(),
                download_folder: Some(dl_folder.to_string_lossy().into_owned()),
                priority: None,
                enabled: None,
            })
            .await
            .expect("package");
        let ids = engine
            .add_links(rd_engine::AddLinks {
                package_id: Some(package_id),
                package: None,
                links: vec![
                    rd_engine::NewLink {
                        url: "http://fixture.test/a.bin".to_string(),
                        name: Some("a.bin".to_string()),
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: None,
                    },
                    rd_engine::NewLink {
                        url: "http://fixture.test/b.bin".to_string(),
                        name: Some("b.bin".to_string()),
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
            .expect("links")
            .link_ids;
        let first = ids[0];
        let second = ids[1];
        for (id, filename) in [(first, "final-a.bin"), (second, "final-b.bin")] {
            std::fs::write(dl_folder.join(filename), b"bytes").expect("seed file");
            let mut link = engine
                .list_handle()
                .get_link(id)
                .await
                .expect("get link")
                .expect("link exists");
            link.final_state = Some(FinalLinkState::Finished);
            link.status = LinkStatus::FINISHED;
            link.final_filename = Some(filename.to_string());
            engine
                .list_handle()
                .update_link(link, rd_engine::RangeUpdate::Keep)
                .await
                .expect("update link");
        }
        assert!(
            wait_host(&handle, |snapshot| snapshot
                .downloads
                .links
                .values()
                .all(|link| link.final_state.is_some()))
            .await,
            "finished links visible"
        );
        assert!(
            wait_backend(&backend, |state| state.links.contains_key(&first)
                && state.links.contains_key(&second))
            .await,
            "backend shows finished links before delete"
        );

        backend
            .send(UiCommand::DeleteSelection {
                nodes: vec![NodeId::Link(first)],
                delete_files: true,
                final_selection: false,
            })
            .expect("delete with files");
        assert!(
            wait_backend(&backend, |state| !state.links.contains_key(&first)).await,
            "first link removed"
        );
        assert!(
            !dl_folder.join("final-a.bin").exists(),
            "original file moved to trash"
        );
        assert_eq!(
            std::fs::read(data_home.path().join("Trash/files/final-a.bin")).expect("trashed file"),
            b"bytes"
        );

        backend
            .send(UiCommand::DeleteSelection {
                nodes: vec![NodeId::Link(second)],
                delete_files: false,
                final_selection: false,
            })
            .expect("delete without files");
        assert!(
            wait_backend(&backend, |state| !state.links.contains_key(&second)).await,
            "second link removed"
        );
        assert!(
            dl_folder.join("final-b.bin").exists(),
            "file kept without delete_files"
        );

        drop(backend);
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_backend_lists_subdirectories_from_host() {
        let home = tempfile::tempdir().expect("temp home");
        let folders = home.path().join("folders");
        std::fs::create_dir_all(folders.join("Alpha")).expect("Alpha");
        std::fs::create_dir_all(folders.join("beta")).expect("beta");
        std::fs::write(folders.join("file.txt"), b"x").expect("file");
        let host = RuntimeBuilder::new()
            .home(home.path())
            .build()
            .await
            .expect("host starts");
        let backend = HostBackend::new(host.handle(), tokio::runtime::Handle::current());

        let listing = backend
            .list_subdirectories(folders.to_string_lossy().into_owned())
            .await
            .expect("receiver")
            .expect("listing");
        assert_eq!(listing, vec!["Alpha".to_string(), "beta".to_string()]);

        let missing = backend
            .list_subdirectories(folders.join("missing").to_string_lossy().into_owned())
            .await
            .expect("receiver");
        assert!(missing.is_err());

        drop(backend);
        let report = host.shutdown().await;
        assert!(report.clean, "{report:?}");
    }

    async fn wait_backend(backend: &HostBackend, predicate: impl Fn(&AppState) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if predicate(&backend.snapshot()) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    async fn wait_host(handle: &HostHandle, predicate: impl Fn(&HostSnapshot) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if predicate(&handle.snapshot()) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}
