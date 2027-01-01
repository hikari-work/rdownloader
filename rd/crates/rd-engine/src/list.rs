//! `DownloadListService`: single owner of the download package/link tree, display
//! order, structural mutations and debounced persistence
//! (docs/rust-gpui/06-download-engine.md §1, 05-persistence-and-migration.md §4.2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rd_core::domain::{host_from_url, DownloadLink, DownloadPackage};
use rd_core::{
    topics, Clock, EventBus, IdGen, LinkId, LinkStatus, PackageId, PluginId, Priority,
    ServiceError, SharedClock, SystemClock,
};
use rd_store::{LinkRecord, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Structural save coalescing window (doc 05 §4.2: flush <= 500 ms).
pub const STRUCTURAL_FLUSH_DELAY: Duration = Duration::from_millis(500);

/// New package request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPackage {
    /// Package name.
    pub name: String,
    /// Optional target folder; empty means the engine default.
    #[serde(default)]
    pub download_folder: Option<String>,
    /// Package priority override.
    #[serde(default)]
    pub priority: Option<Priority>,
    /// Enabled override.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// New link request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewLink {
    /// Target URL.
    pub url: String,
    /// Optional display/file name.
    #[serde(default)]
    pub name: Option<String>,
    /// Plugin id; defaults to `hoster:directhttp`.
    #[serde(default)]
    pub plugin_id: Option<PluginId>,
    /// Hoster override; derived from the URL when absent.
    #[serde(default)]
    pub hoster: Option<String>,
    /// Known file size.
    #[serde(default)]
    pub size: Option<i64>,
    /// Preferred final filename.
    #[serde(default)]
    pub final_filename: Option<String>,
    /// Link priority.
    #[serde(default)]
    pub priority: Option<Priority>,
    /// Enabled flag.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request to add links, optionally into an existing or brand-new package.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddLinks {
    /// Existing package id to append to; takes precedence over `package`.
    #[serde(default)]
    pub package_id: Option<PackageId>,
    /// New package to create when `package_id` is None.
    #[serde(default)]
    pub package: Option<NewPackage>,
    /// Links to add.
    #[serde(default)]
    pub links: Vec<NewLink>,
}

/// Result of adding links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddLinksResult {
    /// Package the links were added into.
    pub package_id: PackageId,
    /// Created link ids in order.
    pub link_ids: Vec<LinkId>,
}

/// Resume-range persistence directive for link updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeUpdate {
    /// Keep stored ranges unchanged.
    Keep,
    /// Clear stored ranges (finished / no partial file).
    Clear,
    /// Replace stored ranges.
    Set(Vec<(u64, u64)>),
}

/// Immutable list view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListSnapshot {
    /// Monotonic snapshot version.
    pub version: u64,
    /// Packages in display order.
    pub packages: Vec<DownloadPackage>,
    /// Links by id.
    pub links: BTreeMap<LinkId, DownloadLink>,
    /// Ordered link ids per package.
    pub link_order: BTreeMap<PackageId, Vec<LinkId>>,
}

impl ListSnapshot {
    /// Find a package by id.
    #[must_use]
    pub fn package(&self, id: PackageId) -> Option<&DownloadPackage> {
        self.packages.iter().find(|p| p.id == id)
    }

    /// Links of a package in display order.
    #[must_use]
    pub fn links_in_package(&self, id: PackageId) -> Vec<&DownloadLink> {
        self.link_order
            .get(&id)
            .map(|ids| ids.iter().filter_map(|id| self.links.get(id)).collect())
            .unwrap_or_default()
    }

    /// All links in package order then package-internal order.
    #[must_use]
    pub fn ordered_links(&self) -> Vec<&DownloadLink> {
        let mut out = Vec::with_capacity(self.links.len());
        for pkg in &self.packages {
            if let Some(ids) = self.link_order.get(&pkg.id) {
                for id in ids {
                    if let Some(link) = self.links.get(id) {
                        out.push(link);
                    }
                }
            }
        }
        out
    }

    /// Ordered link ids.
    #[must_use]
    pub fn ordered_ids(&self) -> Vec<LinkId> {
        self.ordered_links().into_iter().map(|l| l.id).collect()
    }

    /// Package download folder, when set.
    #[must_use]
    pub fn folder_for(&self, package_id: PackageId) -> Option<&str> {
        self.package(package_id)
            .map(|p| p.download_folder.as_str())
            .filter(|f| !f.is_empty())
    }
}

/// Read-only link source consumed by scheduling subsystems.
pub trait LinkProvider: Send + Sync {
    /// All links in display order.
    fn links(&self) -> Vec<DownloadLink>;
    /// Effective package priority fallback for default-priority links.
    fn package_priority(&self, _package_id: PackageId) -> Priority {
        Priority::Normal
    }
    /// Package enabled flag (defaults true for unknown packages).
    fn package_enabled(&self, _package_id: PackageId) -> bool {
        true
    }
    /// Package folder override, when configured.
    fn folder_for(&self, _package_id: PackageId) -> Option<String> {
        None
    }
}

/// Persistence backend for the list service.
pub trait ListPersistence: Send + Sync {
    /// Load packages and link records at startup.
    fn load(&self) -> Result<(Vec<DownloadPackage>, Vec<LinkRecord>), ServiceError>;
    /// Insert or update a package.
    fn upsert_package(&self, pkg: &DownloadPackage) -> Result<(), ServiceError>;
    /// Delete a package (links are cascaded by the store).
    fn delete_package(&self, id: PackageId) -> Result<(), ServiceError>;
    /// Insert or update a link (preserving stored ranges and position).
    fn upsert_link(&self, link: &DownloadLink) -> Result<(), ServiceError>;
    /// Delete a link row.
    fn delete_link(&self, id: LinkId) -> Result<(), ServiceError>;
    /// Rewrite package display positions.
    fn reorder_packages(&self, ordered: &[PackageId]) -> Result<(), ServiceError>;
    /// Rewrite in-package link display positions.
    fn reorder_links(&self, package_id: PackageId, ordered: &[LinkId]) -> Result<(), ServiceError>;
    /// Update progress/ranges for one link.
    fn update_progress(
        &self,
        id: LinkId,
        bytes_loaded: i64,
        status: LinkStatus,
        ranges: Option<&[(u64, u64)]>,
    ) -> Result<(), ServiceError>;
}

fn store_err(err: rd_store::StoreError) -> ServiceError {
    ServiceError::Storage(err.to_string())
}

/// [`ListPersistence`] backed by the shared `rd-store` handle.
#[derive(Clone)]
pub struct StorePersistence {
    store: Arc<Store>,
}

impl StorePersistence {
    /// Wrap a store handle.
    #[must_use]
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

impl ListPersistence for StorePersistence {
    fn load(&self) -> Result<(Vec<DownloadPackage>, Vec<LinkRecord>), ServiceError> {
        let packages = self.store.list_packages().map_err(store_err)?;
        let mut records = Vec::new();
        for link in self.store.list_all_links().map_err(store_err)? {
            if let Some(rec) = self.store.get_link_record(link.id).map_err(store_err)? {
                records.push(rec);
            }
        }
        Ok((packages, records))
    }

    fn upsert_package(&self, pkg: &DownloadPackage) -> Result<(), ServiceError> {
        self.store.upsert_package(pkg).map_err(store_err)
    }

    fn delete_package(&self, id: PackageId) -> Result<(), ServiceError> {
        self.store.delete_package(id).map_err(store_err)
    }

    fn upsert_link(&self, link: &DownloadLink) -> Result<(), ServiceError> {
        self.store.upsert_link(link).map_err(store_err)
    }

    fn delete_link(&self, id: LinkId) -> Result<(), ServiceError> {
        self.store.delete_link(id).map_err(store_err)
    }

    fn reorder_packages(&self, ordered: &[PackageId]) -> Result<(), ServiceError> {
        self.store.reorder_packages(ordered).map_err(store_err)
    }

    fn reorder_links(&self, package_id: PackageId, ordered: &[LinkId]) -> Result<(), ServiceError> {
        self.store
            .reorder_links(package_id, ordered)
            .map_err(store_err)
    }

    fn update_progress(
        &self,
        id: LinkId,
        bytes_loaded: i64,
        status: LinkStatus,
        ranges: Option<&[(u64, u64)]>,
    ) -> Result<(), ServiceError> {
        self.store
            .update_link_progress(id, bytes_loaded, status, ranges)
            .map_err(store_err)
    }
}

/// Dependencies for [`DownloadListService::spawn`].
pub struct ListDeps {
    /// Optional persistent backend.
    pub persistence: Option<Arc<dyn ListPersistence>>,
    /// Event bus for list/package topics.
    pub events: Arc<EventBus>,
    /// Clock for timestamps.
    pub clock: SharedClock,
    /// Id generator for new packages and links.
    pub ids: Arc<dyn IdGen>,
    /// Default download folder used when creating packages.
    pub default_folder: String,
}

impl ListDeps {
    /// Minimal in-memory deps (no persistence, system clock, sequential ids).
    #[must_use]
    pub fn memory(events: Arc<EventBus>) -> Self {
        Self {
            persistence: None,
            events,
            clock: Arc::new(SystemClock),
            ids: Arc::new(rd_core::SeqIdGen::seeded(1)),
            default_folder: std::env::temp_dir().to_string_lossy().into_owned(),
        }
    }
}

/// Handle to the download-list owner task.
#[derive(Clone)]
pub struct DownloadListHandle {
    tx: mpsc::Sender<ListCommand>,
    watch: watch::Receiver<ListSnapshot>,
    clock: SharedClock,
}

impl std::fmt::Debug for DownloadListHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DownloadListHandle")
    }
}

impl DownloadListHandle {
    /// Latest snapshot (cheap clone from the watch channel).
    #[must_use]
    pub fn snapshot(&self) -> ListSnapshot {
        self.watch.borrow().clone()
    }

    /// Subscribe to snapshot updates.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ListSnapshot> {
        self.watch.clone()
    }

    /// Current clock.
    #[must_use]
    pub fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    async fn request<R>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<R, ServiceError>>) -> ListCommand,
    ) -> Result<R, ServiceError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(build(tx))
            .await
            .map_err(|_| ServiceError::Shutdown)?;
        rx.await.map_err(|_| ServiceError::Shutdown)?
    }

    /// Create a package.
    pub async fn add_package(&self, pkg: NewPackage) -> Result<PackageId, ServiceError> {
        self.request(|reply| ListCommand::AddPackage { pkg, reply })
            .await
    }

    /// Add links into an existing or new package.
    pub async fn add_links(&self, req: AddLinks) -> Result<AddLinksResult, ServiceError> {
        self.request(|reply| ListCommand::AddLinks {
            req: Box::new(req),
            reply,
        })
        .await
    }

    /// Confirm crawled links into the download list (crawler handoff).
    pub async fn confirm_crawled(
        &self,
        links: Vec<DownloadLink>,
    ) -> Result<Vec<LinkId>, ServiceError> {
        self.request(|reply| ListCommand::ConfirmCrawled { links, reply })
            .await
    }

    /// Remove links.
    pub async fn remove_links(&self, ids: Vec<LinkId>) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::RemoveLinks { ids, reply })
            .await
    }

    /// Remove packages and their links.
    pub async fn remove_packages(&self, ids: Vec<PackageId>) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::RemovePackages { ids, reply })
            .await
    }

    /// Enable/disable packages and links.
    pub async fn set_enabled(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        enabled: bool,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetEnabled {
            packages,
            links,
            enabled,
            reply,
        })
        .await
    }

    /// Set package and link priorities.
    pub async fn set_priority(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        priority: Priority,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetPriority {
            packages,
            links,
            priority,
            reply,
        })
        .await
    }

    /// Change a package download folder.
    pub async fn set_folder(
        &self,
        package_id: PackageId,
        folder: String,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetFolder {
            package_id,
            folder,
            reply,
        })
        .await
    }

    /// Rename a link; when the final filename is unset the forced filename follows.
    pub async fn rename_link(&self, id: LinkId, name: String) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::RenameLink { id, name, reply })
            .await
    }

    /// Set or clear a link comment.
    pub async fn set_link_comment(
        &self,
        id: LinkId,
        comment: Option<String>,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetLinkComment { id, comment, reply })
            .await
    }

    /// Set a link chunk count.
    pub async fn set_link_chunks(&self, id: LinkId, chunks: u32) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetLinkChunks { id, chunks, reply })
            .await
    }

    /// Rename a package.
    pub async fn rename_package(&self, id: PackageId, name: String) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::RenamePackage { id, name, reply })
            .await
    }

    /// Set or clear a package comment.
    pub async fn set_package_comment(
        &self,
        id: PackageId,
        comment: Option<String>,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::SetPackageComment { id, comment, reply })
            .await
    }

    /// Move links into another package, keeping ids and progress.
    pub async fn move_links(
        &self,
        links: Vec<LinkId>,
        package_id: PackageId,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::MoveLinks {
            links,
            package_id,
            reply,
        })
        .await
    }

    /// Reopen finished/failed/skipped packages or links for another run.
    pub async fn reopen(
        &self,
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::Reopen {
            packages,
            links,
            reply,
        })
        .await
    }

    /// Get one link.
    pub async fn get_link(&self, id: LinkId) -> Result<Option<DownloadLink>, ServiceError> {
        self.request(|reply| ListCommand::GetLink { id, reply })
            .await
    }

    /// Apply a task result to a link (state + ranges + persistence).
    pub async fn update_link(
        &self,
        link: DownloadLink,
        ranges: RangeUpdate,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::UpdateLink {
            link: Box::new(link),
            ranges,
            reply,
        })
        .await
    }

    /// Record volatile progress for a link.
    pub async fn update_progress(
        &self,
        link_id: LinkId,
        bytes_loaded: i64,
        status: LinkStatus,
        ranges: Option<Vec<(u64, u64)>>,
    ) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::UpdateProgress {
            link_id,
            bytes_loaded,
            status,
            ranges,
            reply,
        })
        .await
    }

    /// Force a debounced write to run now.
    pub async fn flush(&self) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::Flush { reply }).await
    }

    /// Flush and stop the owner task.
    pub async fn shutdown(&self) -> Result<(), ServiceError> {
        self.request(|reply| ListCommand::Shutdown { reply }).await
    }
}

impl LinkProvider for DownloadListHandle {
    fn links(&self) -> Vec<DownloadLink> {
        self.snapshot()
            .ordered_links()
            .into_iter()
            .cloned()
            .collect()
    }

    fn package_priority(&self, package_id: PackageId) -> Priority {
        self.snapshot()
            .package(package_id)
            .map(|p| p.priority)
            .unwrap_or_default()
    }

    fn package_enabled(&self, package_id: PackageId) -> bool {
        self.snapshot()
            .package(package_id)
            .is_some_and(|p| p.enabled)
    }

    fn folder_for(&self, package_id: PackageId) -> Option<String> {
        self.snapshot().folder_for(package_id).map(str::to_string)
    }
}

/// Download list owner; spawn with [`DownloadListService::spawn`].
pub struct DownloadListService;

impl DownloadListService {
    /// Spawn the owner task, returning its handle and join handle.
    pub fn spawn(deps: ListDeps) -> (DownloadListHandle, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(256);
        let (watch_tx, watch_rx) = watch::channel(ListSnapshot::default());
        let mut state = ListState::new(deps);
        state.load();
        let initial_snapshot = state.snapshot();
        let _ = watch_tx.send(initial_snapshot);
        let clock = state.deps.clock.clone();
        let handle = DownloadListHandle {
            tx,
            watch: watch_rx,
            clock,
        };
        let join = tokio::spawn(async move {
            state.run(rx, watch_tx).await;
        });
        (handle, join)
    }
}

enum ListCommand {
    AddPackage {
        pkg: NewPackage,
        reply: oneshot::Sender<Result<PackageId, ServiceError>>,
    },
    AddLinks {
        req: Box<AddLinks>,
        reply: oneshot::Sender<Result<AddLinksResult, ServiceError>>,
    },
    ConfirmCrawled {
        links: Vec<DownloadLink>,
        reply: oneshot::Sender<Result<Vec<LinkId>, ServiceError>>,
    },
    RemoveLinks {
        ids: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    RemovePackages {
        ids: Vec<PackageId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetEnabled {
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        enabled: bool,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetPriority {
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        priority: Priority,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetFolder {
        package_id: PackageId,
        folder: String,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    RenameLink {
        id: LinkId,
        name: String,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetLinkComment {
        id: LinkId,
        comment: Option<String>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetLinkChunks {
        id: LinkId,
        chunks: u32,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    RenamePackage {
        id: PackageId,
        name: String,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    SetPackageComment {
        id: PackageId,
        comment: Option<String>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    MoveLinks {
        links: Vec<LinkId>,
        package_id: PackageId,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Reopen {
        packages: Vec<PackageId>,
        links: Vec<LinkId>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    GetLink {
        id: LinkId,
        reply: oneshot::Sender<Result<Option<DownloadLink>, ServiceError>>,
    },
    UpdateLink {
        link: Box<DownloadLink>,
        ranges: RangeUpdate,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    UpdateProgress {
        link_id: LinkId,
        bytes_loaded: i64,
        status: LinkStatus,
        ranges: Option<Vec<(u64, u64)>>,
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Flush {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
}

#[derive(Debug, Clone)]
struct ProgressRecord {
    bytes_loaded: i64,
    status: LinkStatus,
    ranges: Option<Vec<(u64, u64)>>,
}

struct ListState {
    deps: ListDeps,
    packages: BTreeMap<PackageId, DownloadPackage>,
    links: BTreeMap<LinkId, DownloadLink>,
    link_order: BTreeMap<PackageId, Vec<LinkId>>,
    version: u64,
    dirty_packages: BTreeSet<PackageId>,
    dirty_links: BTreeSet<LinkId>,
    deleted_packages: BTreeSet<PackageId>,
    deleted_links: BTreeSet<LinkId>,
    reorder_packages: bool,
    reorder_links: BTreeSet<PackageId>,
    progress_dirty: BTreeMap<LinkId, ProgressRecord>,
    flush_at: Option<Instant>,
    packages_changed: BTreeSet<PackageId>,
}

impl ListState {
    fn new(deps: ListDeps) -> Self {
        Self {
            deps,
            packages: BTreeMap::new(),
            links: BTreeMap::new(),
            link_order: BTreeMap::new(),
            version: 0,
            dirty_packages: BTreeSet::new(),
            dirty_links: BTreeSet::new(),
            deleted_packages: BTreeSet::new(),
            deleted_links: BTreeSet::new(),
            reorder_packages: false,
            reorder_links: BTreeSet::new(),
            progress_dirty: BTreeMap::new(),
            flush_at: None,
            packages_changed: BTreeSet::new(),
        }
    }

    fn load(&mut self) {
        let Some(persistence) = self.deps.persistence.clone() else {
            return;
        };
        match persistence.load() {
            Ok((packages, records)) => {
                for pkg in packages {
                    self.link_order.entry(pkg.id).or_default();
                    self.packages.insert(pkg.id, pkg);
                }
                let mut ordered = records;
                ordered.sort_by_key(|r| (r.link.package_id, r.position, r.link.id));
                for rec in ordered {
                    let pkg_id = rec.link.package_id;
                    if !self.packages.contains_key(&pkg_id) {
                        let name = format!("Package {}", pkg_id.0);
                        let pkg = DownloadPackage::new(
                            pkg_id,
                            name,
                            self.deps.default_folder.clone(),
                            self.packages.len() as u32,
                            self.deps.clock.now_ms(),
                        );
                        self.packages.insert(pkg_id, pkg);
                    }
                    let link_id = rec.link.id;
                    self.links.insert(link_id, rec.link);
                    self.link_order.entry(pkg_id).or_default().push(link_id);
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to load download list from store");
            }
        }
    }

    fn now_ms(&self) -> i64 {
        self.deps.clock.now_ms()
    }

    fn next_package_order(&self) -> u32 {
        self.packages
            .values()
            .map(|p| p.order)
            .max()
            .map_or(0, |m| m.saturating_add(1))
    }

    fn snapshot(&self) -> ListSnapshot {
        let mut packages: Vec<DownloadPackage> = self.packages.values().cloned().collect();
        packages.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
        let mut link_order = BTreeMap::new();
        for pkg in &packages {
            link_order.insert(
                pkg.id,
                self.link_order.get(&pkg.id).cloned().unwrap_or_default(),
            );
        }
        ListSnapshot {
            version: self.version,
            packages,
            links: self.links.clone(),
            link_order,
        }
    }

    fn mark_flush(&mut self) {
        if self.flush_at.is_none() {
            self.flush_at = Some(Instant::now() + STRUCTURAL_FLUSH_DELAY);
        }
    }

    fn create_package(&mut self, req: NewPackage) -> PackageId {
        let id = self.deps.ids.next_package();
        let now = self.now_ms();
        let mut pkg = DownloadPackage::new(
            id,
            req.name,
            req.download_folder
                .unwrap_or_else(|| self.deps.default_folder.clone()),
            self.next_package_order(),
            now,
        );
        if let Some(priority) = req.priority {
            pkg.priority = priority;
        }
        if let Some(enabled) = req.enabled {
            pkg.enabled = enabled;
        }
        self.packages.insert(id, pkg);
        self.link_order.entry(id).or_default();
        self.reorder_packages = true;
        self.deleted_packages.remove(&id);
        self.dirty_packages.insert(id);
        self.packages_changed.insert(id);
        self.mark_flush();
        id
    }

    fn resolve_package(&mut self, req: &AddLinks) -> Result<PackageId, ServiceError> {
        if let Some(id) = req.package_id {
            if !self.packages.contains_key(&id) {
                return Err(ServiceError::NotFound(format!("package {}", id)));
            }
            return Ok(id);
        }
        if let Some(pkg) = &req.package {
            return Ok(self.create_package(pkg.clone()));
        }
        let name = req
            .links
            .iter()
            .filter_map(|l| l.hoster.clone().or_else(|| host_from_url(&l.url)))
            .next()
            .unwrap_or_else(|| "Downloads".to_string());
        Ok(self.create_package(NewPackage {
            name,
            download_folder: None,
            priority: None,
            enabled: None,
        }))
    }

    fn build_link(&mut self, package_id: PackageId, req: &NewLink) -> DownloadLink {
        let now = self.now_ms();
        let id = self.deps.ids.next_link();
        let hoster = req
            .hoster
            .clone()
            .or_else(|| host_from_url(&req.url))
            .unwrap_or_default();
        let plugin_id = req
            .plugin_id
            .clone()
            .unwrap_or_else(|| PluginId::hoster("directhttp"));
        let mut link = DownloadLink::new(id, package_id, req.url.clone(), plugin_id, now);
        if let Some(name) = &req.name {
            link.name = name.clone();
        }
        if !hoster.is_empty() {
            link.hoster = hoster;
        }
        link.size = req.size;
        link.final_filename = req.final_filename.clone();
        if let Some(priority) = req.priority {
            link.priority = priority;
        }
        if let Some(enabled) = req.enabled {
            link.enabled = enabled;
        }
        link
    }

    fn insert_link(&mut self, link: DownloadLink) {
        let pkg_id = link.package_id;
        let id = link.id;
        self.link_order.entry(pkg_id).or_default().push(id);
        self.links.insert(id, link);
        self.deleted_links.remove(&id);
        self.reorder_links.insert(pkg_id);
        self.dirty_links.insert(id);
        self.packages_changed.insert(pkg_id);
        self.mark_flush();
    }

    fn flush(&mut self) -> Result<(), ServiceError> {
        let Some(persistence) = self.deps.persistence.clone() else {
            self.dirty_packages.clear();
            self.dirty_links.clear();
            self.deleted_packages.clear();
            self.deleted_links.clear();
            self.reorder_packages = false;
            self.reorder_links.clear();
            self.progress_dirty.clear();
            self.flush_at = None;
            return Ok(());
        };
        let mut first_error: Option<ServiceError> = None;
        let mut record_err = |err: ServiceError| {
            if first_error.is_none() {
                first_error = Some(err);
            } else {
                tracing::warn!(error = %err, "download list persist failed");
            }
        };

        for id in std::mem::take(&mut self.deleted_links) {
            if let Err(err) = persistence.delete_link(id) {
                self.deleted_links.insert(id);
                record_err(err);
            }
        }
        for id in std::mem::take(&mut self.deleted_packages) {
            if let Err(err) = persistence.delete_package(id) {
                self.deleted_packages.insert(id);
                record_err(err);
            }
        }
        for id in std::mem::take(&mut self.dirty_packages) {
            if let Some(pkg) = self.packages.get(&id) {
                if let Err(err) = persistence.upsert_package(pkg) {
                    self.dirty_packages.insert(id);
                    record_err(err);
                }
            }
        }
        if self.reorder_packages {
            let ordered: Vec<PackageId> = self.snapshot().packages.iter().map(|p| p.id).collect();
            match persistence.reorder_packages(&ordered) {
                Ok(()) => self.reorder_packages = false,
                Err(err) => record_err(err),
            }
        }
        for id in std::mem::take(&mut self.dirty_links) {
            if let Some(link) = self.links.get(&id) {
                if let Err(err) = persistence.upsert_link(link) {
                    self.dirty_links.insert(id);
                    record_err(err);
                }
            }
        }
        for pkg_id in std::mem::take(&mut self.reorder_links) {
            let ordered = self.link_order.get(&pkg_id).cloned().unwrap_or_default();
            if let Err(err) = persistence.reorder_links(pkg_id, &ordered) {
                self.reorder_links.insert(pkg_id);
                record_err(err);
            }
        }
        let progress = std::mem::take(&mut self.progress_dirty);
        for (id, rec) in progress {
            if self.links.contains_key(&id) {
                if let Err(err) = persistence.update_progress(
                    id,
                    rec.bytes_loaded,
                    rec.status,
                    rec.ranges.as_deref(),
                ) {
                    self.progress_dirty.insert(id, rec);
                    record_err(err);
                }
            }
        }
        match first_error {
            Some(err) => {
                self.flush_at = Some(Instant::now() + Duration::from_millis(100));
                Err(err)
            }
            None => {
                self.flush_at = None;
                Ok(())
            }
        }
    }

    async fn run(
        &mut self,
        mut rx: mpsc::Receiver<ListCommand>,
        watch_tx: watch::Sender<ListSnapshot>,
    ) {
        loop {
            let deadline = self.flush_at;
            let flush_fut = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(cmd) => {
                            if self.handle_command(cmd, &watch_tx) {
                                break;
                            }
                        }
                        None => {
                            let _ = self.flush();
                            break;
                        }
                    }
                }
                _ = flush_fut => {
                    if let Err(err) = self.flush() {
                        tracing::warn!(error = %err, "download list flush failed");
                    }
                }
            }
        }
    }

    fn bump(&mut self, watch_tx: &watch::Sender<ListSnapshot>) {
        self.version = self.version.wrapping_add(1);
        let _ = watch_tx.send(self.snapshot());
    }

    fn emit_changes(&mut self) {
        let version = self.version;
        let packages: Vec<u64> = self.packages_changed.iter().map(|id| id.0).collect();
        self.deps.events.publish_simple(
            topics::DOWNLOADS_LIST_CHANGED,
            json!({ "version": version, "packages": packages }),
        );
        for id in packages {
            self.deps.events.publish_simple(
                topics::DOWNLOADS_PACKAGE_UPDATED,
                json!({ "package_id": id, "version": version }),
            );
        }
        self.packages_changed.clear();
    }

    fn handle_command(&mut self, cmd: ListCommand, watch_tx: &watch::Sender<ListSnapshot>) -> bool {
        match cmd {
            ListCommand::AddPackage { pkg, reply } => {
                let id = self.create_package(pkg);
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(id));
            }
            ListCommand::AddLinks { req, reply } => {
                let result = self.cmd_add_links(*req, watch_tx);
                let _ = reply.send(result);
            }
            ListCommand::ConfirmCrawled { links, reply } => {
                let mut ids = Vec::with_capacity(links.len());
                for mut link in links {
                    let pkg_id = link.package_id;
                    if !self.packages.contains_key(&pkg_id) {
                        let pkg = DownloadPackage::new(
                            pkg_id,
                            format!("Package {}", pkg_id.0),
                            self.deps.default_folder.clone(),
                            self.next_package_order(),
                            self.now_ms(),
                        );
                        self.packages.insert(pkg_id, pkg);
                        self.link_order.entry(pkg_id).or_default();
                        self.reorder_packages = true;
                        self.dirty_packages.insert(pkg_id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                    }
                    if let Some(existing) = self.links.get(&link.id) {
                        ids.push(existing.id);
                        continue;
                    }
                    link.modified = self.now_ms();
                    let id = link.id;
                    self.insert_link(link);
                    ids.push(id);
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(ids));
            }
            ListCommand::RemoveLinks { ids, reply } => {
                for id in ids {
                    if let Some(link) = self.links.remove(&id) {
                        let pkg_id = link.package_id;
                        if let Some(order) = self.link_order.get_mut(&pkg_id) {
                            order.retain(|x| *x != id);
                        }
                        self.reorder_links.insert(pkg_id);
                        self.deleted_links.insert(id);
                        self.dirty_links.remove(&id);
                        self.progress_dirty.remove(&id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                    }
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::RemovePackages { ids, reply } => {
                for id in ids {
                    if self.packages.remove(&id).is_some() {
                        if let Some(order) = self.link_order.remove(&id) {
                            for link_id in order {
                                self.links.remove(&link_id);
                                self.deleted_links.insert(link_id);
                                self.dirty_links.remove(&link_id);
                                self.progress_dirty.remove(&link_id);
                            }
                        }
                        self.deleted_packages.insert(id);
                        self.dirty_packages.remove(&id);
                        self.packages_changed.insert(id);
                        self.reorder_packages = true;
                        self.mark_flush();
                    }
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::SetEnabled {
                packages,
                links,
                enabled,
                reply,
            } => {
                let now = self.now_ms();
                for id in packages {
                    if let Some(pkg) = self.packages.get_mut(&id) {
                        pkg.enabled = enabled;
                        pkg.modified = now;
                        self.dirty_packages.insert(id);
                        self.packages_changed.insert(id);
                        self.mark_flush();
                    }
                }
                for id in links {
                    if let Some(link) = self.links.get_mut(&id) {
                        link.enabled = enabled;
                        link.modified = now;
                        let pkg_id = link.package_id;
                        self.dirty_links.insert(id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                    }
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::SetPriority {
                packages,
                links,
                priority,
                reply,
            } => {
                let now = self.now_ms();
                for id in packages {
                    if let Some(pkg) = self.packages.get_mut(&id) {
                        pkg.priority = priority;
                        pkg.modified = now;
                        self.dirty_packages.insert(id);
                        self.packages_changed.insert(id);
                        self.mark_flush();
                    }
                }
                for id in links {
                    if let Some(link) = self.links.get_mut(&id) {
                        link.priority = priority;
                        link.modified = now;
                        let pkg_id = link.package_id;
                        self.dirty_links.insert(id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                    }
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::SetFolder {
                package_id,
                folder,
                reply,
            } => {
                let now = self.now_ms();
                let result = match self.packages.get_mut(&package_id) {
                    Some(pkg) => {
                        pkg.download_folder = folder;
                        pkg.modified = now;
                        self.dirty_packages.insert(package_id);
                        self.packages_changed.insert(package_id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("package {package_id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::RenameLink { id, name, reply } => {
                let now = self.now_ms();
                let result = match self.links.get_mut(&id) {
                    Some(link) => {
                        link.name = name.clone();
                        if link.final_filename.is_none() {
                            link.forced_filename = Some(name);
                        }
                        link.modified = now;
                        let pkg_id = link.package_id;
                        self.dirty_links.insert(id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("link {id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::SetLinkComment { id, comment, reply } => {
                let now = self.now_ms();
                let result = match self.links.get_mut(&id) {
                    Some(link) => {
                        link.comment = comment;
                        link.modified = now;
                        let pkg_id = link.package_id;
                        self.dirty_links.insert(id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("link {id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::SetLinkChunks { id, chunks, reply } => {
                let now = self.now_ms();
                let result = match self.links.get_mut(&id) {
                    Some(link) => {
                        link.chunks = chunks;
                        link.modified = now;
                        let pkg_id = link.package_id;
                        self.dirty_links.insert(id);
                        self.packages_changed.insert(pkg_id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("link {id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::RenamePackage { id, name, reply } => {
                let now = self.now_ms();
                let result = match self.packages.get_mut(&id) {
                    Some(pkg) => {
                        pkg.name = name;
                        pkg.modified = now;
                        self.dirty_packages.insert(id);
                        self.packages_changed.insert(id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("package {id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::SetPackageComment { id, comment, reply } => {
                let now = self.now_ms();
                let result = match self.packages.get_mut(&id) {
                    Some(pkg) => {
                        pkg.comment = comment;
                        pkg.modified = now;
                        self.dirty_packages.insert(id);
                        self.packages_changed.insert(id);
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("package {id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(result);
            }
            ListCommand::MoveLinks {
                links,
                package_id,
                reply,
            } => {
                if !self.packages.contains_key(&package_id) {
                    let _ =
                        reply.send(Err(ServiceError::NotFound(format!("package {package_id}"))));
                    return false;
                }
                let now = self.now_ms();
                let mut moved = false;
                for id in links {
                    let Some(old_pkg) = self.links.get(&id).map(|link| link.package_id) else {
                        continue;
                    };
                    if old_pkg == package_id {
                        continue;
                    }
                    if let Some(order) = self.link_order.get_mut(&old_pkg) {
                        order.retain(|x| *x != id);
                    }
                    if let Some(link) = self.links.get_mut(&id) {
                        link.package_id = package_id;
                        link.modified = now;
                    }
                    let target_order = self.link_order.entry(package_id).or_default();
                    if !target_order.contains(&id) {
                        target_order.push(id);
                    }
                    self.dirty_links.insert(id);
                    self.reorder_links.insert(old_pkg);
                    self.reorder_links.insert(package_id);
                    self.packages_changed.insert(old_pkg);
                    self.packages_changed.insert(package_id);
                    moved = true;
                }
                if moved {
                    self.mark_flush();
                    self.bump(watch_tx);
                    self.emit_changes();
                }
                let _ = reply.send(Ok(()));
            }
            ListCommand::Reopen {
                packages,
                links,
                reply,
            } => {
                let now = self.now_ms();
                let mut targets: BTreeSet<LinkId> = links.into_iter().collect();
                for pkg_id in packages {
                    if let Some(order) = self.link_order.get(&pkg_id) {
                        targets.extend(order.iter().copied());
                    }
                }
                for id in targets {
                    let Some(link) = self.links.get_mut(&id) else {
                        continue;
                    };
                    let was_finished = link.final_state.is_some_and(|state| state.is_finished());
                    link.final_state = None;
                    link.status = LinkStatus::empty();
                    link.status_info = Default::default();
                    link.skip_reason = None;
                    link.conditional_skip = None;
                    link.finished_at = None;
                    link.modified = now;
                    if was_finished {
                        link.bytes_loaded = 0;
                        link.verified_size = None;
                    }
                    let pkg_id = link.package_id;
                    let (bytes, status) = (link.bytes_loaded, link.status);
                    self.dirty_links.insert(id);
                    self.packages_changed.insert(pkg_id);
                    if was_finished {
                        self.progress_dirty.insert(
                            id,
                            ProgressRecord {
                                bytes_loaded: bytes,
                                status,
                                ranges: None,
                            },
                        );
                    }
                    self.mark_flush();
                }
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::GetLink { id, reply } => {
                let _ = reply.send(Ok(self.links.get(&id).cloned()));
            }
            ListCommand::UpdateLink {
                link,
                ranges,
                reply,
            } => {
                let link = *link;
                let id = link.id;
                if !self.links.contains_key(&id) {
                    let _ = reply.send(Err(ServiceError::NotFound(format!("link {id}"))));
                    return false;
                }
                let pkg_id = link.package_id;
                let progress = match ranges {
                    RangeUpdate::Keep => None,
                    RangeUpdate::Clear => Some(ProgressRecord {
                        bytes_loaded: link.bytes_loaded,
                        status: link.status,
                        ranges: None,
                    }),
                    RangeUpdate::Set(list) => Some(ProgressRecord {
                        bytes_loaded: link.bytes_loaded,
                        status: link.status,
                        ranges: Some(list),
                    }),
                };
                self.links.insert(id, link);
                self.dirty_links.insert(id);
                self.packages_changed.insert(pkg_id);
                if let Some(rec) = progress {
                    self.progress_dirty.insert(id, rec);
                }
                self.mark_flush();
                self.bump(watch_tx);
                self.emit_changes();
                let _ = reply.send(Ok(()));
            }
            ListCommand::UpdateProgress {
                link_id,
                bytes_loaded,
                status,
                ranges,
                reply,
            } => {
                let result = match self.links.get_mut(&link_id) {
                    Some(link) => {
                        link.bytes_loaded = bytes_loaded;
                        link.status = status;
                        self.progress_dirty.insert(
                            link_id,
                            ProgressRecord {
                                bytes_loaded,
                                status,
                                ranges,
                            },
                        );
                        self.mark_flush();
                        Ok(())
                    }
                    None => Err(ServiceError::NotFound(format!("link {link_id}"))),
                };
                if result.is_ok() {
                    self.bump(watch_tx);
                }
                let _ = reply.send(result);
            }
            ListCommand::Flush { reply } => {
                let _ = reply.send(self.flush());
            }
            ListCommand::Shutdown { reply } => {
                let result = self.flush();
                let _ = reply.send(result);
                return true;
            }
        }
        false
    }

    fn cmd_add_links(
        &mut self,
        req: AddLinks,
        watch_tx: &watch::Sender<ListSnapshot>,
    ) -> Result<AddLinksResult, ServiceError> {
        let package_id = self.resolve_package(&req)?;
        let mut link_ids = Vec::with_capacity(req.links.len());
        for new_link in &req.links {
            let link = self.build_link(package_id, new_link);
            let id = link.id;
            self.insert_link(link);
            link_ids.push(id);
        }
        self.bump(watch_tx);
        self.emit_changes();
        Ok(AddLinksResult {
            package_id,
            link_ids,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::testkit::FixedClock;
    use rd_core::SeqIdGen;
    use rd_store::Store;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingPersistence {
        inner: Arc<Store>,
        writes: AtomicUsize,
    }

    impl CountingPersistence {
        fn new(store: Arc<Store>) -> Self {
            Self {
                inner: store,
                writes: AtomicUsize::new(0),
            }
        }
    }

    impl ListPersistence for CountingPersistence {
        fn load(&self) -> Result<(Vec<DownloadPackage>, Vec<LinkRecord>), ServiceError> {
            let packages = self.inner.list_packages().map_err(store_err)?;
            let mut records = Vec::new();
            for link in self.inner.list_all_links().map_err(store_err)? {
                if let Some(rec) = self.inner.get_link_record(link.id).map_err(store_err)? {
                    records.push(rec);
                }
            }
            Ok((packages, records))
        }
        fn upsert_package(&self, pkg: &DownloadPackage) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.upsert_package(pkg).map_err(store_err)
        }
        fn delete_package(&self, id: PackageId) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_package(id).map_err(store_err)
        }
        fn upsert_link(&self, link: &DownloadLink) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.upsert_link(link).map_err(store_err)
        }
        fn delete_link(&self, id: LinkId) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.delete_link(id).map_err(store_err)
        }
        fn reorder_packages(&self, ordered: &[PackageId]) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.reorder_packages(ordered).map_err(store_err)
        }
        fn reorder_links(
            &self,
            package_id: PackageId,
            ordered: &[LinkId],
        ) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner
                .reorder_links(package_id, ordered)
                .map_err(store_err)
        }
        fn update_progress(
            &self,
            id: LinkId,
            bytes_loaded: i64,
            status: LinkStatus,
            ranges: Option<&[(u64, u64)]>,
        ) -> Result<(), ServiceError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner
                .update_link_progress(id, bytes_loaded, status, ranges)
                .map_err(store_err)
        }
    }

    fn deps(events: Arc<EventBus>, persistence: Option<Arc<dyn ListPersistence>>) -> ListDeps {
        ListDeps {
            persistence,
            events,
            clock: FixedClock::shared(10_000),
            ids: Arc::new(SeqIdGen::seeded(100)),
            default_folder: "/tmp/rd-downloads".to_string(),
        }
    }

    fn new_link(url: &str) -> NewLink {
        NewLink {
            url: url.to_string(),
            name: None,
            plugin_id: Some(PluginId::hoster("directhttp")),
            hoster: None,
            size: None,
            final_filename: None,
            priority: None,
            enabled: None,
        }
    }

    fn emit_check(
        sub: &mut tokio::sync::broadcast::Receiver<Arc<rd_core::CoreEvent>>,
        topic: &str,
    ) {
        while let Ok(ev) = sub.try_recv() {
            if ev.topic == topic {
                return;
            }
        }
        panic!("missing event {topic}");
    }

    #[tokio::test]
    async fn add_mutate_order_and_events() {
        let events = EventBus::new(64);
        let mut sub = events.subscribe();
        let (list, join) = DownloadListService::spawn(deps(events.clone(), None));
        let added = list
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "Pkg A".into(),
                    download_folder: Some("/dl/a".into()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![
                    new_link("https://a.test/one.bin"),
                    new_link("https://b.test/two.bin"),
                ],
            })
            .await
            .unwrap();
        assert_eq!(added.link_ids.len(), 2);
        let snap = list.snapshot();
        assert_eq!(snap.packages.len(), 1);
        assert_eq!(snap.packages[0].name, "Pkg A");
        assert_eq!(snap.links_in_package(added.package_id).len(), 2);
        emit_check(&mut sub, topics::DOWNLOADS_LIST_CHANGED);
        emit_check(&mut sub, topics::DOWNLOADS_PACKAGE_UPDATED);

        let pkg2 = list
            .add_package(NewPackage {
                name: "Pkg B".into(),
                download_folder: None,
                priority: None,
                enabled: None,
            })
            .await
            .unwrap();
        let snap = list.snapshot();
        assert_eq!(snap.packages.len(), 2);
        assert_eq!(snap.packages[0].id, added.package_id);
        assert_eq!(snap.packages[1].id, pkg2);

        let first = added.link_ids[0];
        list.set_priority(vec![], vec![first], Priority::Highest)
            .await
            .unwrap();
        list.set_enabled(vec![], vec![first], false).await.unwrap();
        list.set_folder(added.package_id, "/dl/b".into())
            .await
            .unwrap();
        let snap = list.snapshot();
        assert_eq!(snap.links[&first].priority, Priority::Highest);
        assert!(!snap.links[&first].enabled);
        assert_eq!(
            snap.package(added.package_id).unwrap().download_folder,
            "/dl/b"
        );

        list.remove_links(vec![first]).await.unwrap();
        assert_eq!(list.snapshot().links.len(), 1);
        list.remove_packages(vec![pkg2]).await.unwrap();
        assert_eq!(list.snapshot().packages.len(), 1);
        list.shutdown().await.unwrap();
        join.await.unwrap();
    }

    #[tokio::test]
    async fn structural_writes_coalesce_and_flush_method_persists() {
        let home = rd_core::testkit::TempHome::new().unwrap();
        let paths = rd_config::AppPaths::from_home(home.root());
        let store = Arc::new(Store::open(&paths).unwrap());
        let counting = Arc::new(CountingPersistence::new(store.clone()));
        let events = EventBus::new(32);
        let (list, join) = DownloadListService::spawn(deps(events, Some(counting.clone())));

        let added = list
            .add_links(AddLinks {
                package_id: None,
                package: Some(NewPackage {
                    name: "Persist".into(),
                    download_folder: Some("/dl".into()),
                    priority: None,
                    enabled: None,
                }),
                links: vec![new_link("https://a.test/x.bin")],
            })
            .await
            .unwrap();
        // debounce: nothing written synchronously before the 500 ms window
        assert_eq!(counting.writes.load(Ordering::SeqCst), 0);
        list.flush().await.unwrap();
        let writes_after_flush = counting.writes.load(Ordering::SeqCst);
        assert!(writes_after_flush > 0);
        list.flush().await.unwrap();
        assert_eq!(counting.writes.load(Ordering::SeqCst), writes_after_flush);

        let link_id = added.link_ids[0];
        let mut link = list.get_link(link_id).await.unwrap().unwrap();
        link.bytes_loaded = 512;
        link.status = LinkStatus::ERROR_RETRY;
        list.update_link(link, RangeUpdate::Set(vec![(0, 256), (256, 512)]))
            .await
            .unwrap();
        list.flush().await.unwrap();
        let rec = store.get_link_record(link_id).unwrap().unwrap();
        assert_eq!(rec.link.bytes_loaded, 512);
        assert_eq!(rec.resume_ranges, Some(vec![(0, 512)]));

        let (list2, join2) = DownloadListService::spawn(ListDeps {
            persistence: Some(Arc::new(StorePersistence::new(store.clone()))),
            events: EventBus::new(16),
            clock: FixedClock::shared(20_000),
            ids: Arc::new(SeqIdGen::seeded(500)),
            default_folder: "/tmp".into(),
        });
        let snap = list2.snapshot();
        assert_eq!(snap.packages.len(), 1);
        assert_eq!(snap.links.len(), 1);
        assert_eq!(snap.links[&link_id].bytes_loaded, 512);
        assert_eq!(snap.links[&link_id].status, LinkStatus::ERROR_RETRY);

        list.shutdown().await.unwrap();
        join.await.unwrap();
        list2.shutdown().await.unwrap();
        join2.await.unwrap();
    }

    #[tokio::test]
    async fn reopen_resets_finished_and_skipped_state() {
        let events = EventBus::new(32);
        let (list, join) = DownloadListService::spawn(deps(events, None));
        let added = list
            .add_links(AddLinks {
                package_id: None,
                package: None,
                links: vec![new_link("https://a.test/x.bin")],
            })
            .await
            .unwrap();
        let id = added.link_ids[0];
        let mut link = list.get_link(id).await.unwrap().unwrap();
        link.final_state = Some(rd_core::FinalLinkState::Finished);
        link.status = LinkStatus::FINISHED;
        link.bytes_loaded = 100;
        link.finished_at = Some(123);
        list.update_link(link, RangeUpdate::Clear).await.unwrap();
        list.reopen(vec![], vec![id]).await.unwrap();
        let link = list.get_link(id).await.unwrap().unwrap();
        assert!(link.final_state.is_none());
        assert_eq!(link.bytes_loaded, 0);
        assert!(link.finished_at.is_none());
        assert_eq!(link.status, LinkStatus::empty());

        let mut link = list.get_link(id).await.unwrap().unwrap();
        link.skip_reason = Some(rd_core::SkipReason::DiskFull);
        list.update_link(link, RangeUpdate::Keep).await.unwrap();
        list.reopen(vec![added.package_id], vec![]).await.unwrap();
        assert!(list
            .get_link(id)
            .await
            .unwrap()
            .unwrap()
            .skip_reason
            .is_none());

        let mut crawled = DownloadLink::new(
            LinkId(9001),
            added.package_id,
            "https://a.test/crawled.bin",
            PluginId::hoster("directhttp"),
            55,
        );
        crawled.size = Some(10);
        let ids = list.confirm_crawled(vec![crawled]).await.unwrap();
        assert_eq!(ids, vec![LinkId(9001)]);
        assert!(list.snapshot().links.contains_key(&LinkId(9001)));
        list.shutdown().await.unwrap();
        join.await.unwrap();
    }
}
