//! `LinkGrabberService`: single-owner task, command mailbox, watch snapshot and persistence.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rd_core::{
    topics, Availability, Clock, CoreEvent, CrawledLink, CrawledPackage, CrawledPackageKind,
    DownloadLink, EventBus, IdGen, JobId, LinkCollectingJob, LinkFilterHook, LinkId, PackageId,
    PackagizerHook, Priority,
};
use rd_http::HttpClient;
use rd_plugin_api::{PluginConfigStore, PluginRegistry};
use rd_plugin_decl::LinkCrawlerRule as DeclCrawlerRule;
use rd_store::{Store, StoreError};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{CrawlDelayPolicy, LinkGrabberConfig};
use crate::container::{DlcKeyProvider, NoDlcKeyProvider};
use crate::dupe::normalize_url_key;
use crate::error::CrawlerError;
use crate::linkname_cleaner::{clean_package_name, derive_package_name_from_filename};
use crate::pipeline::{run_crawl, CrawlReport, CrawlShared, CrawlWiring, JobSpec};
use crate::rules::{rule_from_core, DeclRuleEvaluator, RuleEvaluator};
use crate::types::{
    prop_bool, prop_str, props, AutoAction, ConfirmBatch, CrawledLinkFlags, JobStatus,
    LinkGrabberJob, LinkGrabberSnapshot,
};

/// Maximum links in the special Various package before individual packages are created.
pub const VARIOUS_PACKAGE_LIMIT: usize = 200;

/// Persistence boundary for the linkgrabber tree and crawler rules.
pub trait CrawledStore: Send + Sync {
    /// Load persisted packages and links.
    fn load_crawled(&self) -> Result<(Vec<CrawledPackage>, Vec<CrawledLink>), StoreError>;
    /// Persist the complete package/link tree snapshot.
    fn save_crawled(
        &self,
        packages: &[CrawledPackage],
        links: &[CrawledLink],
    ) -> Result<(), StoreError>;
    /// Load persisted crawler rules.
    fn load_crawler_rules(&self) -> Result<Vec<rd_core::LinkCrawlerRule>, StoreError>;
}

impl CrawledStore for Store {
    fn load_crawled(&self) -> Result<(Vec<CrawledPackage>, Vec<CrawledLink>), StoreError> {
        let packages = self.list_crawled_packages()?;
        let links = self.list_crawled_links()?;
        Ok((packages, links))
    }

    fn save_crawled(
        &self,
        packages: &[CrawledPackage],
        links: &[CrawledLink],
    ) -> Result<(), StoreError> {
        let old_packages = self.list_crawled_packages()?;
        let old_links = self.list_crawled_links()?;

        for package in packages {
            self.upsert_crawled_package(package)?;
        }
        for old in &old_links {
            if !links.iter().any(|link| link.id == old.id) {
                self.delete_crawled_link(old.id)?;
            }
        }
        for link in links {
            self.upsert_crawled_link(link)?;
        }
        for old in &old_packages {
            if !packages.iter().any(|package| package.id == old.id) {
                self.delete_crawled_package(old.id)?;
            }
        }
        Ok(())
    }

    fn load_crawler_rules(&self) -> Result<Vec<rd_core::LinkCrawlerRule>, StoreError> {
        self.list_crawler_rules()
    }
}

/// Dependencies for [`LinkGrabberService`].
pub struct LinkGrabberDeps {
    /// Plugin registry snapshot.
    pub registry: Arc<PluginRegistry>,
    /// HTTP client used by the crawler and plugins.
    pub http: Arc<dyn HttpClient>,
    /// Shared event bus.
    pub events: Arc<EventBus>,
    /// Clock for timestamps.
    pub clock: Arc<dyn Clock>,
    /// Monotonic id generator.
    pub ids: Arc<dyn IdGen>,
    /// Crawler/linkgrabber behavior configuration.
    pub config: LinkGrabberConfig,
    /// Optional persistence boundary.
    pub store: Option<Arc<dyn CrawledStore>>,
    /// Crawler rules supplied by the host.
    pub rules: Vec<DeclCrawlerRule>,
    /// Optional custom rule evaluator seam.
    pub rule_evaluator: Option<Arc<dyn RuleEvaluator>>,
    /// Optional packagizer hook.
    pub packagizer: Option<Arc<dyn PackagizerHook>>,
    /// Optional link filter hook.
    pub link_filter: Option<Arc<dyn LinkFilterHook>>,
    /// Optional auto-confirm callback.
    pub auto_action: Option<Arc<dyn AutoAction>>,
    /// Optional DLC key provider.
    pub dlc_key_provider: Option<Arc<dyn DlcKeyProvider>>,
    /// Optional plugin config store (`ignore_retry_tasks` and per-plugin values).
    pub plugin_config: Option<Arc<dyn PluginConfigStore>>,
    /// Optional pacing policy for batch distribution and retry backoff.
    pub delay_policy: Option<Arc<dyn CrawlDelayPolicy>>,
}

impl LinkGrabberDeps {
    /// Create dependencies with defaults for optional hooks.
    pub fn new(
        registry: Arc<PluginRegistry>,
        http: Arc<dyn HttpClient>,
        events: Arc<EventBus>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGen>,
    ) -> Self {
        Self {
            registry,
            http,
            events,
            clock,
            ids,
            config: LinkGrabberConfig::default(),
            store: None,
            rules: Vec::new(),
            rule_evaluator: None,
            packagizer: None,
            link_filter: None,
            auto_action: None,
            dlc_key_provider: None,
            plugin_config: None,
            delay_policy: None,
        }
    }

    /// Set crawler configuration.
    pub fn with_config(mut self, config: LinkGrabberConfig) -> Self {
        self.config = config;
        self
    }

    /// Set crawler configuration from available config service keys.
    pub fn with_config_service(mut self, config: &rd_config::ConfigService) -> Self {
        self.config = LinkGrabberConfig::from_config(config);
        self
    }

    /// Attach a persistence store.
    pub fn with_store(mut self, store: Arc<dyn CrawledStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Supply declarative crawler rules.
    pub fn with_rules(mut self, rules: Vec<DeclCrawlerRule>) -> Self {
        self.rules = rules;
        self
    }

    /// Supply a packagizer hook.
    pub fn with_packagizer(mut self, packagizer: Arc<dyn PackagizerHook>) -> Self {
        self.packagizer = Some(packagizer);
        self
    }

    /// Supply a link filter hook.
    pub fn with_link_filter(mut self, filter: Arc<dyn LinkFilterHook>) -> Self {
        self.link_filter = Some(filter);
        self
    }

    /// Supply an auto-confirm callback.
    pub fn with_auto_action(mut self, action: Arc<dyn AutoAction>) -> Self {
        self.auto_action = Some(action);
        self
    }
}

/// Commands accepted by the linkgrabber owner task.
pub enum LinkGrabberCommand {
    /// Submit one add action.
    AddJob(LinkCollectingJob),
    /// Cancel a running crawl job.
    AbortJob {
        /// Job to abort.
        job_id: JobId,
    },
    /// Remove links by id.
    RemoveLinks {
        /// Link ids to remove.
        ids: Vec<LinkId>,
    },
    /// Remove a package and its links.
    RemovePackage {
        /// Package id to remove.
        package_id: PackageId,
    },
    /// Enable or disable links/packages.
    SetEnabled {
        /// Link ids to update.
        link_ids: Vec<LinkId>,
        /// Package ids to update.
        package_ids: Vec<PackageId>,
        /// Requested enabled state.
        enabled: bool,
    },
    /// Set link or package priority.
    SetPriority {
        /// Link ids to update.
        link_ids: Vec<LinkId>,
        /// Package ids to update.
        package_ids: Vec<PackageId>,
        /// Requested priority.
        priority: Priority,
    },
    /// Confirm links and hand them to the download list.
    MoveToDownloadList {
        /// Link ids to move.
        ids: Vec<LinkId>,
        /// Reply channel with converted download links.
        reply: oneshot::Sender<Vec<DownloadLink>>,
    },
    /// Remove all packages, links and unhandled entries; cancel running jobs.
    Clear,
    /// Query the current snapshot.
    Query {
        /// Reply channel with the snapshot.
        reply: oneshot::Sender<Arc<LinkGrabberSnapshot>>,
    },
    /// Flush the tree to the store.
    Flush {
        /// Reply channel with the flush result.
        reply: oneshot::Sender<Result<(), CrawlerError>>,
    },
    /// Stop the service task cleanly after flushing.
    Shutdown {
        /// Reply channel with the shutdown result.
        reply: oneshot::Sender<Result<(), CrawlerError>>,
    },
}

/// Handle to the running linkgrabber owner task.
#[derive(Clone)]
pub struct LinkGrabberHandle {
    tx: mpsc::Sender<LinkGrabberCommand>,
    snapshot_rx: watch::Receiver<Arc<LinkGrabberSnapshot>>,
}

impl LinkGrabberHandle {
    async fn send(&self, command: LinkGrabberCommand) -> Result<(), CrawlerError> {
        self.tx
            .send(command)
            .await
            .map_err(|_| CrawlerError::Shutdown)
    }

    /// Submit a link collecting job.
    ///
    /// The custom source URL is restricted to http/https/ftp; invalid input is rejected.
    pub async fn add_job(&self, job: LinkCollectingJob) -> Result<(), CrawlerError> {
        if let Some(source) = &job.custom_source_url {
            let valid = url::Url::parse(source.trim())
                .ok()
                .is_some_and(|url| matches!(url.scheme(), "http" | "https" | "ftp"));
            if !valid {
                return Err(CrawlerError::InvalidJob(
                    "custom_source_url must be http, https or ftp".to_string(),
                ));
            }
        }
        self.send(LinkGrabberCommand::AddJob(job)).await
    }

    /// Abort a crawl job.
    pub async fn abort_job(&self, job_id: JobId) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::AbortJob { job_id }).await
    }

    /// Remove links.
    pub async fn remove_links(&self, ids: Vec<LinkId>) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::RemoveLinks { ids }).await
    }

    /// Remove a package.
    pub async fn remove_package(&self, package_id: PackageId) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::RemovePackage { package_id })
            .await
    }

    /// Enable or disable links/packages.
    pub async fn set_enabled(
        &self,
        link_ids: Vec<LinkId>,
        package_ids: Vec<PackageId>,
        enabled: bool,
    ) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::SetEnabled {
            link_ids,
            package_ids,
            enabled,
        })
        .await
    }

    /// Set link/package priority.
    pub async fn set_priority(
        &self,
        link_ids: Vec<LinkId>,
        package_ids: Vec<PackageId>,
        priority: Priority,
    ) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::SetPriority {
            link_ids,
            package_ids,
            priority,
        })
        .await
    }

    /// Confirm links and return them as download-list links.
    pub async fn move_to_download_list(
        &self,
        ids: Vec<LinkId>,
    ) -> Result<Vec<DownloadLink>, CrawlerError> {
        let (reply, rx) = oneshot::channel();
        self.send(LinkGrabberCommand::MoveToDownloadList { ids, reply })
            .await?;
        rx.await.map_err(|_| CrawlerError::Shutdown)
    }

    /// Clear the linkgrabber list and cancel running jobs.
    pub async fn clear(&self) -> Result<(), CrawlerError> {
        self.send(LinkGrabberCommand::Clear).await
    }

    /// Query the owner task for a fresh snapshot.
    pub async fn query(&self) -> Result<Arc<LinkGrabberSnapshot>, CrawlerError> {
        let (reply, rx) = oneshot::channel();
        self.send(LinkGrabberCommand::Query { reply }).await?;
        rx.await.map_err(|_| CrawlerError::Shutdown)
    }

    /// Latest watch snapshot without a round trip.
    pub fn snapshot(&self) -> Arc<LinkGrabberSnapshot> {
        self.snapshot_rx.borrow().clone()
    }

    /// Subscribe to snapshot changes.
    pub fn subscribe(&self) -> watch::Receiver<Arc<LinkGrabberSnapshot>> {
        self.snapshot_rx.clone()
    }

    /// Flush the tree to the store.
    pub async fn flush(&self) -> Result<(), CrawlerError> {
        let (reply, rx) = oneshot::channel();
        self.send(LinkGrabberCommand::Flush { reply }).await?;
        rx.await.map_err(|_| CrawlerError::Shutdown)?
    }

    /// Shut down the service task.
    pub async fn shutdown(&self) -> Result<(), CrawlerError> {
        let (reply, rx) = oneshot::channel();
        self.send(LinkGrabberCommand::Shutdown { reply }).await?;
        rx.await.map_err(|_| CrawlerError::Shutdown)?
    }
}

/// Join handle wrapper for the linkgrabber owner task.
pub struct LinkGrabberTask {
    join: JoinHandle<()>,
}

impl LinkGrabberTask {
    /// Wait for the service task to stop.
    pub async fn join(self) -> Result<(), CrawlerError> {
        self.join
            .await
            .map_err(|_| CrawlerError::CrawlFailed("linkgrabber task panicked".to_string()))
    }
}

/// Owner task facade for link collection and the linkgrabber tree.
pub struct LinkGrabberService;

impl LinkGrabberService {
    /// Spawn the single-owner linkgrabber task. Returns its handle and join wrapper.
    #[expect(
        clippy::new_ret_no_self,
        reason = "contract facade returns handle and task pair"
    )]
    pub fn new(deps: LinkGrabberDeps) -> (LinkGrabberHandle, LinkGrabberTask) {
        Self::spawn(deps)
    }

    /// Spawn the single-owner linkgrabber task under the current Tokio runtime.
    pub fn spawn(deps: LinkGrabberDeps) -> (LinkGrabberHandle, LinkGrabberTask) {
        let LinkGrabberDeps {
            registry,
            http,
            events,
            clock,
            ids,
            config,
            store,
            rules,
            rule_evaluator,
            packagizer,
            link_filter,
            auto_action,
            dlc_key_provider,
            plugin_config,
            delay_policy,
        } = deps;

        let evaluator: Arc<dyn RuleEvaluator> = match rule_evaluator {
            Some(evaluator) => evaluator,
            None => {
                let mut all_rules = rules;
                if let Some(store) = &store {
                    if let Ok(core_rules) = store.load_crawler_rules() {
                        for core_rule in core_rules {
                            if let Some(converted) = rule_from_core(&core_rule) {
                                all_rules.push(converted);
                            }
                        }
                    }
                }
                Arc::new(DeclRuleEvaluator::new(all_rules))
            }
        };
        let packagizer: Arc<dyn PackagizerHook> =
            packagizer.unwrap_or_else(|| Arc::new(rd_core::NoopPackagizer));
        let link_filter: Arc<dyn LinkFilterHook> =
            link_filter.unwrap_or_else(|| Arc::new(rd_core::NoopLinkFilter));
        let dlc_provider: Arc<dyn DlcKeyProvider> =
            dlc_key_provider.unwrap_or_else(|| Arc::new(NoDlcKeyProvider));

        let shared = Arc::new(CrawlShared::new(CrawlWiring {
            registry,
            http,
            events: events.clone(),
            clock: clock.clone(),
            ids: ids.clone(),
            config: config.clone(),
            evaluator,
            link_filter,
            packagizer,
            dlc_key_provider: Some(dlc_provider),
            plugin_config,
            delay_policy,
        }));

        let mut state = State::new(config.clone(), clock, ids);
        if let Some(store) = &store {
            if let Ok((packages, links)) = store.load_crawled() {
                state.restore(packages, links);
            }
        }
        let snapshot = Arc::new(state.snapshot());
        let (watch_tx, watch_rx) = watch::channel(snapshot);
        let (tx, rx) = mpsc::channel(256);
        let (report_tx, report_rx) = mpsc::channel(64);

        let runtime = ServiceRuntime {
            shared,
            state,
            events,
            store,
            auto_action,
            rx,
            report_rx,
            report_tx,
            watch_tx,
            save_dirty: false,
            first_dirty: None,
            save_deadline: None,
        };
        let join = tokio::spawn(async move {
            runtime.run().await;
        });
        let handle = LinkGrabberHandle {
            tx,
            snapshot_rx: watch_rx,
        };
        (handle, LinkGrabberTask { join })
    }
}

struct State {
    config: LinkGrabberConfig,
    packages: Vec<CrawledPackage>,
    links: BTreeMap<PackageId, Vec<CrawledLink>>,
    unhandled: Vec<CrawledLink>,
    dupe_map: HashMap<String, LinkId>,
    flags: BTreeMap<LinkId, CrawledLinkFlags>,
    priorities: BTreeMap<LinkId, Priority>,
    jobs: BTreeMap<JobId, LinkGrabberJob>,
    job_order: Vec<JobId>,
    cancels: HashMap<JobId, CancellationToken>,
    next_package_order: u32,
    version: u64,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGen>,
}

impl State {
    fn new(config: LinkGrabberConfig, clock: Arc<dyn Clock>, ids: Arc<dyn IdGen>) -> Self {
        Self {
            config,
            packages: Vec::new(),
            links: BTreeMap::new(),
            unhandled: Vec::new(),
            dupe_map: HashMap::new(),
            flags: BTreeMap::new(),
            priorities: BTreeMap::new(),
            jobs: BTreeMap::new(),
            job_order: Vec::new(),
            cancels: HashMap::new(),
            next_package_order: 0,
            version: 0,
            clock,
            ids,
        }
    }

    fn snapshot(&self) -> LinkGrabberSnapshot {
        let mut links = Vec::new();
        for package in &self.packages {
            if let Some(pkg_links) = self.links.get(&package.id) {
                links.extend(pkg_links.iter().cloned());
            }
        }
        let jobs = self
            .job_order
            .iter()
            .filter_map(|id| self.jobs.get(id).cloned())
            .collect();
        LinkGrabberSnapshot {
            version: self.version,
            packages: self.packages.clone(),
            links,
            unhandled: self.unhandled.clone(),
            flags: self.flags.clone(),
            priorities: self.priorities.clone(),
            jobs,
            auto_confirm: self.config.auto_confirm,
            auto_start: self.config.auto_start,
            save_enabled: self.config.save_enabled,
        }
    }

    fn restore(&mut self, packages: Vec<CrawledPackage>, links: Vec<CrawledLink>) {
        let mut packages = packages;
        packages.sort_by_key(|pkg| (pkg.order, pkg.id.0));
        self.next_package_order = packages
            .iter()
            .map(|pkg| pkg.order.saturating_add(1))
            .max()
            .unwrap_or(0);
        self.packages = packages;
        for link in links {
            let Some(package_id) = link.package_id else {
                continue;
            };
            let flags = link
                .properties
                .get(props::FLAGS)
                .and_then(Value::as_u64)
                .and_then(|bits| CrawledLinkFlags::from_bits(u32::try_from(bits).ok()?))
                .unwrap_or_else(|| {
                    let mut flags = CrawledLinkFlags::ENABLED;
                    if !link.enabled {
                        flags.remove(CrawledLinkFlags::ENABLED);
                    }
                    flags
                });
            let priority = link
                .properties
                .get(props::PRIORITY)
                .and_then(Value::as_i64)
                .map(|v| Priority::from_i8(v as i8))
                .unwrap_or(Priority::Normal);
            let key = normalize_url_key(&link.url);
            self.dupe_map.entry(key).or_insert(link.id);
            self.flags.insert(link.id, flags);
            self.priorities.insert(link.id, priority);
            self.links.entry(package_id).or_default().push(link);
        }
    }

    fn find_link_package(&self, link_id: LinkId) -> Option<PackageId> {
        for package in &self.packages {
            if let Some(links) = self.links.get(&package.id) {
                if links.iter().any(|link| link.id == link_id) {
                    return Some(package.id);
                }
            }
        }
        None
    }

    fn link(&self, id: LinkId) -> Option<&CrawledLink> {
        let package_id = self.find_link_package(id)?;
        self.links
            .get(&package_id)?
            .iter()
            .find(|link| link.id == id)
    }

    fn package_key(package: &CrawledPackage) -> Option<&str> {
        package
            .properties
            .get(props::PACKAGE_KEY)
            .and_then(Value::as_str)
    }

    fn group_package(&mut self, link: &CrawledLink) -> PackageId {
        let now = self.clock.now_ms();
        let explicit = prop_str(link, props::EXPLICIT_PACKAGE_NAME)
            .or_else(|| prop_str(link, props::PACKAGE_NAME))
            .map(clean_package_name)
            .filter(|name| !name.is_empty());
        let folder = prop_str(link, props::DESTINATION_FOLDER)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let comment = prop_str(link, props::COMMENT).map(str::to_string);
        let package_key = prop_str(link, props::PACKAGE_KEY).map(str::to_string);
        let ignore_various = prop_bool(link, props::IGNORE_VARIOUS);
        let permanent_offline = prop_bool(link, props::PERMANENT_OFFLINE);
        let offline = link.availability == Availability::Offline;
        let derived = derive_package_name_from_filename(&link.name)
            .map(|name| clean_package_name(&name))
            .filter(|name| !name.is_empty());

        let mut kind = CrawledPackageKind::Normal;
        let mut package_name;
        let mut forced_key = package_key.clone();
        if permanent_offline {
            kind = CrawledPackageKind::POffline;
            package_name = "Permanent Offline".to_string();
        } else if offline && explicit.is_none() {
            kind = CrawledPackageKind::Offline;
            package_name = "Offline".to_string();
        } else if let Some(name) = explicit.clone().or_else(|| derived.clone()) {
            package_name = name;
        } else if ignore_various {
            package_name = clean_package_name(&link.name);
            if package_name.is_empty() {
                package_name = "Various".to_string();
            }
        } else {
            kind = CrawledPackageKind::Various;
            package_name = "Various".to_string();
            let count = self
                .packages
                .iter()
                .find(|pkg| pkg.kind == CrawledPackageKind::Various)
                .and_then(|pkg| self.links.get(&pkg.id))
                .map(Vec::len)
                .unwrap_or(0);
            if count >= VARIOUS_PACKAGE_LIMIT {
                kind = CrawledPackageKind::Normal;
                package_name = derived
                    .clone()
                    .or_else(|| {
                        let cleaned = clean_package_name(&link.name);
                        (!cleaned.is_empty()).then_some(cleaned)
                    })
                    .unwrap_or_else(|| "Various".to_string());
                forced_key = Some(format!("various:{}", link.id.0));
            }
        }
        let lookup_key = forced_key.as_deref();
        let existing = if kind == CrawledPackageKind::Normal {
            self.packages.iter().position(|pkg| {
                pkg.kind == CrawledPackageKind::Normal
                    && pkg.name == package_name
                    && pkg.download_folder == folder
                    && Self::package_key(pkg) == lookup_key
            })
        } else {
            self.packages.iter().position(|pkg| pkg.kind == kind)
        };
        if let Some(index) = existing {
            return self.packages[index].id;
        }
        let id = self.ids.next_package();
        let order_index = self.next_package_order;
        self.next_package_order = self.next_package_order.saturating_add(1);
        let mut package = CrawledPackage::new(id, package_name, kind, order_index, now);
        package.download_folder = folder;
        package.comment = comment;
        package.expanded = false;
        package.priority = Priority::Normal;
        package.modified = now;
        if let Some(key) = forced_key {
            package
                .properties
                .insert(props::PACKAGE_KEY.to_string(), Value::String(key));
        }
        self.packages.push(package);
        id
    }

    fn add_link(&mut self, mut link: CrawledLink, events: &EventBus, now: i64) -> Option<LinkId> {
        let key = normalize_url_key(&link.url);
        if let Some(existing) = self.dupe_map.get(&key).copied() {
            events.publish_simple(
                "linkgrabber.dupe",
                serde_json::json!({
                    "link_id": link.id.0,
                    "existing_link_id": existing.0,
                    "url": link.url,
                }),
            );
            return None;
        }
        let package_id = self.group_package(&link);
        link.package_id = Some(package_id);
        link.modified = now;
        let mut flags = link
            .properties
            .get(props::FLAGS)
            .and_then(Value::as_u64)
            .and_then(|bits| CrawledLinkFlags::from_bits(u32::try_from(bits).ok()?))
            .unwrap_or_default();
        if !link.enabled {
            flags.remove(CrawledLinkFlags::ENABLED);
        }
        if link.availability == Availability::Offline {
            flags.remove(CrawledLinkFlags::AUTO_START);
            flags.remove(CrawledLinkFlags::FORCED_AUTO_START);
            link.properties
                .insert(props::FLAGS.to_string(), Value::from(flags.bits()));
        }
        let priority = link
            .properties
            .get(props::PRIORITY)
            .and_then(Value::as_i64)
            .map(|v| Priority::from_i8(v as i8))
            .unwrap_or(Priority::Normal);
        self.flags.insert(link.id, flags);
        self.priorities.insert(link.id, priority);
        self.dupe_map.insert(key, link.id);
        self.links.entry(package_id).or_default().push(link.clone());
        if let Some(package) = self.packages.iter_mut().find(|pkg| pkg.id == package_id) {
            package.modified = now;
        }
        events.publish_simple(
            topics::LINKGRABBER_LINK_ADDED,
            serde_json::json!({
                "link_id": link.id.0,
                "package_id": package_id.0,
                "url": link.url,
                "name": link.name,
                "hoster": link.hoster,
                "availability": link.availability,
            }),
        );
        Some(link.id)
    }

    fn remove_link_internal(
        &mut self,
        id: LinkId,
    ) -> Option<(CrawledLink, Option<CrawledPackage>)> {
        let package_id = self.find_link_package(id)?;
        let package = self
            .packages
            .iter()
            .find(|pkg| pkg.id == package_id)
            .cloned();
        let mut removed_link = None;
        let mut becomes_empty = false;
        if let Some(links) = self.links.get_mut(&package_id) {
            if let Some(pos) = links.iter().position(|link| link.id == id) {
                removed_link = Some(links.remove(pos));
            }
            becomes_empty = links.is_empty();
        }
        let removed = removed_link?;
        self.flags.remove(&id);
        self.priorities.remove(&id);
        let key = normalize_url_key(&removed.url);
        if self.dupe_map.get(&key) == Some(&id) {
            self.dupe_map.remove(&key);
        }
        let removed_package = if becomes_empty {
            self.links.remove(&package_id);
            if let Some(pos) = self.packages.iter().position(|pkg| pkg.id == package_id) {
                self.packages.remove(pos);
            }
            package
        } else {
            None
        };
        Some((removed, removed_package))
    }

    fn remove_package_internal(&mut self, package_id: PackageId) -> usize {
        let Some(pos) = self.packages.iter().position(|pkg| pkg.id == package_id) else {
            return 0;
        };
        let package = self.packages.remove(pos);
        let links = self.links.remove(&package_id).unwrap_or_default();
        for link in &links {
            self.flags.remove(&link.id);
            self.priorities.remove(&link.id);
            let key = normalize_url_key(&link.url);
            if self.dupe_map.get(&key) == Some(&link.id) {
                self.dupe_map.remove(&key);
            }
        }
        let _ = package;
        links.len()
    }

    fn build_download_link(
        &self,
        link: &CrawledLink,
        package: Option<&CrawledPackage>,
    ) -> DownloadLink {
        let package_id = link.package_id.unwrap_or(PackageId(0));
        let mut dl = link.to_download_link(package_id);
        let priority = self
            .priorities
            .get(&link.id)
            .copied()
            .or_else(|| package.map(|pkg| pkg.priority))
            .unwrap_or(Priority::Normal);
        dl.priority = priority;
        dl.enabled = link.enabled;
        dl.modified = self.clock.now_ms();
        if let Some(package) = package {
            dl.properties.insert(
                "packageName".to_string(),
                Value::String(package.name.clone()),
            );
            if let Some(folder) = &package.download_folder {
                dl.properties
                    .insert("downloadFolder".to_string(), Value::String(folder.clone()));
            }
            if let Some(comment) = &package.comment {
                dl.properties
                    .insert("comment".to_string(), Value::String(comment.clone()));
            }
            dl.properties
                .insert("crawledPackageId".to_string(), Value::from(package.id.0));
        }
        dl
    }
}

struct ServiceRuntime {
    shared: Arc<CrawlShared>,
    state: State,
    events: Arc<EventBus>,
    store: Option<Arc<dyn CrawledStore>>,
    auto_action: Option<Arc<dyn AutoAction>>,
    rx: mpsc::Receiver<LinkGrabberCommand>,
    report_rx: mpsc::Receiver<CrawlReport>,
    report_tx: mpsc::Sender<CrawlReport>,
    watch_tx: watch::Sender<Arc<LinkGrabberSnapshot>>,
    save_dirty: bool,
    first_dirty: Option<tokio::time::Instant>,
    save_deadline: Option<tokio::time::Instant>,
}

impl ServiceRuntime {
    async fn run(mut self) {
        loop {
            tokio::select! {
                command = self.rx.recv() => {
                    let Some(command) = command else { break; };
                    if !self.handle_command(command).await {
                        break;
                    }
                }
                report = self.report_rx.recv() => {
                    if let Some(report) = report {
                        self.handle_report(report);
                    }
                }
                _ = sleep_deadline(self.save_deadline) => {
                    if let Err(err) = self.save_now() {
                        tracing::warn!(%err, "linkgrabber save failed");
                        self.mark_dirty();
                    }
                }
            }
        }
    }

    fn refresh_snapshot(&mut self) {
        let _ = self.watch_tx.send(Arc::new(self.state.snapshot()));
    }

    fn bump_list(&mut self) {
        self.state.version = self.state.version.saturating_add(1);
        self.refresh_snapshot();
        self.events.publish_simple(
            topics::LINKGRABBER_LIST_CHANGED,
            serde_json::json!({ "version": self.state.version }),
        );
        self.mark_dirty();
    }

    fn mark_dirty(&mut self) {
        if !self.state.config.save_enabled || self.store.is_none() {
            return;
        }
        let now = tokio::time::Instant::now();
        let min_delay = Duration::from_millis(self.state.config.save_min_delay_ms.max(1));
        let max_delay = Duration::from_millis(self.state.config.save_max_delay_ms.max(1));
        let first = *self.first_dirty.get_or_insert(now);
        let deadline = (now + min_delay).min(first + max_delay);
        self.save_deadline = Some(deadline);
        self.save_dirty = true;
    }

    fn save_now(&mut self) -> Result<(), CrawlerError> {
        if !self.state.config.save_enabled {
            self.save_dirty = false;
            self.first_dirty = None;
            self.save_deadline = None;
            return Ok(());
        }
        let Some(store) = &self.store else {
            self.save_dirty = false;
            self.first_dirty = None;
            self.save_deadline = None;
            return Ok(());
        };
        let snapshot = self.state.snapshot();
        store.save_crawled(&snapshot.packages, &snapshot.links)?;
        self.save_dirty = false;
        self.first_dirty = None;
        self.save_deadline = None;
        Ok(())
    }

    async fn handle_command(&mut self, command: LinkGrabberCommand) -> bool {
        match command {
            LinkGrabberCommand::AddJob(mut job) => {
                self.handle_add_job(&mut job);
                true
            }
            LinkGrabberCommand::AbortJob { job_id } => {
                self.abort_job(job_id);
                true
            }
            LinkGrabberCommand::RemoveLinks { ids } => {
                let mut changed = false;
                for id in ids {
                    if self.state.remove_link_internal(id).is_some() {
                        changed = true;
                    }
                }
                if changed {
                    self.bump_list();
                }
                true
            }
            LinkGrabberCommand::RemovePackage { package_id } => {
                if self.state.packages.iter().any(|pkg| pkg.id == package_id) {
                    self.state.remove_package_internal(package_id);
                    self.bump_list();
                }
                true
            }
            LinkGrabberCommand::SetEnabled {
                link_ids,
                package_ids,
                enabled,
            } => {
                let mut changed = false;
                for id in link_ids {
                    if self.set_link_enabled(id, enabled) {
                        changed = true;
                    }
                }
                for package_id in package_ids {
                    let link_ids_here: Vec<LinkId> = self
                        .state
                        .links
                        .get(&package_id)
                        .map(|links| links.iter().map(|link| link.id).collect())
                        .unwrap_or_default();
                    if let Some(pkg) = self
                        .state
                        .packages
                        .iter_mut()
                        .find(|pkg| pkg.id == package_id)
                    {
                        pkg.enabled = enabled;
                        changed = true;
                    }
                    for id in link_ids_here {
                        if self.set_link_enabled(id, enabled) {
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.bump_list();
                }
                true
            }
            LinkGrabberCommand::SetPriority {
                link_ids,
                package_ids,
                priority,
            } => {
                let mut changed = false;
                for id in link_ids {
                    if let Some(link) = self.state.link(id).cloned() {
                        if !self.state.flags.contains_key(&id)
                            && self.state.find_link_package(id).is_none()
                        {
                            continue;
                        }
                        self.state.priorities.insert(id, priority);
                        let mut updated = link;
                        updated
                            .properties
                            .insert(props::PRIORITY.to_string(), Value::from(priority.as_i8()));
                        self.replace_link(updated);
                        changed = true;
                    }
                }
                for package_id in package_ids {
                    if let Some(pkg) = self
                        .state
                        .packages
                        .iter_mut()
                        .find(|pkg| pkg.id == package_id)
                    {
                        pkg.priority = priority;
                        changed = true;
                    }
                }
                if changed {
                    self.bump_list();
                }
                true
            }
            LinkGrabberCommand::MoveToDownloadList { ids, reply } => {
                let mut out = Vec::new();
                let mut changed = false;
                for id in ids {
                    let Some(link) = self.state.link(id).cloned() else {
                        continue;
                    };
                    let package = link
                        .package_id
                        .and_then(|pid| self.state.packages.iter().find(|pkg| pkg.id == pid))
                        .cloned();
                    let dl = self.state.build_download_link(&link, package.as_ref());
                    self.state.remove_link_internal(id);
                    out.push(dl);
                    changed = true;
                }
                if changed {
                    self.bump_list();
                }
                let _ = reply.send(out);
                true
            }
            LinkGrabberCommand::Clear => {
                for (_, token) in self.state.cancels.drain() {
                    token.cancel();
                }
                let now = self.state.clock.now_ms();
                for job in self.state.jobs.values_mut() {
                    if matches!(job.status, JobStatus::Queued | JobStatus::Running) {
                        job.status = JobStatus::Cancelled;
                        job.finished = Some(now);
                        self.events.publish_simple(
                            topics::LINKGRABBER_JOB_STATE,
                            serde_json::json!({
                                "job_id": job.id.0,
                                "state": "cancelled",
                            }),
                        );
                    }
                }
                self.state.packages.clear();
                self.state.links.clear();
                self.state.unhandled.clear();
                self.state.dupe_map.clear();
                self.state.flags.clear();
                self.state.priorities.clear();
                self.bump_list();
                true
            }
            LinkGrabberCommand::Query { reply } => {
                let _ = reply.send(Arc::new(self.state.snapshot()));
                true
            }
            LinkGrabberCommand::Flush { reply } => {
                let _ = reply.send(self.save_now());
                true
            }
            LinkGrabberCommand::Shutdown { reply } => {
                for (_, token) in self.state.cancels.drain() {
                    token.cancel();
                }
                let result = self.save_now();
                self.refresh_snapshot();
                let _ = reply.send(result);
                false
            }
        }
    }

    fn replace_link(&mut self, link: CrawledLink) {
        if let Some(package_id) = link.package_id {
            if let Some(links) = self.state.links.get_mut(&package_id) {
                if let Some(existing) = links.iter_mut().find(|entry| entry.id == link.id) {
                    *existing = link;
                }
            }
        }
    }

    fn set_link_enabled(&mut self, id: LinkId, enabled: bool) -> bool {
        let Some(link) = self.state.link(id).cloned() else {
            return false;
        };
        let mut updated = link;
        updated.enabled = enabled;
        let mut flags = self.state.flags.get(&id).copied().unwrap_or_default();
        if enabled {
            flags.insert(CrawledLinkFlags::ENABLED);
        } else {
            flags.remove(CrawledLinkFlags::ENABLED);
        }
        self.state.flags.insert(id, flags);
        updated
            .properties
            .insert(props::FLAGS.to_string(), Value::from(flags.bits()));
        self.replace_link(updated);
        true
    }

    fn handle_add_job(&mut self, job: &mut LinkCollectingJob) {
        let text = job.take_text().unwrap_or_default();
        let job_id = if job.id.0 == 0 {
            self.state.ids.next_job()
        } else {
            job.id
        };
        let now = self.state.clock.now_ms();
        let auto_confirm = job.auto_confirm.unwrap_or(self.state.config.auto_confirm);
        let auto_start = job.auto_start.unwrap_or(self.state.config.auto_start);
        let token = CancellationToken::new();
        self.state.cancels.insert(job_id, token.clone());
        let record = LinkGrabberJob {
            id: job_id,
            origin: job.origin,
            status: JobStatus::Running,
            total: 0,
            added: 0,
            dupes: 0,
            filtered: 0,
            unhandled: 0,
            auto_confirm,
            auto_start,
            created: now,
            finished: None,
        };
        self.state.jobs.insert(job_id, record);
        self.state.job_order.push(job_id);
        self.events.publish_simple(
            topics::LINKGRABBER_JOB_STATE,
            serde_json::json!({
                "job_id": job_id.0,
                "state": "running",
                "origin": job.origin,
            }),
        );
        self.refresh_snapshot();

        let spec = JobSpec {
            id: job_id,
            origin: job.origin,
            text,
            custom_source_url: job.custom_source_url.clone(),
            deep_analyse: job.deep_analyse,
            crawler_password: job.crawler_password.clone(),
            archive_passwords: job.archive_passwords.clone(),
            package_name: job.package_name.clone(),
            destination_folder: job.destination_folder.clone(),
            auto_confirm,
            auto_start,
            cancel: token,
        };
        let shared = self.shared.clone();
        let report_tx = self.report_tx.clone();
        tokio::spawn(async move {
            let report = run_crawl(shared, spec).await;
            let _ = report_tx.send(report).await;
        });
    }

    fn abort_job(&mut self, job_id: JobId) {
        if let Some(token) = self.state.cancels.remove(&job_id) {
            token.cancel();
        }
        if let Some(job) = self.state.jobs.get_mut(&job_id) {
            if matches!(job.status, JobStatus::Queued | JobStatus::Running) {
                job.status = JobStatus::Cancelled;
                job.finished = Some(self.state.clock.now_ms());
                let payload = serde_json::json!({
                    "job_id": job.id.0,
                    "state": "cancelled",
                });
                self.events
                    .publish(CoreEvent::new(topics::LINKGRABBER_JOB_STATE, payload));
                self.refresh_snapshot();
            }
        }
    }

    fn handle_report(&mut self, report: CrawlReport) {
        let Some(mut job) = self.state.jobs.get(&report.job_id).cloned() else {
            return;
        };
        self.state.cancels.remove(&report.job_id);
        if job.status == JobStatus::Cancelled || report.cancelled {
            return;
        }
        let now = self.state.clock.now_ms();
        if let Some(error) = report.error {
            job.status = JobStatus::Failed;
            job.finished = Some(now);
            job.filtered = report.filtered;
            self.state.jobs.insert(job.id, job.clone());
            self.events.publish_simple(
                topics::LINKGRABBER_JOB_STATE,
                serde_json::json!({
                    "job_id": job.id.0,
                    "state": "failed",
                    "error": error,
                }),
            );
            self.refresh_snapshot();
            return;
        }
        let total = report.links.len();
        let unhandled_count = report.unhandled.len();
        let mut added_ids = Vec::new();
        let mut dupes = 0usize;
        for link in report.links {
            match self.state.add_link(link, &self.events, now) {
                Some(id) => added_ids.push(id),
                None => dupes += 1,
            }
        }
        if !report.unhandled.is_empty() {
            self.state.unhandled.extend(report.unhandled);
        }
        job.total = total;
        job.added = added_ids.len();
        job.dupes = dupes;
        job.filtered = report.filtered;
        job.unhandled = unhandled_count;
        job.status = JobStatus::Completed;
        job.finished = Some(now);
        self.state.jobs.insert(job.id, job.clone());
        self.state.version = self.state.version.saturating_add(1);
        self.refresh_snapshot();
        self.events.publish_simple(
            topics::LINKGRABBER_JOB_STATE,
            serde_json::json!({
                "job_id": job.id.0,
                "state": "completed",
                "added": job.added,
                "dupes": job.dupes,
                "filtered": job.filtered,
                "unhandled": job.unhandled,
                "no_links": job.added == 0 && job.dupes == 0 && job.unhandled == 0,
            }),
        );
        if job.added > 0 || job.unhandled > 0 || job.dupes > 0 {
            self.events.publish_simple(
                topics::LINKGRABBER_LIST_CHANGED,
                serde_json::json!({ "version": self.state.version }),
            );
            self.mark_dirty();
        }
        if job.auto_confirm && !added_ids.is_empty() {
            self.emit_confirm_batch(&job, &added_ids);
        }
    }

    fn emit_confirm_batch(&mut self, job: &LinkGrabberJob, added_ids: &[LinkId]) {
        let mut package_ids = Vec::new();
        let mut auto_start = job.auto_start;
        for id in added_ids {
            let Some(link) = self.state.link(*id).cloned() else {
                continue;
            };
            if let Some(package_id) = link.package_id {
                if !package_ids.contains(&package_id) {
                    package_ids.push(package_id);
                }
            }
            if link.availability == Availability::Offline
                || prop_bool(&link, props::PERMISSION_DENIED)
            {
                auto_start = false;
            }
            let flags = self
                .state
                .flags
                .get(id)
                .copied()
                .unwrap_or_else(CrawledLinkFlags::default);
            if !flags.contains(CrawledLinkFlags::AUTO_START)
                && !flags.contains(CrawledLinkFlags::FORCED_AUTO_START)
            {
                auto_start = false;
            }
        }
        let batch = ConfirmBatch {
            job_ids: vec![job.id],
            link_ids: added_ids.to_vec(),
            package_ids,
            auto_start,
        };
        let payload = serde_json::to_value(&batch).unwrap_or(Value::Null);
        self.events
            .publish_simple("linkgrabber.confirm.ready", payload);
        if let Some(action) = &self.auto_action {
            action.on_confirm_ready(&batch);
        }
    }
}

async fn sleep_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(instant) => tokio::time::sleep_until(instant).await,
        None => std::future::pending::<()>().await,
    }
}
