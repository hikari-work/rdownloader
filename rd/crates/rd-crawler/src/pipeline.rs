//! Crawl pipeline: URL dispatch, decrypter chain, hoster matching, rules, hooks.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rd_core::{
    topics, ArchiveInfo, Availability, Clock, CrawledLink, EventBus, IdGen, JobId, LinkOrigin,
    PackageId, PluginId,
};
use rd_http::{BrowserProfile, HttpClient, RequestSpec};
use rd_plugin_api::{
    ContainerInput, ContainerPlugin, CrawlContext, CryptedLink, DecrypterRetryReason, HostPlugin,
    MemoryPluginConfigStore, PluginConfigStore, PluginContext, PluginEnvironment, PluginErrorKind,
    PluginRegistry,
};
use rd_plugin_decl::RuleType;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{DirectHttpPermission, LinkGrabberConfig};
use crate::container::{builtin_containers, DlcKeyProvider};
use crate::deep::{DeepInspector, DeepOutcome};
use crate::dupe::normalize_url_key;
use crate::linkchecker::LinkChecker;
use crate::linkname_cleaner::is_archive_name;
use crate::rules::RuleEvaluator;
use crate::types::{props, CrawledLinkFlags};
use crate::url_extract::{extract_file_uris, extract_urls, file_uri_to_path};

/// Extra bytes budget for reading local container files.
pub const MAX_LOCAL_CONTAINER_BYTES: u64 = 16 * 1024 * 1024;

/// Wiring bundle for building [`CrawlShared`].
pub(crate) struct CrawlWiring {
    pub registry: Arc<PluginRegistry>,
    pub http: Arc<dyn HttpClient>,
    pub events: Arc<EventBus>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGen>,
    pub config: LinkGrabberConfig,
    pub evaluator: Arc<dyn RuleEvaluator>,
    pub link_filter: Arc<dyn rd_core::LinkFilterHook>,
    pub packagizer: Arc<dyn rd_core::PackagizerHook>,
    pub dlc_key_provider: Option<Arc<dyn DlcKeyProvider>>,
}

/// Shared immutable crawl dependencies.
pub(crate) struct CrawlShared {
    pub registry: Arc<PluginRegistry>,
    pub http: Arc<dyn HttpClient>,
    pub events: Arc<EventBus>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGen>,
    pub config: LinkGrabberConfig,
    pub evaluator: Arc<dyn RuleEvaluator>,
    pub link_filter: Arc<dyn rd_core::LinkFilterHook>,
    pub packagizer: Arc<dyn rd_core::PackagizerHook>,
    pub crawler_permits: Arc<Semaphore>,
    pub plugin_permits: Mutex<HashMap<PluginId, Arc<Semaphore>>>,
    pub link_checker: Arc<LinkChecker>,
    pub plugin_config: Arc<dyn PluginConfigStore>,
    pub temp_dir: PathBuf,
    pub containers: Vec<Arc<dyn ContainerPlugin>>,
    pub deep: DeepInspector,
}

impl CrawlShared {
    pub(crate) fn new(wiring: CrawlWiring) -> Self {
        let crawler_threads = wiring.config.crawler_threads.max(1);
        let deep = DeepInspector::with_limits(wiring.config.deep_limits);
        let linkchecker_threads = wiring.config.linkchecker_threads;
        Self {
            registry: wiring.registry,
            http: wiring.http,
            events: wiring.events,
            clock: wiring.clock,
            ids: wiring.ids,
            config: wiring.config,
            evaluator: wiring.evaluator,
            link_filter: wiring.link_filter,
            packagizer: wiring.packagizer,
            crawler_permits: Arc::new(Semaphore::new(crawler_threads)),
            plugin_permits: Mutex::new(HashMap::new()),
            link_checker: Arc::new(LinkChecker::new(linkchecker_threads)),
            plugin_config: Arc::new(MemoryPluginConfigStore::new()),
            temp_dir: std::env::temp_dir(),
            containers: builtin_containers(wiring.dlc_key_provider),
            deep,
        }
    }

    fn plugin_semaphore(&self, plugin_id: &PluginId, max: usize) -> Arc<Semaphore> {
        let mut map = self
            .plugin_permits
            .lock()
            .expect("plugin permit map lock poisoned");
        map.entry(plugin_id.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(max.max(1))))
            .clone()
    }
}

/// Job input handed to the crawl pipeline after text consumption.
pub(crate) struct JobSpec {
    pub id: JobId,
    pub origin: LinkOrigin,
    pub text: String,
    pub custom_source_url: Option<String>,
    pub deep_analyse: bool,
    pub crawler_password: Option<String>,
    pub archive_passwords: Vec<String>,
    pub package_name: Option<String>,
    pub destination_folder: Option<String>,
    pub auto_confirm: bool,
    pub auto_start: bool,
    pub cancel: CancellationToken,
}

/// Buffered crawl result returned to the service task.
pub(crate) struct CrawlReport {
    pub job_id: JobId,
    pub links: Vec<CrawledLink>,
    pub unhandled: Vec<CrawledLink>,
    pub filtered: u64,
    pub cancelled: bool,
    pub error: Option<String>,
}

impl CrawlReport {
    fn cancelled(job_id: JobId) -> Self {
        Self {
            job_id,
            links: Vec::new(),
            unhandled: Vec::new(),
            filtered: 0,
            cancelled: true,
            error: None,
        }
    }

    fn failed(job_id: JobId, message: String) -> Self {
        Self {
            job_id,
            links: Vec::new(),
            unhandled: Vec::new(),
            filtered: 0,
            cancelled: false,
            error: Some(message),
        }
    }
}

#[derive(Clone, Default)]
struct LinkMeta {
    depth: i32,
    package_name: Option<String>,
    destination_folder: Option<String>,
    comment: Option<String>,
    package_key: Option<String>,
    ignore_various: bool,
    password: Option<String>,
    name_hint: Option<String>,
    url_origin: Option<String>,
    url_container: Option<String>,
    url_content: Option<String>,
    properties: BTreeMap<String, Value>,
}

struct WorkItem {
    url: String,
    meta: LinkMeta,
}

enum Processed {
    Final(Vec<CrawledLink>),
    Children(Vec<WorkItem>),
    Unhandled(Box<CrawledLink>),
    Filtered,
    Failed(String),
    Cancelled,
}

fn direct_http_id() -> PluginId {
    PluginId::hoster("directhttp")
}

fn plugin_context(
    shared: &CrawlShared,
    plugin_id: PluginId,
    env: PluginEnvironment,
    cancel: CancellationToken,
) -> PluginContext {
    PluginContext::new(
        plugin_id,
        env,
        shared.http.clone(),
        shared.plugin_config.clone(),
        shared.clock.clone(),
        shared.temp_dir.clone(),
    )
    .with_cancel(cancel)
}

fn crawl_context(
    shared: &CrawlShared,
    plugin_id: PluginId,
    cancel: CancellationToken,
    sink: rd_plugin_api::DistributeSink,
) -> CrawlContext {
    let mut cx = CrawlContext::new(
        plugin_id,
        shared.http.clone(),
        BrowserProfile::new(),
        shared.plugin_config.clone(),
        shared.clock.clone(),
    );
    cx.cancel = cancel;
    cx.temp_dir = shared.temp_dir.clone();
    cx.sink = sink;
    cx
}

fn is_media_virtual(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("m3u8://") || lower.starts_with("dash://")
}

fn virtual_media_name(raw: &str) -> String {
    let inner = raw
        .strip_prefix("m3u8://")
        .or_else(|| raw.strip_prefix("dash://"))
        .unwrap_or(raw);
    rd_core::url_file_name(inner).unwrap_or_else(|| inner.to_string())
}

struct LinkSeed {
    plugin_id: PluginId,
    name: Option<String>,
    size: Option<i64>,
    availability: Availability,
    permanent_offline: bool,
}

impl LinkSeed {
    fn new(plugin_id: PluginId, availability: Availability) -> Self {
        Self {
            plugin_id,
            name: None,
            size: None,
            availability,
            permanent_offline: false,
        }
    }
    fn name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }
    fn size(mut self, size: Option<i64>) -> Self {
        self.size = size;
        self
    }
    fn permanent_offline(mut self, permanent: bool) -> Self {
        self.permanent_offline = permanent;
        self
    }
}

fn make_link(
    shared: &CrawlShared,
    spec: &JobSpec,
    meta: &LinkMeta,
    raw_url: &str,
    seed: LinkSeed,
) -> CrawledLink {
    let now = shared.clock.now_ms();
    let mut link = CrawledLink::new(shared.ids.next_link(), raw_url, seed.plugin_id, now);
    let display_name = seed
        .name
        .filter(|name| !name.trim().is_empty())
        .or_else(|| meta.name_hint.clone())
        .unwrap_or_else(|| {
            if is_media_virtual(raw_url) {
                virtual_media_name(raw_url)
            } else {
                link.name.clone()
            }
        });
    link.name = display_name.clone();
    if is_media_virtual(raw_url) {
        link.hoster = String::new();
    } else {
        link.hoster = rd_core::host_from_url(raw_url).unwrap_or_default();
    }
    link.size = seed.size;
    link.availability = seed.availability;
    link.origin = Some(spec.origin);
    link.url_origin = meta
        .url_origin
        .clone()
        .or_else(|| spec.custom_source_url.clone());
    link.url_container = meta.url_container.clone();
    if let Some(content) = &meta.url_content {
        link.properties.insert(
            props::URL_CONTENT.to_string(),
            Value::String(content.clone()),
        );
    }

    link.properties.insert(
        props::ORIGINAL_NAME.to_string(),
        Value::String(display_name.clone()),
    );
    if let Some(pkg_name) = meta
        .package_name
        .clone()
        .or_else(|| spec.package_name.clone())
    {
        link.properties.insert(
            props::EXPLICIT_PACKAGE_NAME.to_string(),
            Value::String(pkg_name),
        );
    }
    if let Some(folder) = meta
        .destination_folder
        .clone()
        .or_else(|| spec.destination_folder.clone())
    {
        link.properties
            .insert(props::DESTINATION_FOLDER.to_string(), Value::String(folder));
    }
    if let Some(comment) = &meta.comment {
        link.properties
            .insert(props::COMMENT.to_string(), Value::String(comment.clone()));
    }
    if let Some(key) = &meta.package_key {
        link.properties
            .insert(props::PACKAGE_KEY.to_string(), Value::String(key.clone()));
    }
    if meta.ignore_various {
        link.properties
            .insert(props::IGNORE_VARIOUS.to_string(), Value::Bool(true));
    }
    if let Some(password) = meta
        .password
        .clone()
        .or_else(|| spec.crawler_password.clone())
    {
        link.properties
            .insert(props::CRAWL_PASSWORD.to_string(), Value::String(password));
    }
    for (key, value) in &meta.properties {
        link.properties.insert(key.clone(), value.clone());
    }
    if seed.permanent_offline {
        link.properties
            .insert(props::PERMANENT_OFFLINE.to_string(), Value::Bool(true));
    }
    let mut archive_passwords = spec.archive_passwords.clone();
    if let Some(password) = &meta.password {
        if !archive_passwords.contains(password) {
            archive_passwords.push(password.clone());
        }
    }
    if !archive_passwords.is_empty() || is_archive_name(&display_name) {
        link.archive = Some(ArchiveInfo {
            id: None,
            auto_extract: false,
            passwords: archive_passwords,
        });
    }
    link
}

async fn finalize_link(
    shared: &CrawlShared,
    spec: &JobSpec,
    mut link: CrawledLink,
    hoster: Option<&Arc<dyn HostPlugin>>,
    need_check: bool,
    meta: &LinkMeta,
) -> Processed {
    if spec.cancel.is_cancelled() {
        return Processed::Cancelled;
    }
    if let Some(decision) = shared.link_filter.drop_by_url(&link) {
        emit_filtered(shared, spec, &link, &decision);
        return Processed::Filtered;
    }
    let pctx = rd_core::PackagizerContext {
        origin: Some(spec.origin),
        job_id: Some(spec.id),
        source_url: spec
            .custom_source_url
            .clone()
            .or_else(|| meta.url_origin.clone()),
        package_name: spec.package_name.clone(),
        download_folder: spec.destination_folder.clone(),
    };
    let _ = shared.packagizer.run_by_url(&mut link, &pctx);

    if need_check {
        if let Some(plugin) = hoster {
            if spec.cancel.is_cancelled() {
                return Processed::Cancelled;
            }
            let now = shared.clock.now_ms();
            let mut dl = rd_core::DownloadLink::new(
                link.id,
                PackageId(0),
                link.url.clone(),
                plugin.id().clone(),
                now,
            );
            dl.name = link.name.clone();
            dl.hoster = link.hoster.clone();
            dl.size = link.size;
            dl.availability = link.availability;
            dl.url_referrer = link.url_origin.clone();
            let cx = plugin_context(
                shared,
                plugin.id().clone(),
                PluginEnvironment::LinkCheck,
                spec.cancel.clone(),
            );
            let result = tokio::select! {
                biased;
                _ = spec.cancel.cancelled() => return Processed::Cancelled,
                result = shared.link_checker.check_one(plugin, &mut dl, &cx) => result,
            };
            if spec.cancel.is_cancelled() {
                return Processed::Cancelled;
            }
            match result {
                Ok(availability) => {
                    link.availability = availability;
                }
                Err(err) => {
                    link.availability = match err.kind {
                        PluginErrorKind::Offline | PluginErrorKind::FileNotFound => {
                            Availability::Offline
                        }
                        _ => Availability::Uncheckable,
                    };
                    link.properties
                        .insert(props::ERROR.to_string(), Value::String(err.message.clone()));
                }
            }
            if !dl.name.trim().is_empty() {
                link.name = dl.name.clone();
                link.properties.insert(
                    props::ORIGINAL_NAME.to_string(),
                    Value::String(dl.name.clone()),
                );
            }
            link.size = dl.size;
            if let Some(resumeable) = dl.resumeable {
                link.properties
                    .insert(props::RESUMEABLE.to_string(), Value::Bool(resumeable));
            }
            link.plugin_id = plugin.id().clone();
        }
    }

    if let Some(decision) = shared.link_filter.drop_by_file(&link) {
        emit_filtered(shared, spec, &link, &decision);
        return Processed::Filtered;
    }
    let _ = shared.packagizer.run_by_file(&mut link, &pctx);
    Processed::Final(vec![link])
}

fn emit_filtered(
    shared: &CrawlShared,
    spec: &JobSpec,
    link: &CrawledLink,
    decision: &rd_core::FilterDecision,
) {
    shared.events.publish_simple(
        "linkgrabber.filtered",
        serde_json::json!({
            "job_id": spec.id.0,
            "link_id": link.id.0,
            "url": link.url,
            "rule_id": decision.rule_id.0,
            "rule_name": decision.rule_name,
        }),
    );
}

fn raw_unhandled(
    shared: &CrawlShared,
    spec: &JobSpec,
    meta: &LinkMeta,
    url: &str,
    error: Option<String>,
) -> CrawledLink {
    let plugin_id = if is_media_virtual(url) {
        direct_http_id()
    } else {
        Url::parse(url)
            .ok()
            .and_then(|parsed| {
                parsed
                    .host_str()
                    .map(PluginId::hoster)
                    .or_else(|| Some(PluginId::hoster(parsed.scheme())))
            })
            .unwrap_or_else(|| PluginId::hoster("unknown"))
    };
    let mut link = make_link(
        shared,
        spec,
        meta,
        url,
        LinkSeed::new(plugin_id, Availability::Unchecked).name(meta.name_hint.clone()),
    );
    if let Some(error) = error {
        link.properties
            .insert(props::ERROR.to_string(), Value::String(error));
    }
    link
}

async fn handle_file_input(shared: &CrawlShared, spec: &JobSpec, item: &WorkItem) -> Processed {
    if spec.cancel.is_cancelled() {
        return Processed::Cancelled;
    }
    let Some(path) = file_uri_to_path(&item.url) else {
        return Processed::Filtered;
    };
    let Ok(metadata) = std::fs::metadata(&path) else {
        return Processed::Filtered;
    };
    if !metadata.is_file() {
        return Processed::Filtered;
    }
    if metadata.len() > MAX_LOCAL_CONTAINER_BYTES {
        return Processed::Failed("local container exceeds size limit".to_string());
    }
    let Ok(bytes) = std::fs::read(&path) else {
        return Processed::Filtered;
    };
    let input = ContainerInput::new(bytes).with_path(&path);
    let plugin = shared
        .containers
        .iter()
        .find(|plugin| plugin.can_handle(&input))
        .cloned()
        .or_else(|| shared.registry.container_for(&input));
    let Some(plugin) = plugin else {
        // Existing local non-container file: keep as a local link.
        let meta = item.meta.clone();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string);
        let size = i64::try_from(metadata.len()).ok();
        let link = make_link(
            shared,
            spec,
            &meta,
            &item.url,
            LinkSeed::new(PluginId::hoster("local"), Availability::Online)
                .name(name)
                .size(size),
        );
        return Processed::Final(vec![link]);
    };
    let password = item
        .meta
        .password
        .clone()
        .or_else(|| spec.crawler_password.clone());
    let input = if let Some(password) = password {
        input.with_password(password)
    } else {
        input
    };
    let cx = crawl_context(
        shared,
        plugin.id().clone(),
        spec.cancel.clone(),
        Arc::new(|_links| {}),
    );
    let result = plugin.decrypt(input, &cx).await;
    if spec.cancel.is_cancelled() {
        return Processed::Cancelled;
    }
    match result {
        Ok(raw_links) => {
            if raw_links.is_empty() {
                return Processed::Filtered;
            }
            let children = raw_links
                .into_iter()
                .map(|raw| {
                    let mut meta = item.meta.clone();
                    meta.depth += 1;
                    if raw.name.is_some() {
                        meta.name_hint = raw.name;
                    }
                    if meta.url_origin.is_none() {
                        meta.url_origin = Some(item.url.clone());
                    }
                    WorkItem { url: raw.url, meta }
                })
                .collect();
            Processed::Children(children)
        }
        Err(err) => Processed::Failed(format!("container error: {}", err.message)),
    }
}

async fn process_item(
    shared: &CrawlShared,
    spec: &JobSpec,
    item: WorkItem,
    plugin_visited: &mut HashSet<(PluginId, String)>,
) -> Processed {
    if spec.cancel.is_cancelled() {
        return Processed::Cancelled;
    }
    if item.url.to_ascii_lowercase().starts_with("file://") {
        return handle_file_input(shared, spec, &item).await;
    }
    if is_media_virtual(&item.url) {
        let meta = item.meta.clone();
        let link = make_link(
            shared,
            spec,
            &meta,
            &item.url,
            LinkSeed::new(direct_http_id(), Availability::Unchecked),
        );
        return finalize_link(shared, spec, link, None, false, &meta).await;
    }
    let Ok(mut url) = Url::parse(&item.url) else {
        return Processed::Unhandled(Box::new(raw_unhandled(
            shared, spec, &item.meta, &item.url, None,
        )));
    };
    let mut meta = item.meta.clone();
    if meta.depth > shared.config.max_crawl_depth {
        return Processed::Filtered;
    }

    // Rules: REWRITE replacements loop, terminal DIRECTHTTP claims, recursive rules deferred.
    let mut direct_rule = false;
    let mut recursive_match: Option<rd_plugin_decl::RuleMatch> = None;
    let mut rewrite_guard = 0;
    loop {
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        let matches = shared.evaluator.evaluate_at_depth(&url, meta.depth);
        if matches.is_empty() {
            let zero_depth = shared.evaluator.evaluate_at_depth(&url, 0);
            let exceeded = zero_depth.iter().any(|m| {
                m.rule_type.is_recursive()
                    && m.max_decrypt_depth >= 0
                    && meta.depth > m.max_decrypt_depth
            });
            if exceeded {
                return Processed::Filtered;
            }
            break;
        }
        let first = matches[0].clone();
        match first.rule_type {
            RuleType::Rewrite => {
                if rewrite_guard >= 8 {
                    return Processed::Unhandled(Box::new(raw_unhandled(
                        shared,
                        spec,
                        &meta,
                        url.as_str(),
                        Some("rewrite rule loop".to_string()),
                    )));
                }
                let Some(outcome) = shared.evaluator.apply_rewrite(first.rule_index, &url) else {
                    return Processed::Unhandled(Box::new(raw_unhandled(
                        shared,
                        spec,
                        &meta,
                        url.as_str(),
                        Some("rewrite rule failed".to_string()),
                    )));
                };
                let Ok(rewritten) = Url::parse(&outcome.url) else {
                    return Processed::Unhandled(Box::new(raw_unhandled(
                        shared,
                        spec,
                        &meta,
                        &outcome.url,
                        Some("rewrite produced invalid url".to_string()),
                    )));
                };
                if outcome.package_name.is_some() {
                    meta.package_name = outcome.package_name;
                }
                if outcome.password.is_some() {
                    meta.password = outcome.password;
                }
                for (key, value) in outcome.properties {
                    meta.properties.insert(key, Value::String(value));
                }
                url = rewritten;
                rewrite_guard += 1;
            }
            RuleType::DirectHttp => {
                direct_rule = true;
                break;
            }
            RuleType::DeepDecrypt | RuleType::FollowRedirect | RuleType::SubmitForm => {
                recursive_match = Some(first);
                break;
            }
        }
    }

    // Decrypter chain first.
    let chain = shared.registry.decrypter_chain(&url);
    for plugin in chain {
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        let collected: Arc<Mutex<Vec<CrawledLink>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_collected = collected.clone();
        let sink_cancel = spec.cancel.clone();
        let sink: rd_plugin_api::DistributeSink = Arc::new(move |links| {
            if sink_cancel.is_cancelled() {
                return;
            }
            if let Ok(mut guard) = sink_collected.lock() {
                guard.extend(links);
            }
        });
        let mut cx = crawl_context(shared, plugin.id().clone(), spec.cancel.clone(), sink);
        if !plugin.can_handle(&url, &cx) {
            continue;
        }
        let key = (plugin.id().clone(), normalize_url_key(url.as_str()));
        if !plugin_visited.insert(key) {
            continue;
        }
        let semaphore = shared.plugin_semaphore(plugin.id(), plugin.max_concurrent());
        let Ok(_permit) = semaphore.acquire().await else {
            return Processed::Cancelled;
        };
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        let input = CryptedLink {
            url: url.to_string(),
            name: meta.name_hint.clone(),
            container_url: meta.url_container.clone(),
            properties: meta.properties.clone(),
        };
        let result = tokio::select! {
            biased;
            _ = spec.cancel.cancelled() => {
                drop(_permit);
                return Processed::Cancelled;
            }
            result = plugin.decrypt(input, &mut cx) => result,
        };
        drop(_permit);
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        let results = collected
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        if !results.is_empty() {
            let count = results.len();
            let mut children = Vec::new();
            for res in results {
                if res.url.is_empty() {
                    continue;
                }
                let mut child_meta = meta.clone();
                child_meta.depth = meta.depth + 1;
                if count > 1 {
                    child_meta.url_container = Some(url.to_string());
                } else {
                    child_meta.url_content = Some(url.to_string());
                }
                if child_meta.name_hint.is_none() && !res.name.is_empty() {
                    child_meta.name_hint = Some(res.name.clone());
                }
                if child_meta.url_origin.is_none() && res.url_origin.is_none() {
                    child_meta.url_origin = Some(url.to_string());
                }
                if child_meta.url_origin.is_none() {
                    child_meta.url_origin = res.url_origin.clone();
                }
                for (key, value) in &res.properties {
                    child_meta.properties.insert(key.clone(), value.clone());
                }
                children.push(WorkItem {
                    url: res.url,
                    meta: child_meta,
                });
            }
            if children.is_empty() {
                return Processed::Filtered;
            }
            return Processed::Children(children);
        }
        match result {
            Ok(()) => return Processed::Filtered,
            Err(err) => {
                if matches!(
                    err.kind,
                    PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
                ) {
                    let link = make_link(
                        shared,
                        spec,
                        &meta,
                        url.as_str(),
                        LinkSeed::new(plugin.id().clone(), Availability::Offline)
                            .permanent_offline(true),
                    );
                    return finalize_link(shared, spec, link, None, false, &meta).await;
                }
                if matches!(
                    err.kind,
                    PluginErrorKind::Decrypter(
                        DecrypterRetryReason::EmptyFolder
                            | DecrypterRetryReason::EmptyProfile
                            | DecrypterRetryReason::EmptySearchQuery
                    )
                ) {
                    return Processed::Filtered;
                }
                let link = raw_unhandled(shared, spec, &meta, url.as_str(), Some(err.message));
                return Processed::Unhandled(Box::new(link));
            }
        }
    }

    // Virtual container/media links are final after decrypter matching.
    if matches!(url.scheme(), "nzb" | "magnet" | "jd") {
        let link = make_link(
            shared,
            spec,
            &meta,
            url.as_str(),
            LinkSeed::new(PluginId::hoster(url.scheme()), Availability::Unchecked),
        );
        return finalize_link(shared, spec, link, None, false, &meta).await;
    }

    // Hoster matching.
    if let Some(plugin) = shared.registry.host_plugin_for(&url) {
        let is_direct = plugin.id().as_str() == direct_http_id().as_str();
        let allow_direct = if is_direct {
            if direct_rule {
                true
            } else if recursive_match.is_some() {
                false
            } else {
                matches!(
                    shared.config.direct_http_permission,
                    DirectHttpPermission::Always
                )
            }
        } else {
            true
        };
        if allow_direct {
            let wants_deep = is_direct
                && !direct_rule
                && (spec.deep_analyse
                    || url.path().to_ascii_lowercase().ends_with(".m3u8")
                    || url.path().to_ascii_lowercase().ends_with(".mpd"));
            if wants_deep {
                if spec.cancel.is_cancelled() {
                    return Processed::Cancelled;
                }
                let mut profile = BrowserProfile::new();
                let req = RequestSpec::get(url.clone());
                match shared.http.request(&mut profile, req).await {
                    Ok(resp) => {
                        if spec.cancel.is_cancelled() {
                            return Processed::Cancelled;
                        }
                        let inspector = shared.deep.clone();
                        match inspector.inspect(resp, spec.deep_analyse).await {
                            Ok(DeepOutcome::File {
                                url: final_url,
                                name,
                                size,
                            }) => {
                                let link = make_link(
                                    shared,
                                    spec,
                                    &meta,
                                    &final_url,
                                    LinkSeed::new(direct_http_id(), Availability::Online)
                                        .name(Some(name))
                                        .size(size),
                                );
                                return finalize_link(shared, spec, link, None, false, &meta).await;
                            }
                            Ok(DeepOutcome::Page {
                                url: final_url,
                                links,
                                ..
                            }) => {
                                if links.is_empty() {
                                    return Processed::Filtered;
                                }
                                let children = links
                                    .into_iter()
                                    .map(|found| {
                                        let mut child_meta = meta.clone();
                                        child_meta.depth = meta.depth + 1;
                                        if child_meta.url_origin.is_none() {
                                            child_meta.url_origin = Some(final_url.clone());
                                        }
                                        let child_url = match found.kind {
                                            rd_plugin_decl::LinkKind::M3u8 => {
                                                crate::deep::media_child_url(
                                                    crate::deep::MediaKind::M3u8,
                                                    &found.url,
                                                )
                                            }
                                            rd_plugin_decl::LinkKind::Mpd => {
                                                crate::deep::media_child_url(
                                                    crate::deep::MediaKind::Dash,
                                                    &found.url,
                                                )
                                            }
                                            rd_plugin_decl::LinkKind::Generic => found.url,
                                        };
                                        WorkItem {
                                            url: child_url,
                                            meta: child_meta,
                                        }
                                    })
                                    .collect();
                                return Processed::Children(children);
                            }
                            Ok(DeepOutcome::Media { child_url, .. }) => {
                                let mut child_meta = meta.clone();
                                child_meta.depth = meta.depth + 1;
                                if child_meta.url_origin.is_none() {
                                    child_meta.url_origin = Some(url.to_string());
                                }
                                return Processed::Children(vec![WorkItem {
                                    url: child_url,
                                    meta: child_meta,
                                }]);
                            }
                            Err(err) => {
                                return Processed::Unhandled(Box::new(raw_unhandled(
                                    shared,
                                    spec,
                                    &meta,
                                    url.as_str(),
                                    Some(err.to_string()),
                                )));
                            }
                        }
                    }
                    Err(err) => {
                        return Processed::Unhandled(Box::new(raw_unhandled(
                            shared,
                            spec,
                            &meta,
                            url.as_str(),
                            Some(err.to_string()),
                        )));
                    }
                }
            }
            let link = make_link(
                shared,
                spec,
                &meta,
                url.as_str(),
                LinkSeed::new(plugin.id().clone(), Availability::Unchecked)
                    .name(meta.name_hint.clone()),
            );
            let need_check = shared.config.do_link_check;
            return finalize_link(shared, spec, link, Some(&plugin), need_check, &meta).await;
        }
    }

    // Recursive rules for unclaimed URLs.
    if let Some(matched) = recursive_match {
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        if let Some(name) = &matched.package_name {
            meta.package_name = Some(name.clone());
        }
        if let Some(password) = &matched.password {
            meta.password = Some(password.clone());
        }
        let mut profile = BrowserProfile::new();
        let mut child_links: Option<Vec<String>> = None;
        let mut error: Option<String> = None;
        match matched.rule_type {
            RuleType::FollowRedirect => {
                match shared
                    .evaluator
                    .follow_redirect(shared.http.as_ref(), &mut profile, matched.rule_index, &url)
                    .await
                {
                    Ok(outcome) => {
                        if outcome.final_url.as_str() == url.as_str() {
                            return Processed::Filtered;
                        }
                        child_links = Some(vec![outcome.final_url.to_string()]);
                    }
                    Err(err) => error = Some(err.to_string()),
                }
            }
            RuleType::DeepDecrypt => {
                match shared
                    .evaluator
                    .deep_decrypt(shared.http.as_ref(), &mut profile, matched.rule_index, &url)
                    .await
                {
                    Ok(outcome) => {
                        child_links = Some(outcome.links.into_iter().map(|l| l.url).collect());
                    }
                    Err(err) => error = Some(err.to_string()),
                }
            }
            RuleType::SubmitForm => {
                match shared
                    .evaluator
                    .submit_form(shared.http.as_ref(), &mut profile, matched.rule_index, &url)
                    .await
                {
                    Ok(outcome) => {
                        child_links = Some(outcome.links.into_iter().map(|l| l.url).collect());
                    }
                    Err(err) => error = Some(err.to_string()),
                }
            }
            _ => {}
        }
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        if let Some(links) = child_links {
            if links.is_empty() {
                return Processed::Filtered;
            }
            let children = links
                .into_iter()
                .map(|child_url| {
                    let mut child_meta = meta.clone();
                    child_meta.depth = meta.depth + 1;
                    if child_meta.url_origin.is_none() {
                        child_meta.url_origin = Some(url.to_string());
                    }
                    WorkItem {
                        url: child_url,
                        meta: child_meta,
                    }
                })
                .collect();
            return Processed::Children(children);
        }
        if let Some(err) = error {
            let link = raw_unhandled(shared, spec, &meta, url.as_str(), Some(err));
            return Processed::Unhandled(Box::new(link));
        }
    }

    Processed::Unhandled(Box::new(raw_unhandled(
        shared,
        spec,
        &meta,
        url.as_str(),
        None,
    )))
}

/// Execute one crawl job to completion, buffering all results for generation-safe ingress.
pub(crate) async fn run_crawl(shared: Arc<CrawlShared>, spec: JobSpec) -> CrawlReport {
    if spec.cancel.is_cancelled() {
        return CrawlReport::cancelled(spec.id);
    }
    let mut initial_urls = extract_urls(&spec.text);
    initial_urls.extend(extract_file_uris(&spec.text));
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<WorkItem> = VecDeque::new();
    for raw in initial_urls {
        let key = normalize_url_key(&raw);
        if !visited.insert(key) {
            continue;
        }
        queue.push_back(WorkItem {
            url: raw,
            meta: LinkMeta {
                depth: 0,
                package_name: spec.package_name.clone(),
                destination_folder: spec.destination_folder.clone(),
                url_origin: spec.custom_source_url.clone(),
                ..LinkMeta::default()
            },
        });
    }
    let mut plugin_visited: HashSet<(PluginId, String)> = HashSet::new();
    let mut links: Vec<CrawledLink> = Vec::new();
    let mut unhandled: Vec<CrawledLink> = Vec::new();
    let mut filtered: u64 = 0;

    while let Some(item) = queue.pop_front() {
        if spec.cancel.is_cancelled() {
            return CrawlReport::cancelled(spec.id);
        }
        let Ok(_permit) = shared.crawler_permits.acquire().await else {
            return CrawlReport::cancelled(spec.id);
        };
        if spec.cancel.is_cancelled() {
            return CrawlReport::cancelled(spec.id);
        }
        let processed = process_item(&shared, &spec, item, &mut plugin_visited).await;
        drop(_permit);
        match processed {
            Processed::Final(new_links) => {
                for mut link in new_links {
                    let mut flags = CrawledLinkFlags::ENABLED;
                    if spec.deep_analyse {
                        flags |= CrawledLinkFlags::CRAWL_DEEP;
                    }
                    if spec.auto_confirm {
                        flags |= CrawledLinkFlags::AUTO_CONFIRM;
                    }
                    if spec.auto_start {
                        if link.availability == Availability::Offline {
                            flags.remove(CrawledLinkFlags::AUTO_START);
                        } else {
                            flags |= CrawledLinkFlags::AUTO_START;
                        }
                    }
                    link.properties
                        .insert(props::FLAGS.to_string(), Value::from(flags.bits()));
                    links.push(link);
                }
            }
            Processed::Children(children) => {
                for child in children.into_iter().rev() {
                    let key = normalize_url_key(&child.url);
                    if visited.insert(key) {
                        queue.push_front(child);
                    }
                }
            }
            Processed::Unhandled(link) => unhandled.push(*link),
            Processed::Filtered => filtered += 1,
            Processed::Failed(message) => return CrawlReport::failed(spec.id, message),
            Processed::Cancelled => return CrawlReport::cancelled(spec.id),
        }
    }
    if spec.cancel.is_cancelled() {
        return CrawlReport::cancelled(spec.id);
    }
    let _ = topics::LINKGRABBER_LIST_CHANGED;
    CrawlReport {
        job_id: spec.id,
        links,
        unhandled,
        filtered,
        cancelled: false,
        error: None,
    }
}
