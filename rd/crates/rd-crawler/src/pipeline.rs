//! Crawl pipeline: URL dispatch, decrypter chain, hoster matching, rules, hooks.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use rd_core::{
    ArchiveInfo, Availability, Clock, CrawledLink, EventBus, IdGen, JobId, LinkOrigin, PackageId,
    PluginId,
};
use rd_http::{BrowserProfile, HttpClient, RequestSpec};
use rd_plugin_api::{
    ContainerInput, ContainerPlugin, CrawlContext, CryptedLink, DecrypterPlugin,
    DecrypterRetryReason, HostPlugin, MemoryPluginConfigStore, PluginConfigStore, PluginContext,
    PluginEnvironment, PluginError, PluginErrorKind, PluginFeatures, PluginRegistry,
};
use rd_plugin_decl::RuleType;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{
    default_delay_policy, CrawlDelayPolicy, DirectHttpPermission, LinkGrabberConfig,
};
use crate::container::{builtin_containers, DlcKeyProvider};
use crate::deep::{DeepInspector, DeepOutcome};
use crate::dupe::normalize_url_key;
use crate::linkchecker::LinkChecker;
use crate::linkname_cleaner::is_archive_name;
use crate::retry::{self, RetryAction, RETRY_HOST};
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
    pub plugin_config: Option<Arc<dyn PluginConfigStore>>,
    pub delay_policy: Option<Arc<dyn CrawlDelayPolicy>>,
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
    pub delay: Arc<dyn CrawlDelayPolicy>,
}

impl CrawlShared {
    pub(crate) fn new(wiring: CrawlWiring) -> Self {
        let crawler_threads = wiring.config.crawler_threads.max(1);
        let deep = DeepInspector::with_limits(wiring.config.deep_limits);
        let linkchecker_threads = wiring.config.linkchecker_threads;
        let delay = wiring
            .delay_policy
            .unwrap_or_else(|| default_delay_policy(&wiring.config, wiring.registry.clone()));
        let plugin_config: Arc<dyn PluginConfigStore> = wiring
            .plugin_config
            .unwrap_or_else(|| Arc::new(MemoryPluginConfigStore::new()));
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
            plugin_config,
            temp_dir: std::env::temp_dir(),
            containers: builtin_containers(wiring.dlc_key_provider),
            deep,
            delay,
        }
    }

    fn decrypter_permit_count(&self, plugin: &dyn DecrypterPlugin) -> usize {
        self.registry
            .descriptor(plugin.id())
            .and_then(|descriptor| descriptor.manifest.max_concurrent)
            .map(|max| usize::try_from(max).unwrap_or(usize::MAX))
            .unwrap_or_else(|| plugin.max_concurrent())
            .max(1)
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

#[derive(Clone)]
struct WorkItem {
    url: String,
    meta: LinkMeta,
    retry_attempt: u32,
    embedded_checked: bool,
    fallback: Option<Arc<WorkItem>>,
}

enum Processed {
    Final(Vec<CrawledLink>),
    Children(Vec<WorkItem>),
    Unhandled(Box<CrawledLink>),
    Filtered,
    Failed(String),
    Cancelled,
    Retry {
        item: Box<WorkItem>,
        plugin_id: PluginId,
        delay: Duration,
    },
}

async fn wait_or_cancel(cancel: &CancellationToken, delay: Duration) -> bool {
    if delay.is_zero() {
        return cancel.is_cancelled();
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(delay) => cancel.is_cancelled(),
    }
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

fn media_virtual_plugin_id(raw: &str) -> PluginId {
    if is_media_virtual(raw) {
        PluginId::hoster("m3u8")
    } else {
        direct_http_id()
    }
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

struct RetryPlaceholder<'a> {
    original_url: &'a str,
    plugin_id: &'a PluginId,
    reason: DecrypterRetryReason,
    message: &'a str,
    attempt: u32,
    temp_unavailable: bool,
}

fn make_retry_placeholder(
    shared: &CrawlShared,
    spec: &JobSpec,
    meta: &LinkMeta,
    placeholder: &RetryPlaceholder<'_>,
) -> CrawledLink {
    let RetryPlaceholder {
        original_url,
        plugin_id,
        reason,
        message,
        attempt,
        temp_unavailable,
    } = *placeholder;
    let url = retry::retry_placeholder_url(reason, original_url);
    let base_name = meta
        .name_hint
        .clone()
        .or_else(|| rd_core::url_file_name(original_url))
        .unwrap_or_else(|| plugin_id.name().to_string());
    let explanation = if message.trim().is_empty() {
        reason.as_str().to_string()
    } else {
        message.trim().to_string()
    };
    let availability = if temp_unavailable {
        Availability::Uncheckable
    } else {
        Availability::Unchecked
    };
    let seed = LinkSeed::new(PluginId::hoster(RETRY_HOST), availability)
        .name(Some(format!("{explanation}!{base_name}")));
    let mut link = make_link(shared, spec, meta, &url, seed);
    link.hoster = RETRY_HOST.to_string();
    link.plugin_id = PluginId::hoster(RETRY_HOST);
    link.properties.insert(
        props::RETRY_REASON.to_string(),
        Value::String(reason.as_str().to_string()),
    );
    link.properties.insert(
        props::RETRY_SOURCE_PLUGIN.to_string(),
        Value::String(plugin_id.to_string()),
    );
    link.properties.insert(
        props::RETRY_ORIGINAL_URL.to_string(),
        Value::String(original_url.to_string()),
    );
    if attempt > 0 {
        link.properties
            .insert(props::RETRY_COUNT.to_string(), Value::from(attempt));
    }
    if temp_unavailable {
        link.properties
            .insert(props::TEMP_UNAVAILABLE.to_string(), Value::Bool(true));
    }
    if !message.trim().is_empty() {
        link.properties
            .insert(props::ERROR.to_string(), Value::String(message.to_string()));
    }
    if !link.properties.contains_key(props::COMMENT) {
        link.properties
            .insert(props::COMMENT.to_string(), Value::String(explanation));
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
        media_virtual_plugin_id(url)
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

async fn handle_file_input(
    shared: &CrawlShared,
    spec: &JobSpec,
    url: &str,
    source_meta: &LinkMeta,
) -> Processed {
    if spec.cancel.is_cancelled() {
        return Processed::Cancelled;
    }
    let Some(path) = file_uri_to_path(url) else {
        return Processed::Filtered;
    };
    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        return Processed::Filtered;
    };
    if !metadata.is_file() {
        return Processed::Filtered;
    }
    if metadata.len() > MAX_LOCAL_CONTAINER_BYTES {
        return Processed::Failed("local container exceeds size limit".to_string());
    }
    let Ok(bytes) = tokio::fs::read(&path).await else {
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
        let meta = source_meta.clone();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string);
        let size = i64::try_from(metadata.len()).ok();
        let link = make_link(
            shared,
            spec,
            &meta,
            url,
            LinkSeed::new(PluginId::hoster("local"), Availability::Online)
                .name(name)
                .size(size),
        );
        return Processed::Final(vec![link]);
    };
    let password = source_meta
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
    let result = tokio::select! {
        biased;
        _ = spec.cancel.cancelled() => return Processed::Cancelled,
        result = plugin.decrypt(input, &cx) => result,
    };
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
                    let mut meta = source_meta.clone();
                    meta.depth += 1;
                    if raw.name.is_some() {
                        meta.name_hint = raw.name;
                    }
                    if meta.url_origin.is_none() {
                        meta.url_origin = Some(url.to_string());
                    }
                    WorkItem {
                        url: raw.url,
                        meta,
                        retry_attempt: 0,
                        embedded_checked: false,
                        fallback: None,
                    }
                })
                .collect();
            Processed::Children(children)
        }
        Err(err) => Processed::Failed(format!("container error: {}", err.message)),
    }
}

async fn handle_decrypter_failure(
    shared: &CrawlShared,
    spec: &JobSpec,
    meta: &LinkMeta,
    original_url: &str,
    plugin_id: &PluginId,
    attempt: u32,
    err: PluginError,
) -> Processed {
    let Some(reason) = retry::reason_from_error(&err) else {
        return match err.kind {
            PluginErrorKind::Skip(_)
            | PluginErrorKind::ConditionalSkip(_)
            | PluginErrorKind::Stopped => Processed::Filtered,
            _ => Processed::Unhandled(Box::new(raw_unhandled(
                shared,
                spec,
                meta,
                original_url,
                Some(err.message),
            ))),
        };
    };
    let message = if err.message.trim().is_empty() {
        reason.as_str().to_string()
    } else {
        err.message
    };
    match retry::action(reason) {
        RetryAction::PermanentOffline => {
            let link = make_link(
                shared,
                spec,
                meta,
                original_url,
                LinkSeed::new(plugin_id.clone(), Availability::Offline).permanent_offline(true),
            );
            finalize_link(shared, spec, link, None, false, meta).await
        }
        RetryAction::Filter => Processed::Filtered,
        RetryAction::Unsupported => Processed::Unhandled(Box::new(raw_unhandled(
            shared,
            spec,
            meta,
            original_url,
            Some(message),
        ))),
        RetryAction::PluginDefect => {
            tracing::error!(
                plugin = %plugin_id,
                url = original_url,
                error = %message,
                "decrypter plugin defect"
            );
            Processed::Unhandled(Box::new(raw_unhandled(
                shared,
                spec,
                meta,
                original_url,
                Some(message),
            )))
        }
        RetryAction::Placeholder { temp_unavailable } => {
            if retry::retry_ignored(shared.plugin_config.as_ref(), reason) {
                return Processed::Filtered;
            }
            let link = make_retry_placeholder(
                shared,
                spec,
                meta,
                &RetryPlaceholder {
                    original_url,
                    plugin_id,
                    reason,
                    message: &message,
                    attempt,
                    temp_unavailable,
                },
            );
            finalize_link(shared, spec, link, None, false, meta).await
        }
        RetryAction::DelayedRetry => {
            if retry::retry_ignored(shared.plugin_config.as_ref(), reason) {
                return Processed::Filtered;
            }
            if attempt < shared.config.retry_max_count {
                let delay = shared.delay.retry_delay(reason, attempt + 1);
                return Processed::Retry {
                    item: Box::new(WorkItem {
                        url: original_url.to_string(),
                        meta: meta.clone(),
                        retry_attempt: attempt + 1,
                        embedded_checked: false,
                        fallback: None,
                    }),
                    plugin_id: plugin_id.clone(),
                    delay,
                };
            }
            let link = make_retry_placeholder(
                shared,
                spec,
                meta,
                &RetryPlaceholder {
                    original_url,
                    plugin_id,
                    reason,
                    message: &message,
                    attempt,
                    temp_unavailable: false,
                },
            );
            finalize_link(shared, spec, link, None, false, meta).await
        }
    }
}

fn strip_directhttp_prefix(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let prefix = trimmed.get(..13)?;
    prefix
        .eq_ignore_ascii_case("directhttp://")
        .then_some(trimmed[13..].trim())
}

fn normalize_directhttp_target(rest: &str) -> Option<String> {
    let candidate = if rest
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || rest
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        rest.to_string()
    } else if rest.contains("://") {
        return None;
    } else {
        format!("http://{rest}")
    };
    let url = Url::parse(&candidate).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.to_string())
}

fn remote_container_type(url: &Url) -> Option<&'static str> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let path = url.path().to_ascii_lowercase();
    let file = path.rsplit('/').next()?;
    let (_, ext) = file.rsplit_once('.')?;
    ["dlc", "ccf", "rsdf", "nzb", "sfdl"]
        .into_iter()
        .find(|known| *known == ext)
}

fn auto_import_enabled(shared: &CrawlShared) -> bool {
    if !shared.config.auto_import_container {
        return false;
    }
    for key in ["auto_import_container", "autoImportContainer"] {
        if let Some(value) = shared
            .plugin_config
            .get(key)
            .and_then(|value| value.as_bool())
        {
            return value;
        }
    }
    true
}

fn remote_container_candidate(
    shared: &CrawlShared,
    url: &Url,
    direct_rule: bool,
    has_recursive: bool,
    direct_requested: bool,
) -> Option<&'static str> {
    if !auto_import_enabled(shared) || direct_rule || has_recursive || direct_requested {
        return None;
    }
    let kind = remote_container_type(url)?;
    if let Some(plugin) = shared.registry.host_plugin_for(url) {
        if plugin.id().as_str() != direct_http_id().as_str() {
            return None;
        }
    }
    Some(kind)
}

async fn try_remote_container_import(
    shared: &CrawlShared,
    spec: &JobSpec,
    url: &Url,
    kind: &str,
    meta: &LinkMeta,
) -> Option<Processed> {
    if spec.cancel.is_cancelled() {
        return Some(Processed::Cancelled);
    }
    let mut profile = BrowserProfile::new();
    let request = RequestSpec::get(url.clone());
    let response = tokio::select! {
        biased;
        _ = spec.cancel.cancelled() => return Some(Processed::Cancelled),
        response = shared.http.request(&mut profile, request) => match response {
            Ok(response) => response,
            Err(_) => return None,
        },
    };
    if !(200..300).contains(&response.status) {
        return None;
    }
    let content_type = response
        .header("content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let disposition_match = response
        .content_disposition_filename()
        .is_some_and(|name| name.to_ascii_lowercase().contains(kind));
    let text_type = content_type.contains("text");
    let maybe_dlc = kind == "dlc" && text_type;
    let content_length = response.content_length();
    let body_signal =
        content_length.unwrap_or(0) > 100 && (content_type.is_empty() || maybe_dlc || !text_type);
    if !(disposition_match || body_signal) {
        return None;
    }
    let limit = usize::try_from(MAX_LOCAL_CONTAINER_BYTES).unwrap_or(usize::MAX);
    if content_length.is_some_and(|len| len > MAX_LOCAL_CONTAINER_BYTES) {
        return Some(Processed::Failed(
            "remote container exceeds size limit".to_string(),
        ));
    }
    let mut stream = response.body.stream();
    let mut bytes = Vec::new();
    loop {
        let next = tokio::select! {
            biased;
            _ = spec.cancel.cancelled() => return Some(Processed::Cancelled),
            next = stream.next() => next,
        };
        match next {
            None => break,
            Some(Err(_)) => return None,
            Some(Ok(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > limit {
                    return Some(Processed::Failed(
                        "remote container exceeds size limit".to_string(),
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
        }
    }
    if bytes.is_empty() {
        return None;
    }
    let input = ContainerInput::new(bytes).with_path(format!("remote.{kind}"));
    let input = if let Some(password) = meta
        .password
        .clone()
        .or_else(|| spec.crawler_password.clone())
    {
        input.with_password(password)
    } else {
        input
    };
    let plugin = shared
        .containers
        .iter()
        .find(|plugin| plugin.can_handle(&input))
        .cloned()
        .or_else(|| shared.registry.container_for(&input));
    let plugin = plugin?;
    let cx = crawl_context(
        shared,
        plugin.id().clone(),
        spec.cancel.clone(),
        Arc::new(|_links| {}),
    );
    let result = tokio::select! {
        biased;
        _ = spec.cancel.cancelled() => return Some(Processed::Cancelled),
        result = plugin.decrypt(input, &cx) => result,
    };
    let raw_links = match result {
        Ok(links) if !links.is_empty() => links,
        _ => return None,
    };
    let children = raw_links
        .into_iter()
        .map(|raw| {
            let mut child_meta = meta.clone();
            child_meta.depth += 1;
            if raw.name.is_some() {
                child_meta.name_hint = raw.name;
            }
            if child_meta.url_origin.is_none() {
                child_meta.url_origin = Some(url.to_string());
            }
            WorkItem {
                url: raw.url,
                meta: child_meta,
                retry_attempt: 0,
                embedded_checked: false,
                fallback: None,
            }
        })
        .collect();
    Some(Processed::Children(children))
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
    if is_media_virtual(&item.url) {
        let meta = item.meta.clone();
        let link = make_link(
            shared,
            spec,
            &meta,
            &item.url,
            LinkSeed::new(media_virtual_plugin_id(&item.url), Availability::Unchecked),
        );
        return finalize_link(shared, spec, link, None, false, &meta).await;
    }
    if retry::is_retry_placeholder_url(&item.url) {
        let meta = item.meta.clone();
        let (reason, original_url) = retry::parse_retry_placeholder_url(&item.url)
            .unwrap_or((DecrypterRetryReason::PluginDefect, item.url.clone()));
        let seed = LinkSeed::new(PluginId::hoster(RETRY_HOST), Availability::Unchecked)
            .name(meta.name_hint.clone());
        let mut link = make_link(shared, spec, &meta, &item.url, seed);
        link.hoster = RETRY_HOST.to_string();
        link.plugin_id = PluginId::hoster(RETRY_HOST);
        link.properties.insert(
            props::RETRY_REASON.to_string(),
            Value::String(reason.as_str().to_string()),
        );
        link.properties.insert(
            props::RETRY_ORIGINAL_URL.to_string(),
            Value::String(original_url),
        );
        return finalize_link(shared, spec, link, None, false, &meta).await;
    }
    let direct_requested = strip_directhttp_prefix(&item.url).is_some();
    let normalized_item_url = if let Some(rest) = strip_directhttp_prefix(&item.url) {
        match normalize_directhttp_target(rest) {
            Some(target) => target,
            None => {
                return Processed::Unhandled(Box::new(raw_unhandled(
                    shared,
                    spec,
                    &item.meta,
                    &item.url,
                    Some("invalid directhttp url".to_string()),
                )));
            }
        }
    } else {
        item.url.clone()
    };
    let Ok(mut url) = Url::parse(&normalized_item_url) else {
        return Processed::Unhandled(Box::new(raw_unhandled(
            shared,
            spec,
            &item.meta,
            &normalized_item_url,
            None,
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

    if direct_requested {
        recursive_match = None;
    }
    if url.scheme() == "file" {
        return handle_file_input(shared, spec, url.as_str(), &meta).await;
    }

    let remote_container_kind = remote_container_candidate(
        shared,
        &url,
        direct_rule,
        recursive_match.is_some(),
        direct_requested,
    );
    let mut remote_container_checked = false;

    // Decrypter chain first; registry order puts GENERIC decrypters last.
    // Remote container auto-import is the GENERIC container decrypter.
    let chain = if direct_requested {
        Vec::new()
    } else {
        shared.registry.decrypter_chain(&url)
    };
    for plugin in chain {
        if remote_container_type(&url).is_some()
            && !auto_import_enabled(shared)
            && plugin.features().contains(PluginFeatures::GENERIC)
        {
            continue;
        }
        if !remote_container_checked && plugin.features().contains(PluginFeatures::GENERIC) {
            remote_container_checked = true;
            if let Some(kind) = remote_container_kind {
                if let Some(outcome) =
                    try_remote_container_import(shared, spec, &url, kind, &meta).await
                {
                    return outcome;
                }
                break;
            }
        }
        if spec.cancel.is_cancelled() {
            return Processed::Cancelled;
        }
        if let Some(max_depth) = plugin.max_decrypt_depth() {
            if u32::try_from(meta.depth).is_ok_and(|depth| depth > max_depth) {
                continue;
            }
        }
        let collected: Arc<Mutex<Vec<Vec<CrawledLink>>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_collected = collected.clone();
        let sink_cancel = spec.cancel.clone();
        let sink: rd_plugin_api::DistributeSink = Arc::new(move |links| {
            if sink_cancel.is_cancelled() || links.is_empty() {
                return;
            }
            if let Ok(mut guard) = sink_collected.lock() {
                guard.push(links);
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
        let semaphore =
            shared.plugin_semaphore(plugin.id(), shared.decrypter_permit_count(plugin.as_ref()));
        let _permit = tokio::select! {
            biased;
            _ = spec.cancel.cancelled() => return Processed::Cancelled,
            permit = semaphore.acquire() => match permit {
                Ok(permit) => permit,
                Err(_) => return Processed::Cancelled,
            },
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
        let batches = collected
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        let count: usize = batches.iter().map(Vec::len).sum();
        if count > 0 {
            let mut children = Vec::with_capacity(count);
            for (batch_index, batch) in batches.into_iter().enumerate() {
                if batch_index > 0 {
                    if let Some(delay) = shared.delay.between_batches(plugin.id()) {
                        if wait_or_cancel(&spec.cancel, delay).await {
                            return Processed::Cancelled;
                        }
                    }
                    if spec.cancel.is_cancelled() {
                        return Processed::Cancelled;
                    }
                }
                for res in batch {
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
                        retry_attempt: 0,
                        embedded_checked: false,
                        fallback: None,
                    });
                }
            }
            if children.is_empty() {
                return Processed::Filtered;
            }
            return Processed::Children(children);
        }
        match result {
            Ok(()) => return Processed::Filtered,
            Err(err) => {
                return handle_decrypter_failure(
                    shared,
                    spec,
                    &meta,
                    url.as_str(),
                    plugin.id(),
                    item.retry_attempt,
                    err,
                )
                .await;
            }
        }
    }
    if !remote_container_checked {
        if let Some(kind) = remote_container_kind {
            if let Some(outcome) =
                try_remote_container_import(shared, spec, &url, kind, &meta).await
            {
                return outcome;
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

    let host_plugin = if direct_requested {
        shared.registry.host_plugin_by_id(&direct_http_id())
    } else {
        shared.registry.host_plugin_for(&url)
    };
    if let Some(plugin) = host_plugin {
        let is_direct = plugin.id().as_str() == direct_http_id().as_str();
        if is_direct
            && !direct_requested
            && !direct_rule
            && recursive_match.is_none()
            && !item.embedded_checked
        {
            let embedded = crate::embedded::extract_embedded_urls(url.as_str());
            if !embedded.is_empty() {
                let fallback = Arc::new(WorkItem {
                    url: url.to_string(),
                    meta: meta.clone(),
                    retry_attempt: item.retry_attempt,
                    embedded_checked: true,
                    fallback: None,
                });
                let children = embedded
                    .into_iter()
                    .map(|candidate| {
                        let mut child_meta = meta.clone();
                        child_meta.depth = meta.depth + 1;
                        if child_meta.url_origin.is_none() {
                            child_meta.url_origin = Some(url.to_string());
                        }
                        WorkItem {
                            url: candidate,
                            meta: child_meta,
                            retry_attempt: 0,
                            embedded_checked: false,
                            fallback: Some(Arc::clone(&fallback)),
                        }
                    })
                    .collect();
                return Processed::Children(children);
            }
        }
        let allow_direct = if is_direct {
            if direct_requested {
                !matches!(
                    shared.config.direct_http_permission,
                    DirectHttpPermission::Forbidden
                ) && (matches!(
                    shared.config.direct_http_permission,
                    DirectHttpPermission::Always
                ) || direct_rule)
            } else if direct_rule {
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
                && !direct_requested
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
                let request_result = tokio::select! {
                    biased;
                    _ = spec.cancel.cancelled() => return Processed::Cancelled,
                    result = shared.http.request(&mut profile, req) => result,
                };
                match request_result {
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
                                directory_index,
                                ..
                            }) => {
                                let virtual_url = format!("jd://directoryindex://{final_url}");
                                let directory_handled = directory_index
                                    && Url::parse(&virtual_url).ok().is_some_and(|parsed| {
                                        !shared.registry.decrypter_chain(&parsed).is_empty()
                                    });
                                let child_urls: Vec<String> = if directory_handled {
                                    vec![virtual_url]
                                } else {
                                    links
                                        .into_iter()
                                        .map(|found| match found.kind {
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
                                        })
                                        .collect()
                                };
                                if child_urls.is_empty() {
                                    return Processed::Filtered;
                                }
                                let children = child_urls
                                    .into_iter()
                                    .map(|child_url| {
                                        let mut child_meta = meta.clone();
                                        child_meta.depth = meta.depth + 1;
                                        if child_meta.url_origin.is_none() {
                                            child_meta.url_origin = Some(final_url.clone());
                                        }
                                        WorkItem {
                                            url: child_url,
                                            meta: child_meta,
                                            retry_attempt: 0,
                                            embedded_checked: false,
                                            fallback: None,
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
                                    retry_attempt: 0,
                                    embedded_checked: false,
                                    fallback: None,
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
                let rule_result = tokio::select! {
                    biased;
                    _ = spec.cancel.cancelled() => return Processed::Cancelled,
                    result = shared.evaluator.follow_redirect(shared.http.as_ref(), &mut profile, matched.rule_index, &url) => result,
                };
                match rule_result {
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
                let rule_result = tokio::select! {
                    biased;
                    _ = spec.cancel.cancelled() => return Processed::Cancelled,
                    result = shared.evaluator.deep_decrypt(shared.http.as_ref(), &mut profile, matched.rule_index, &url) => result,
                };
                match rule_result {
                    Ok(outcome) => {
                        child_links = Some(outcome.links.into_iter().map(|l| l.url).collect());
                    }
                    Err(err) => error = Some(err.to_string()),
                }
            }
            RuleType::SubmitForm => {
                let rule_result = tokio::select! {
                    biased;
                    _ = spec.cancel.cancelled() => return Processed::Cancelled,
                    result = shared.evaluator.submit_form(shared.http.as_ref(), &mut profile, matched.rule_index, &url) => result,
                };
                match rule_result {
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
                        retry_attempt: 0,
                        embedded_checked: false,
                        fallback: None,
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

    if let Some(fallback) = item.fallback {
        let fallback = Arc::unwrap_or_clone(fallback);
        return Box::pin(process_item(shared, spec, fallback, plugin_visited)).await;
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
            retry_attempt: 0,
            embedded_checked: false,
            fallback: None,
        });
    }
    let mut plugin_visited: HashSet<(PluginId, String)> = HashSet::new();
    let mut self_passed: HashSet<String> = HashSet::new();
    let mut links: Vec<CrawledLink> = Vec::new();
    let mut unhandled: Vec<CrawledLink> = Vec::new();
    let mut filtered: u64 = 0;

    while let Some(item) = queue.pop_front() {
        if spec.cancel.is_cancelled() {
            return CrawlReport::cancelled(spec.id);
        }
        let _permit = tokio::select! {
            biased;
            _ = spec.cancel.cancelled() => return CrawlReport::cancelled(spec.id),
            permit = shared.crawler_permits.acquire() => match permit {
                Ok(permit) => permit,
                Err(_) => return CrawlReport::cancelled(spec.id),
            },
        };
        if spec.cancel.is_cancelled() {
            return CrawlReport::cancelled(spec.id);
        }
        let parent_key = normalize_url_key(&item.url);
        let processed = process_item(&shared, &spec, item, &mut plugin_visited).await;
        drop(_permit);
        if spec.cancel.is_cancelled() {
            return CrawlReport::cancelled(spec.id);
        }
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
                    let self_pass = key == parent_key
                        && Url::parse(&child.url)
                            .ok()
                            .and_then(|url| shared.registry.host_plugin_for(&url))
                            .is_some_and(|plugin| {
                                !plugin.features().contains(PluginFeatures::GENERIC)
                            })
                        && self_passed.insert(key.clone());
                    if self_pass || visited.insert(key) {
                        queue.push_front(child);
                    }
                }
            }
            Processed::Unhandled(link) => unhandled.push(*link),
            Processed::Filtered => filtered += 1,
            Processed::Failed(message) => return CrawlReport::failed(spec.id, message),
            Processed::Cancelled => return CrawlReport::cancelled(spec.id),
            Processed::Retry {
                item,
                plugin_id,
                delay,
            } => {
                plugin_visited.remove(&(plugin_id, normalize_url_key(&item.url)));
                if wait_or_cancel(&spec.cancel, delay).await {
                    return CrawlReport::cancelled(spec.id);
                }
                queue.push_front(*item);
            }
        }
    }
    if spec.cancel.is_cancelled() {
        return CrawlReport::cancelled(spec.id);
    }
    CrawlReport {
        job_id: spec.id,
        links,
        unhandled,
        filtered,
        cancelled: false,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_media_links_route_m3u8_and_dash_to_m3u8_hoster() {
        assert_eq!(
            media_virtual_plugin_id("m3u8://https://cdn.test/master.m3u8"),
            PluginId::hoster("m3u8")
        );
        assert_eq!(
            media_virtual_plugin_id("dash://https://cdn.test/manifest.mpd"),
            PluginId::hoster("m3u8")
        );
        assert!(is_media_virtual("m3u8://https://cdn.test/master.m3u8"));
        assert!(is_media_virtual("dash://https://cdn.test/manifest.mpd"));
        assert_eq!(
            virtual_media_name("m3u8://https://cdn.test/master.m3u8"),
            "master.m3u8"
        );
        assert!(strip_directhttp_prefix("m3u8://https://cdn.test/master.m3u8").is_none());
    }
}
