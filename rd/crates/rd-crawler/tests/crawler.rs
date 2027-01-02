use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rd_config::AppPaths;
use rd_core::{
    Availability, Clock, CrawledLink, EventBus, FixedClock, IdGen, JobId, LinkCollectingJob,
    LinkId, LinkOrigin, PackagizerContext, PackagizerHook, PackagizerOutcome, PluginId, SeqIdGen,
};
use rd_crawler::{
    clean_display_name, clean_package_name, derive_package_name_from_filename, extract_urls,
    normalize_url_key, parse_retry_placeholder_url, rule_from_core, strip_archive_suffix,
    CrawlDelayPolicy, CrawledLinkFlags, CrawledStore, DeepClass, DeepInspector, DeepLimits,
    DeepOutcome, DirectHttpPermission, DlcContainer, DlcKeyError, DlcKeyProvider,
    InternetShortcutContainer, JobStatus, LinkChecker, LinkGrabberConfig, LinkGrabberDeps,
    LinkGrabberHandle, LinkGrabberService, LinkGrabberSnapshot, MediaKind, NzbContainer,
    SfdlContainer, RETRY_HOST, ROUND_SIZE,
};
use rd_http::testkit::{fixture_engine, FixtureResponse, FixtureTransport};
use rd_http::{BrowserProfile, HttpClient, Method, Response, ResponseBody};
use rd_plugin_api::{
    ContainerInput, ContainerPlugin, CrawlContext, CryptedLink, DecrypterPlugin,
    DecrypterRetryReason, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry,
    MemoryPluginConfigStore, PluginConfigStore, PluginContext, PluginError, PluginFeatures,
    PluginKind, PluginManifest, PluginRegistry, PluginRegistryBuilder,
};
use rd_plugin_decl::{LinkCrawlerRule as DeclRule, RuleType};
use rd_store::Store;
use serde_json::Value;
use tokio::sync::broadcast;
use tokio::sync::Notify;
use url::Url;

const EPOCH: i64 = 1_700_000_000_000;

fn manifest(
    id: &str,
    kind: PluginKind,
    name: &str,
    hosts: Vec<String>,
    patterns: Vec<String>,
) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        kind,
        name: name.to_string(),
        display_name: Some(name.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts,
        url_patterns: patterns,
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

fn base_env(registry: PluginRegistry) -> (Arc<FixtureTransport>, Arc<EventBus>, LinkGrabberDeps) {
    let transport = Arc::new(FixtureTransport::new());
    let events = EventBus::new(256);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(Arc::new(registry), http, events.clone(), clock, ids);
    (transport, events, deps)
}

fn job(id: u64, text: &str) -> LinkCollectingJob {
    LinkCollectingJob::new(JobId(id), LinkOrigin::AddLinksDialog, text, EPOCH)
}

async fn wait_snapshot<F>(handle: &LinkGrabberHandle, pred: F) -> Arc<LinkGrabberSnapshot>
where
    F: Fn(&LinkGrabberSnapshot) -> bool,
{
    let mut rx = handle.subscribe();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = rx.borrow_and_update().clone();
        if pred(&snapshot) {
            return snapshot;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for snapshot; last={snapshot:?}"
        );
        let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), rx.changed()).await;
    }
}

async fn wait_job_done(handle: &LinkGrabberHandle, id: JobId) -> Arc<LinkGrabberSnapshot> {
    wait_snapshot(handle, move |s| {
        s.jobs
            .iter()
            .any(|job| job.id == id && job.status == JobStatus::Completed)
    })
    .await
}

async fn wait_event(
    rx: &mut broadcast::Receiver<Arc<rd_core::CoreEvent>>,
    topic: &str,
) -> Arc<rd_core::CoreEvent> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ev = rx.recv().await.expect("event bus open");
            if ev.topic == topic {
                return ev;
            }
        }
    })
    .await
    .expect("event timeout")
}

struct CancelDecrypter {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl DecrypterPlugin for CancelDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("CancelFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        self.started.notify_one();
        self.release.notified().await;
        let mut link = CrawledLink::new(LinkId(0), input.url, PluginId::hoster("fake"), 0);
        link.name = "late.bin".to_string();
        cx.distribute(vec![link]);
        Ok(())
    }
}

struct RecDecrypter {
    calls: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl DecrypterPlugin for RecDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("RecFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().expect("seen lock").push(input.url.clone());
        let path = Url::parse(&input.url)
            .map(|url| url.path().to_string())
            .unwrap_or_default();
        let urls: Vec<String> = if path == "/start" {
            vec![
                input.url.clone(),
                "https://crypt.test/second".to_string(),
                "https://files.test/a.bin".to_string(),
                "https://files.test/b.bin".to_string(),
            ]
        } else if path == "/second" {
            vec![input.url.clone(), "https://files.test/c.bin".to_string()]
        } else if let Some(rest) = path.strip_prefix("/chain/") {
            let next: u32 = rest.parse().unwrap_or(100);
            if next < 50 {
                vec![format!("https://crypt.test/chain/{}", next + 1)]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let links = urls
            .into_iter()
            .map(|url| CrawledLink::new(LinkId(0), url, PluginId::hoster("fake"), 0))
            .collect();
        cx.distribute(links);
        Ok(())
    }
}

struct FilesHoster;

#[async_trait]
impl HostPlugin for FilesHoster {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::hoster("files.test"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn check_link(
        &self,
        link: &mut rd_core::DownloadLink,
        _account: Option<&rd_plugin_api::AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        link.name = rd_core::url_file_name(&link.url).unwrap_or_else(|| "file".to_string());
        link.size = Some(10);
        Ok(Availability::Online)
    }
    async fn handle_free(
        &self,
        _link: &mut rd_core::DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("not used"))
    }
    async fn handle_premium(
        &self,
        _link: &mut rd_core::DownloadLink,
        _account: &rd_plugin_api::AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("not used"))
    }
}

struct GroupHoster;

#[async_trait]
impl HostPlugin for GroupHoster {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::hoster("group.test"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn check_link(
        &self,
        link: &mut rd_core::DownloadLink,
        _account: Option<&rd_plugin_api::AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        assert_eq!(cx.env, rd_plugin_api::PluginEnvironment::LinkCheck);
        let path = Url::parse(&link.url)
            .map(|url| url.path().to_string())
            .unwrap_or_default();
        let (name, availability) = match path.as_str() {
            "/a" => ("My.Pack.part1.rar", Availability::Online),
            "/b" => ("My.Pack.part2.rar", Availability::Online),
            "/part1" => ("Other.part1.rar", Availability::Online),
            "/part2" => ("Other.part2.rar", Availability::Online),
            "/off" => ("off.bin", Availability::Offline),
            "/v1" => ("unknownFileName", Availability::Online),
            "/v2" => ("unknownFileName", Availability::Online),
            "/hook" => ("Something.part1.rar", Availability::Online),
            "/online" => ("online.bin", Availability::Online),
            "/offline" => ("offline.bin", Availability::Offline),
            "/uncheckable" => ("u.bin", Availability::Uncheckable),
            _ => ("file.bin", Availability::Online),
        };
        link.name = name.to_string();
        link.size = Some(123);
        Ok(availability)
    }
    async fn handle_free(
        &self,
        _link: &mut rd_core::DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("not used"))
    }
    async fn handle_premium(
        &self,
        _link: &mut rd_core::DownloadLink,
        _account: &rd_plugin_api::AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("not used"))
    }
}

fn registry_with(
    decrypter: Option<Arc<dyn DecrypterPlugin>>,
    hoster: Option<Arc<dyn HostPlugin>>,
) -> PluginRegistry {
    let mut builder = PluginRegistryBuilder::new();
    if let Some(decrypter) = decrypter {
        let id = decrypter.id().clone();
        builder = builder
            .add_decrypter(
                manifest(
                    id.as_str(),
                    PluginKind::Decrypter,
                    id.name(),
                    Vec::new(),
                    vec![r"^https://crypt\.test/.*".to_string()],
                ),
                decrypter,
            )
            .expect("decrypter manifest valid");
    }
    if let Some(hoster) = hoster {
        let host = hoster.id().name().to_string();
        builder = builder
            .add_host(
                manifest(
                    hoster.id().as_str(),
                    PluginKind::Host,
                    hoster.id().name(),
                    vec![host],
                    Vec::new(),
                ),
                hoster,
            )
            .expect("hoster manifest valid");
    }
    builder.build()
}

struct PackageHook;

impl PackagizerHook for PackageHook {
    fn run_by_url(&self, link: &mut CrawledLink, _ctx: &PackagizerContext) -> PackagizerOutcome {
        if link.url.contains("/hook") {
            link.properties.insert(
                "packageName".to_string(),
                Value::String("FromPackagizer".to_string()),
            );
            link.properties.insert(
                "destinationFolder".to_string(),
                Value::String("/tmp/dest".to_string()),
            );
            PackagizerOutcome::Applied { stop: false }
        } else {
            PackagizerOutcome::Unmatched
        }
    }
    fn run_by_file(&self, _link: &mut CrawledLink, _ctx: &PackagizerContext) -> PackagizerOutcome {
        PackagizerOutcome::Unmatched
    }
}

struct DropHook;

impl rd_core::LinkFilterHook for DropHook {
    fn drop_by_url(&self, link: &CrawledLink) -> Option<rd_core::FilterDecision> {
        link.url.contains("/drop").then(|| rd_core::FilterDecision {
            rule_id: rd_core::RuleId("drop".to_string()),
            rule_name: "drop-url".to_string(),
        })
    }
    fn drop_by_file(&self, _link: &CrawledLink) -> Option<rd_core::FilterDecision> {
        None
    }
}

struct BadDlcProvider;

#[async_trait]
impl DlcKeyProvider for BadDlcProvider {
    async fn fetch_key(&self, _key_block: &str) -> Result<Vec<u8>, DlcKeyError> {
        Err(DlcKeyError::Unavailable)
    }
}

fn direct_fixture_transport() -> Arc<FixtureTransport> {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Head,
        "https://files.test/download/*",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"archive.part1.rar\"",
            )
            .header("Content-Length", "2048")
            .header("Accept-Ranges", "bytes"),
    );
    transport
}

#[test]
fn url_extraction_preserves_order_strips_sharecode_and_handles_schemes() {
    let text = "[sharecode]https://first.test/a[/sharecode] prose www.second.test/page \
                sharecode://https://third.test/x ttaf\n\
                ftp://ftp.test/file.iso magnet:?xt=urn:btih:abc \
                plain.test/dir/file.zip https://first.test/a";
    let urls = extract_urls(text);
    assert_eq!(
        urls,
        vec![
            "https://first.test/a",
            "http://www.second.test/page",
            "https://third.test/x",
            "ftp://ftp.test/file.iso",
            "magnet:?xt=urn:btih:abc",
            "http://plain.test/dir/file.zip",
        ]
    );
    assert!(extract_urls("   \n\t ").is_empty());
    // Bare hosts with known TLDs are accepted; filenames in prose are not.
    assert_eq!(
        extract_urls("see example.com now"),
        vec!["http://example.com"]
    );
    assert!(extract_urls("open movie.mkv and read it").is_empty());
}

#[test]
fn text_is_consumed_once() {
    let mut job = job(7, "https://a.test/file");
    assert_eq!(job.take_text().as_deref(), Some("https://a.test/file"));
    assert_eq!(job.take_text(), None);
}

#[tokio::test]
async fn directhttp_job_checks_adds_groups_and_rejects_dupes() {
    let transport = direct_fixture_transport();
    let events = EventBus::new(128);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http,
        events.clone(),
        clock,
        ids,
    );
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut rx = events.subscribe();

    let mut j = job(1, "https://files.test/download/whatever");
    j.archive_passwords = vec!["secret".to_string()];
    j.custom_source_url = Some("https://source.test/page".to_string());
    handle.add_job(j).await.expect("add job");
    let added = wait_event(&mut rx, "linkgrabber.link.added").await;
    let completed = wait_event(&mut rx, "linkgrabber.job.state").await;
    assert_eq!(completed.payload["state"], "completed");
    assert_eq!(completed.payload["added"], 1);
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.packages.len(), 1);
    let link = &snapshot.links[0];
    assert_eq!(link.id.0, added.payload["link_id"].as_u64().unwrap());
    assert_eq!(link.url, "https://files.test/download/whatever");
    assert_eq!(link.name, "archive.part1.rar");
    assert_eq!(link.size, Some(2048));
    assert_eq!(link.availability, Availability::Online);
    assert_eq!(link.plugin_id, PluginId::hoster("directhttp"));
    assert_eq!(link.url_origin.as_deref(), Some("https://source.test/page"));
    assert_eq!(
        link.archive.as_ref().expect("archive").passwords,
        vec!["secret".to_string()]
    );
    let package = &snapshot.packages[0];
    assert_eq!(package.name, "archive");
    assert_eq!(link.package_id, Some(package.id));

    // Second job same link: dupe rejected with event, tree unchanged.
    transport.expect(
        Method::Head,
        "https://files.test/download/*",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"archive.part1.rar\"",
            )
            .header("Content-Length", "2048"),
    );
    let mut dupe_rx = events.subscribe();
    handle
        .add_job(job(2, "https://files.test/download/whatever"))
        .await
        .expect("add job 2");
    let dupe = wait_event(&mut dupe_rx, "linkgrabber.dupe").await;
    assert_eq!(dupe.payload["existing_link_id"].as_u64(), Some(link.id.0));
    let snapshot = wait_job_done(&handle, JobId(2)).await;
    assert_eq!(snapshot.links.len(), 1);
    let job2 = snapshot.jobs.iter().find(|j| j.id.0 == 2).unwrap();
    assert_eq!(job2.dupes, 1);

    // Cross-scheme http/https same host is a dupe too.
    transport.always(
        Method::Head,
        "http://files.test/download/*",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"archive.part1.rar\"",
            )
            .header("Content-Length", "2048"),
    );
    let mut dupe_rx2 = events.subscribe();
    handle
        .add_job(job(3, "http://files.test/download/whatever"))
        .await
        .expect("add job 3");
    let _ = wait_event(&mut dupe_rx2, "linkgrabber.dupe").await;
    let snapshot = wait_job_done(&handle, JobId(3)).await;
    assert_eq!(snapshot.links.len(), 1);
}

#[tokio::test]
async fn cancelling_job_mid_crawl_discards_all_links() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let plugin: Arc<dyn DecrypterPlugin> = Arc::new(CancelDecrypter {
        started: started.clone(),
        release: release.clone(),
    });
    let registry = registry_with(Some(plugin), None);
    let (_transport, events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut rx = events.subscribe();
    handle
        .add_job(job(1, "https://crypt.test/cancel"))
        .await
        .expect("add job");
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("decrypter started");
    handle.abort_job(JobId(1)).await.expect("abort");
    release.notify_one();
    let cancelled = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ev = rx.recv().await.expect("event bus open");
            if ev.topic == "linkgrabber.job.state" && ev.payload["state"] == "cancelled" {
                return ev;
            }
        }
    })
    .await
    .expect("cancelled event");
    assert_eq!(cancelled.payload["state"], "cancelled");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let snapshot = handle.query().await.expect("query");
    assert!(snapshot.links.is_empty());
    assert!(snapshot.packages.is_empty());
    assert_eq!(
        snapshot.jobs.iter().find(|j| j.id.0 == 1).unwrap().status,
        JobStatus::Cancelled
    );
}

#[tokio::test]
async fn self_returning_decrypter_child_hands_off_to_hoster() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RecDecrypter {
        calls: calls.clone(),
        seen: Arc::new(Mutex::new(Vec::new())),
    });
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let mut builder = PluginRegistryBuilder::new();
    let dec_id = decrypter.id().clone();
    builder = builder
        .add_decrypter(
            manifest(
                dec_id.as_str(),
                PluginKind::Decrypter,
                dec_id.name(),
                Vec::new(),
                vec![r"^https://files\.test/start$".to_string()],
            ),
            decrypter,
        )
        .expect("decrypter manifest valid");
    let host_id = hoster.id().clone();
    builder = builder
        .add_host(
            manifest(
                host_id.as_str(),
                PluginKind::Host,
                host_id.name(),
                vec![host_id.name().to_string()],
                Vec::new(),
            ),
            hoster,
        )
        .expect("hoster manifest valid");
    let registry = builder.build();
    let (_transport, _events, mut deps) = base_env(registry);
    deps.config.direct_http_permission = DirectHttpPermission::RulesOnly;
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://files.test/start"))
        .await
        .expect("add job");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let mut urls: Vec<String> = snapshot.links.iter().map(|l| l.url.clone()).collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![
            "https://files.test/a.bin",
            "https://files.test/b.bin",
            "https://files.test/start",
        ]
    );
    let self_link = snapshot
        .links
        .iter()
        .find(|link| link.url == "https://files.test/start")
        .expect("self url handled by hoster");
    assert_eq!(self_link.size, Some(10));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn decrypter_recursion_is_loop_safe_and_bounded() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RecDecrypter {
        calls: calls.clone(),
        seen: seen.clone(),
    });
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry = registry_with(Some(decrypter), Some(hoster));
    let (_transport, _events, mut deps) = base_env(registry);
    deps.config.direct_http_permission = DirectHttpPermission::RulesOnly;
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/start"))
        .await
        .expect("add job");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let mut urls: Vec<String> = snapshot.links.iter().map(|l| l.url.clone()).collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![
            "https://files.test/a.bin",
            "https://files.test/b.bin",
            "https://files.test/c.bin"
        ]
    );
    // /start and /second decrypted exactly once each; self links never re-enter the plugin.
    assert!(snapshot.unhandled.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Max depth guard terminates an unbounded chain.
    let calls2 = Arc::new(AtomicUsize::new(0));
    let decrypter2: Arc<dyn DecrypterPlugin> = Arc::new(RecDecrypter {
        calls: calls2.clone(),
        seen: Arc::new(Mutex::new(Vec::new())),
    });
    let hoster2: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry2 = registry_with(Some(decrypter2), Some(hoster2));
    let (_transport2, _events2, mut deps2) = base_env(registry2);
    deps2.config.max_crawl_depth = 2;
    deps2.config.direct_http_permission = DirectHttpPermission::RulesOnly;
    let (handle2, _task2) = LinkGrabberService::new(deps2);
    handle2
        .add_job(job(2, "https://crypt.test/chain/0"))
        .await
        .expect("add job");
    let snapshot2 = wait_job_done(&handle2, JobId(2)).await;
    assert!(snapshot2.links.is_empty());
    assert_eq!(calls2.load(Ordering::SeqCst), 3);
}

#[test]
fn linkname_cleaner_strips_archive_parts_and_trailing_punctuation() {
    assert_eq!(
        derive_package_name_from_filename("Movie.part1.rar").as_deref(),
        Some("Movie")
    );
    assert_eq!(
        derive_package_name_from_filename("Movie.part19.rar").as_deref(),
        Some("Movie")
    );
    assert_eq!(
        derive_package_name_from_filename("Show.vol01+02.par2").as_deref(),
        Some("Show")
    );
    assert_eq!(
        derive_package_name_from_filename("Data.7z.001").as_deref(),
        Some("Data")
    );
    assert_eq!(
        derive_package_name_from_filename("Data.zip.001").as_deref(),
        Some("Data")
    );
    assert_eq!(
        derive_package_name_from_filename("Album.r01").as_deref(),
        Some("Album")
    );
    assert_eq!(
        derive_package_name_from_filename("plain.mkv").as_deref(),
        Some("plain")
    );
    assert_eq!(clean_package_name("Name...  "), "Name");
    assert_eq!(strip_archive_suffix("file.part1.rar"), "file");
    assert_eq!(clean_display_name("file.part1.rar"), "file");
    assert_eq!(derive_package_name_from_filename("unknownFileName"), None);
}

#[tokio::test]
async fn package_grouping_precedence_and_special_packages() {
    let hoster: Arc<dyn HostPlugin> = Arc::new(GroupHoster);
    let registry = registry_with(None, Some(hoster));
    let (_transport, _events, mut deps) = base_env(registry);
    deps.packagizer = Some(Arc::new(PackageHook));
    let (handle, _task) = LinkGrabberService::new(deps);

    // Explicit job package name wins over derived archive names.
    let mut j = job(1, "https://group.test/a https://group.test/b");
    j.package_name = Some("Explicit Pkg".to_string());
    handle.add_job(j).await.expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let explicit = snapshot
        .packages
        .iter()
        .find(|p| p.name == "Explicit Pkg")
        .expect("explicit package");
    assert_eq!(snapshot.links.len(), 2);
    assert!(snapshot
        .links
        .iter()
        .all(|l| l.package_id == Some(explicit.id)));

    // Derived package names group archive parts into one package.
    handle
        .add_job(job(2, "https://group.test/part1 https://group.test/part2"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(2)).await;
    let derived = snapshot
        .packages
        .iter()
        .find(|p| p.name == "Other")
        .expect("derived package");
    let derived_links: Vec<_> = snapshot
        .links
        .iter()
        .filter(|l| l.package_id == Some(derived.id))
        .collect();
    assert_eq!(derived_links.len(), 2);

    // Packagizer output groups when no explicit name was provided.
    handle
        .add_job(job(3, "https://group.test/hook"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(3)).await;
    let hooked = snapshot
        .packages
        .iter()
        .find(|p| p.name == "FromPackagizer")
        .expect("packagizer package");
    assert_eq!(hooked.download_folder.as_deref(), Some("/tmp/dest"));

    // Offline and Various special packages.
    handle
        .add_job(job(
            4,
            "https://group.test/off https://group.test/v1 https://group.test/v2",
        ))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(4)).await;
    let offline = snapshot
        .packages
        .iter()
        .find(|p| p.kind == rd_core::CrawledPackageKind::Offline)
        .expect("offline package");
    let offline_links: Vec<_> = snapshot
        .links
        .iter()
        .filter(|l| l.package_id == Some(offline.id))
        .collect();
    assert_eq!(offline_links.len(), 1);
    assert_eq!(offline_links[0].availability, Availability::Offline);
    let various = snapshot
        .packages
        .iter()
        .find(|p| p.kind == rd_core::CrawledPackageKind::Various)
        .expect("various package");
    let various_links: Vec<_> = snapshot
        .links
        .iter()
        .filter(|l| l.package_id == Some(various.id))
        .collect();
    assert_eq!(various_links.len(), 2);
}

#[tokio::test]
async fn linkcheck_maps_availability_and_runs_in_linkcheck_env() {
    let hoster: Arc<dyn HostPlugin> = Arc::new(GroupHoster);
    let registry = registry_with(None, Some(hoster));
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(
            1,
            "https://group.test/online https://group.test/offline https://group.test/uncheckable",
        ))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let availability: std::collections::BTreeMap<String, Availability> = snapshot
        .links
        .iter()
        .map(|l| (l.url.clone(), l.availability))
        .collect();
    assert_eq!(
        availability.get("https://group.test/online"),
        Some(&Availability::Online)
    );
    assert_eq!(
        availability.get("https://group.test/offline"),
        Some(&Availability::Offline)
    );
    assert_eq!(
        availability.get("https://group.test/uncheckable"),
        Some(&Availability::Uncheckable)
    );
}

#[tokio::test]
async fn move_to_download_list_returns_converted_links_with_package_fields() {
    let transport = direct_fixture_transport();
    let events = EventBus::new(128);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut j = job(1, "https://files.test/download/whatever");
    j.destination_folder = Some("/downloads/archive".to_string());
    j.archive_passwords = vec!["pw".to_string()];
    handle.add_job(j).await.expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let id = snapshot.links[0].id;
    let moved = handle.move_to_download_list(vec![id]).await.expect("move");
    assert_eq!(moved.len(), 1);
    let dl = &moved[0];
    assert_eq!(dl.url, "https://files.test/download/whatever");
    assert_eq!(dl.name, "archive.part1.rar");
    assert_eq!(dl.hoster, "files.test");
    assert_eq!(dl.plugin_id, PluginId::hoster("directhttp"));
    assert_eq!(dl.availability, Availability::Online);
    assert_eq!(dl.size, Some(2048));
    assert_eq!(
        dl.properties.get("packageName").and_then(Value::as_str),
        Some("archive")
    );
    assert_eq!(
        dl.properties.get("downloadFolder").and_then(Value::as_str),
        Some("/downloads/archive")
    );
    assert_eq!(
        dl.archive.as_ref().expect("archive").passwords,
        vec!["pw".to_string()]
    );
    let after = handle.query().await.expect("query");
    assert!(after.links.is_empty());
    assert!(after.packages.is_empty());
}

#[tokio::test]
async fn rewrite_and_directhttp_and_deepdecrypt_rules() {
    // REWRITE rule with captured package name.
    let transport = Arc::new(FixtureTransport::new());
    transport.always(
        Method::Head,
        "https://files.test/*",
        FixtureResponse::ok().header("Content-Length", "99"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let mut rewrite = DeclRule::new(1, RuleType::Rewrite, r"^https://short\.test/(\w+)$");
    rewrite.rewrite_replace_with = Some("https://files.test/$1.bin".to_string());
    rewrite.package_name_pattern = Some(r"short\.test/(\w+)".to_string());
    let mut disabled = DeclRule::new(2, RuleType::Rewrite, r"^https://off\.test/(\w+)$");
    disabled.rewrite_replace_with = Some("https://files.test/never.bin".to_string());
    disabled.enabled = false;
    deps.rules = vec![rewrite, disabled];
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://short.test/abc"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://files.test/abc.bin");
    assert_eq!(snapshot.packages[0].name, "abc");

    // Disabled rewrite is skipped: URL stays on off.test and goes to DirectHTTP.
    transport.always(
        Method::Head,
        "https://off.test/*",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"stayed.bin\"")
            .header("Content-Length", "5"),
    );
    handle
        .add_job(job(2, "https://off.test/xyz"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(2)).await;
    assert!(snapshot
        .links
        .iter()
        .any(|l| l.url == "https://off.test/xyz" && l.name == "stayed.bin"));

    // DIRECTHTTP rule claims URL even with deep_analyse and never fetches the page body.
    let transport2 = Arc::new(FixtureTransport::new());
    transport2.expect(
        Method::Head,
        "https://page.test/direct",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"direct.bin\"")
            .header("Content-Length", "12"),
    );
    let events2 = EventBus::new(64);
    let http2: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport2));
    let clock2: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids2: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps2 = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http2,
        events2,
        clock2,
        ids2,
    );
    deps2.rules = vec![DeclRule::new(
        1,
        RuleType::DirectHttp,
        r"^https://page\.test/direct$",
    )];
    let (handle2, _task2) = LinkGrabberService::new(deps2);
    let mut direct_job = job(3, "https://page.test/direct");
    direct_job.deep_analyse = true;
    handle2.add_job(direct_job).await.expect("add");
    let snapshot2 = wait_job_done(&handle2, JobId(3)).await;
    assert_eq!(snapshot2.links.len(), 1);
    assert_eq!(snapshot2.links[0].url, "https://page.test/direct");
    assert_eq!(snapshot2.links[0].name, "direct.bin");
    assert_eq!(
        transport2
            .recorded()
            .iter()
            .filter(|req| req.method == Method::Get)
            .count(),
        0
    );

    // DEEPDECRYPT rule skips DirectHTTP detection for the page and crawls its links.
    let transport3 = Arc::new(FixtureTransport::new());
    transport3.expect(
        Method::Get,
        "https://page.test/folder",
        FixtureResponse::ok()
            .header("Content-Type", "text/html")
            .text("<html><a href=\"https://files.test/from-page.bin\">x</a></html>"),
    );
    transport3.always(
        Method::Head,
        "https://files.test/from-page.bin",
        FixtureResponse::ok().header("Content-Length", "7"),
    );
    let events3 = EventBus::new(64);
    let http3: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport3));
    let clock3: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids3: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps3 = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http3,
        events3,
        clock3,
        ids3,
    );
    deps3.rules = vec![DeclRule::new(
        1,
        RuleType::DeepDecrypt,
        r"^https://page\.test/folder$",
    )];
    let (handle3, _task3) = LinkGrabberService::new(deps3);
    handle3
        .add_job(job(4, "https://page.test/folder"))
        .await
        .expect("add");
    let snapshot3 = wait_job_done(&handle3, JobId(4)).await;
    assert_eq!(snapshot3.links.len(), 1);
    assert_eq!(snapshot3.links[0].url, "https://files.test/from-page.bin");
}

#[test]
fn core_rule_conversion_parses_rewrite_template_and_disabled() {
    let mut core_rule = rd_core::LinkCrawlerRule {
        id: rd_core::RuleId("5".to_string()),
        name: "rw".to_string(),
        rule_type: "REWRITE".to_string(),
        pattern: r"^https://a\.test/(\w+)=>\https://b\.test/$1".to_string(),
        package_name_pattern: None,
        password_pattern: None,
        form_pattern: None,
        cookies: vec!["a=b".to_string()],
        headers: Default::default(),
        property_patterns: Default::default(),
        max_decrypt_depth: -1,
        enabled: true,
        logging: false,
        update_cookies: false,
        submit_form: false,
    };
    // Use simple `=>` split form without escaped replacement.
    core_rule.pattern = r"^https://a\.test/(\w+)=>https://b.test/$1".to_string();
    let converted = rule_from_core(&core_rule).expect("converted");
    assert_eq!(converted.id, 5);
    assert_eq!(converted.rule_type, RuleType::Rewrite);
    assert_eq!(
        converted.rewrite_replace_with.as_deref(),
        Some("https://b.test/$1")
    );
    assert_eq!(converted.cookies.get("a").map(String::as_str), Some("b"));
    core_rule.enabled = false;
    assert!(!rule_from_core(&core_rule).expect("converted").enabled);
}

#[test]
fn deep_inspector_classifies_pages_files_media_and_limits_bodies() {
    let inspector = DeepInspector::new();
    let html = Response {
        status: 200,
        url: Url::parse("https://site.test/page").unwrap(),
        headers: vec![("Content-Type".to_string(), "text/html".to_string())],
        body: ResponseBody::from_bytes("<a href=\"/next.bin\">x</a>".as_bytes()),
    };
    assert_eq!(inspector.classify(&html, false), DeepClass::Page);
    let outcome = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(inspector.inspect(html, false))
        .expect("inspect");
    match outcome {
        DeepOutcome::Page { links, .. } => {
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].url, "https://site.test/next.bin");
        }
        other => panic!("expected page, got {other:?}"),
    }

    let big_binary = Response {
        status: 200,
        url: Url::parse("https://site.test/big.bin").unwrap(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("Content-Length".to_string(), (10 * 1024 * 1024).to_string()),
        ],
        body: ResponseBody::empty(),
    };
    assert_eq!(inspector.classify(&big_binary, false), DeepClass::File);
    match tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(inspector.inspect(big_binary, false))
        .expect("inspect")
    {
        DeepOutcome::File { size, .. } => assert_eq!(size, Some(10 * 1024 * 1024)),
        other => panic!("expected file, got {other:?}"),
    }

    let hls = Response {
        status: 200,
        url: Url::parse("https://site.test/live").unwrap(),
        headers: vec![(
            "Content-Type".to_string(),
            "application/vnd.apple.mpegurl".to_string(),
        )],
        body: ResponseBody::empty(),
    };
    assert_eq!(
        inspector.classify(&hls, false),
        DeepClass::Media(MediaKind::M3u8)
    );
    match tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(inspector.inspect(hls, false))
        .expect("inspect")
    {
        DeepOutcome::Media {
            kind, child_url, ..
        } => {
            assert_eq!(kind, MediaKind::M3u8);
            assert!(child_url.starts_with("m3u8://"));
        }
        other => panic!("expected media, got {other:?}"),
    }

    let dash = Response {
        status: 200,
        url: Url::parse("https://site.test/stream.mpd").unwrap(),
        headers: vec![(
            "Content-Type".to_string(),
            "application/dash+xml".to_string(),
        )],
        body: ResponseBody::empty(),
    };
    match tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(inspector.inspect(dash, false))
        .expect("inspect")
    {
        DeepOutcome::Media {
            kind, child_url, ..
        } => {
            assert_eq!(kind, MediaKind::Dash);
            assert!(child_url.starts_with("dash://"));
        }
        other => panic!("expected media, got {other:?}"),
    }

    let inline_html = Response {
        status: 200,
        url: Url::parse("https://site.test/page").unwrap(),
        headers: vec![
            ("Content-Type".to_string(), "text/html".to_string()),
            ("Content-Disposition".to_string(), "inline".to_string()),
            ("Accept-Ranges".to_string(), "bytes".to_string()),
            ("Content-Length".to_string(), (3 * 1024 * 1024).to_string()),
        ],
        body: ResponseBody::empty(),
    };
    assert_eq!(inspector.classify(&inline_html, false), DeepClass::Page);

    // Body over load_limit is truncated and never fully buffered.
    let small_limit = DeepInspector::with_limits(DeepLimits {
        load_limit: 32,
        ..DeepLimits::default()
    });
    let huge_page = Response {
        status: 200,
        url: Url::parse("https://site.test/page").unwrap(),
        headers: vec![("Content-Type".to_string(), "text/html".to_string())],
        body: ResponseBody::from_bytes(
            format!("<a href=\"/early.bin\">x</a>{}", "z".repeat(4096)).into_bytes(),
        ),
    };
    match tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(small_limit.inspect(huge_page, false))
        .expect("inspect")
    {
        DeepOutcome::Page {
            links, truncated, ..
        } => {
            assert!(truncated);
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].url, "https://site.test/early.bin");
        }
        other => panic!("expected truncated page, got {other:?}"),
    }
}

fn test_crawl_context(plugin_id: PluginId) -> CrawlContext {
    let transport = Arc::new(FixtureTransport::new());
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let config: Arc<dyn rd_plugin_api::PluginConfigStore> =
        Arc::new(MemoryPluginConfigStore::new());
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    CrawlContext::new(plugin_id, http, BrowserProfile::new(), config, clock)
}

#[tokio::test]
async fn container_parsers_url_nzb_sfdl_and_dlc_preflight() {
    let url_container = InternetShortcutContainer;
    let cx = test_crawl_context(url_container.id().clone());
    let links = url_container
        .decrypt(
            ContainerInput::new(b"[InternetShortcut]\r\nURL=https://site.test/file.zip\r\n")
                .with_path("/tmp/example.url"),
            &cx,
        )
        .await
        .expect("url container");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://site.test/file.zip");

    let nzb = NzbContainer;
    let cx_nzb = test_crawl_context(nzb.id().clone());
    let nzb_bytes = br#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file subject="My.File.mkv"><groups><group>alt.binaries.test</group></groups></file></nzb>"#;
    let links = nzb
        .decrypt(
            ContainerInput::new(nzb_bytes.to_vec()).with_path("/tmp/test.nzb"),
            &cx_nzb,
        )
        .await
        .expect("nzb container");
    assert_eq!(links.len(), 1);
    assert!(links[0].url.starts_with("nzb://"));
    assert_eq!(links[0].name.as_deref(), Some("My.File.mkv"));
    // DTD/entity declarations are rejected (no XXE expansion).
    let xxe = br#"<!DOCTYPE nzb [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nzb><file subject="&xxe;"/></nzb>"#;
    let err = nzb
        .decrypt(
            ContainerInput::new(xxe.to_vec()).with_path("/tmp/bad.nzb"),
            &cx_nzb,
        )
        .await
        .expect_err("dtd rejected");
    assert!(err.message.contains("dtd"));

    let sfdl = SfdlContainer;
    let cx_sfdl = test_crawl_context(sfdl.id().clone());
    let links = sfdl
        .decrypt(
            ContainerInput::new(
                b"<sfdl><container><download><url>https://sfdl.test/a.bin</url></download></container></sfdl>"
                    .to_vec(),
            )
            .with_path("/tmp/test.sfdl"),
            &cx_sfdl,
        )
        .await
        .expect("sfdl container");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].url, "https://sfdl.test/a.bin");

    let dlc = DlcContainer::new(Some(Arc::new(BadDlcProvider)));
    let cx_dlc = test_crawl_context(dlc.id().clone());
    let small = dlc
        .decrypt(
            ContainerInput::new(vec![b'a'; 50]).with_path("/tmp/small.dlc"),
            &cx_dlc,
        )
        .await
        .expect_err("small dlc invalid");
    assert!(small.message.contains("invalid"));
    let mut valid = vec![b'a'; 20];
    valid.extend(std::iter::repeat_n(b'A', 88));
    let err = dlc
        .decrypt(ContainerInput::new(valid).with_path("/tmp/ok.dlc"), &cx_dlc)
        .await
        .expect_err("service unavailable");
    assert_eq!(err.kind, rd_plugin_api::PluginErrorKind::Retry);
    let mut bad_block = vec![b'a'; 20];
    bad_block.extend(std::iter::repeat_n(b'!', 88));
    let err = dlc
        .decrypt(
            ContainerInput::new(bad_block).with_path("/tmp/bad.dlc"),
            &cx_dlc,
        )
        .await
        .expect_err("bad block");
    assert!(err.message.contains("invalid"));
}

#[tokio::test]
async fn auto_confirm_flags_and_offline_never_auto_starts() {
    let hoster: Arc<dyn HostPlugin> = Arc::new(GroupHoster);
    let registry = registry_with(None, Some(hoster));
    let (_transport, events, mut deps) = base_env(registry);
    deps.config.auto_confirm = true;
    deps.config.auto_start = true;
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut rx = events.subscribe();
    handle
        .add_job(job(
            1,
            "https://group.test/online https://group.test/offline",
        ))
        .await
        .expect("add");
    let ready = wait_event(&mut rx, "linkgrabber.confirm.ready").await;
    assert_eq!(ready.payload["link_ids"].as_array().unwrap().len(), 2);
    assert_eq!(ready.payload["auto_start"], false);
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    for link in &snapshot.links {
        let flags = snapshot.flags(link.id).expect("flags");
        assert!(flags.contains(CrawledLinkFlags::AUTO_CONFIRM));
        if link.availability == Availability::Offline {
            assert!(!flags.contains(CrawledLinkFlags::AUTO_START));
        } else {
            assert!(flags.contains(CrawledLinkFlags::AUTO_START));
        }
    }

    // All-online job yields auto_start=true.
    let mut rx2 = events.subscribe();
    handle
        .add_job(job(2, "https://group.test/online2"))
        .await
        .expect("add");
    let ready = wait_event(&mut rx2, "linkgrabber.confirm.ready").await;
    assert_eq!(ready.payload["auto_start"], true);
    let snapshot = wait_job_done(&handle, JobId(2)).await;
    let online = snapshot
        .links
        .iter()
        .find(|l| l.url == "https://group.test/online2")
        .expect("online2 link");
    assert!(snapshot
        .flags(online.id)
        .unwrap()
        .contains(CrawledLinkFlags::AUTO_START));
}

#[tokio::test]
async fn config_service_refreshes_auto_confirm_before_new_job() {
    let hoster: Arc<dyn HostPlugin> = Arc::new(GroupHoster);
    let registry = registry_with(None, Some(hoster));
    let temp = rd_core::testkit::TempHome::new().expect("temp home");
    let paths = AppPaths::from_home(temp.root());
    let config = Arc::new(rd_config::ConfigService::open(paths).expect("open config"));
    let (_transport, events, deps) = base_env(registry);
    let deps = deps.with_config_service(config.clone());
    let (handle, _task) = LinkGrabberService::new(deps);

    config
        .set("linkgrabber", "auto_confirm_enabled", Value::Bool(true))
        .expect("set auto confirm");
    config
        .set("linkgrabber", "auto_start_enabled", Value::Bool(true))
        .expect("set auto start");

    let mut rx = events.subscribe();
    handle
        .add_job(job(1, "https://group.test/online"))
        .await
        .expect("add");
    let ready = wait_event(&mut rx, "linkgrabber.confirm.ready").await;
    assert_eq!(ready.payload["auto_start"], true);
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    let link = snapshot.links.first().expect("link");
    let flags = snapshot.flags(link.id).expect("flags");
    assert!(flags.contains(CrawledLinkFlags::AUTO_CONFIRM));
    assert!(flags.contains(CrawledLinkFlags::AUTO_START));
}

#[tokio::test]
async fn link_filter_drops_links_and_emits_filtered_event() {
    let hoster: Arc<dyn HostPlugin> = Arc::new(GroupHoster);
    let registry = registry_with(None, Some(hoster));
    let (_transport, events, mut deps) = base_env(registry);
    deps.link_filter = Some(Arc::new(DropHook));
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut rx = events.subscribe();
    handle
        .add_job(job(1, "https://group.test/drop https://group.test/keep"))
        .await
        .expect("add");
    let filtered = wait_event(&mut rx, "linkgrabber.filtered").await;
    assert_eq!(filtered.payload["rule_name"], "drop-url");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert!(snapshot.links[0].url.ends_with("/keep"));
    assert_eq!(snapshot.jobs[0].filtered, 1);
}

#[tokio::test]
async fn persistence_flush_restore_and_save_disabled_gate() {
    let temp = rd_core::testkit::TempHome::new().expect("temp home");
    let paths = AppPaths::from_home(temp.root());
    let store = Arc::new(Store::open(&paths).expect("open store"));
    let transport = direct_fixture_transport();
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let store_trait: Arc<dyn CrawledStore> = store.clone();
    deps.store = Some(store_trait);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://files.test/download/whatever"))
        .await
        .expect("add");
    let _snapshot = wait_job_done(&handle, JobId(1)).await;
    handle.flush().await.expect("flush");
    let saved_packages = store.list_crawled_packages().expect("list packages");
    let saved_links = store.list_crawled_links().expect("list links");
    assert_eq!(saved_packages.len(), 1);
    assert_eq!(saved_links.len(), 1);
    assert_eq!(saved_links[0].name, "archive.part1.rar");

    // New service over the same store restores the tree without jobs.
    let transport2 = Arc::new(FixtureTransport::new());
    let events2 = EventBus::new(64);
    let http2: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport2));
    let clock2: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids2: Arc<dyn IdGen> = SeqIdGen::at(100);
    let mut deps2 = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http2,
        events2,
        clock2,
        ids2,
    );
    deps2.store = Some(store.clone());
    let (handle2, _task2) = LinkGrabberService::new(deps2);
    let restored = handle2.query().await.expect("query");
    assert_eq!(restored.packages.len(), 1);
    assert_eq!(restored.links.len(), 1);
    assert!(restored.jobs.is_empty());

    // Save disabled: flush leaves the store untouched.
    let temp2 = rd_core::testkit::TempHome::new().expect("temp home 2");
    let paths2 = AppPaths::from_home(temp2.root());
    let store2 = Arc::new(Store::open(&paths2).expect("open store 2"));
    let transport3 = Arc::new(FixtureTransport::new());
    transport3.always(
        Method::Head,
        "https://files.test/download/*",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"new.part1.rar\"",
            )
            .header("Content-Length", "10"),
    );
    let events3 = EventBus::new(64);
    let http3: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport3));
    let clock3: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids3: Arc<dyn IdGen> = SeqIdGen::at(1000);
    let mut deps3 = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http3,
        events3,
        clock3,
        ids3,
    );
    let store3_trait: Arc<dyn CrawledStore> = store2.clone();
    deps3.store = Some(store3_trait);
    deps3.config.save_enabled = false;
    let (handle3, _task3) = LinkGrabberService::new(deps3);
    handle3
        .add_job(job(9, "https://files.test/download/new"))
        .await
        .expect("add");
    let _ = wait_job_done(&handle3, JobId(9)).await;
    handle3.flush().await.expect("flush");
    assert!(store2.list_crawled_packages().expect("packages").is_empty());
    assert!(store2.list_crawled_links().expect("links").is_empty());
}

#[tokio::test]
async fn directhttp_forbidden_leaves_unhandled_bucket() {
    let transport = direct_fixture_transport();
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    deps.config.direct_http_permission = DirectHttpPermission::Forbidden;
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://files.test/download/whatever"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert!(snapshot.links.is_empty());
    assert_eq!(snapshot.unhandled.len(), 1);
    assert_eq!(
        snapshot.unhandled[0].url,
        "https://files.test/download/whatever"
    );
}

#[test]
fn linkchecker_rounds_and_priority_update_helpers() {
    assert_eq!(ROUND_SIZE, 100);
    assert_eq!(
        LinkChecker::round_ranges(0),
        Vec::<std::ops::Range<usize>>::new()
    );
    assert_eq!(LinkChecker::round_ranges(250).len(), 3);
    assert_eq!(LinkChecker::round_ranges(250)[2], 200..250);
    assert_eq!(
        normalize_url_key("HTTPS://Example.TEST/Path?q=1"),
        normalize_url_key("http://example.test/Path?q=1")
    );
    assert_ne!(
        normalize_url_key("https://example.test/A"),
        normalize_url_key("https://example.test/a")
    );
}

#[tokio::test]
async fn empty_input_completes_with_zero_links_and_no_error() {
    let (_transport, events, deps) = base_env(rd_plugins::registry());
    let (handle, task) = LinkGrabberService::new(deps);
    let mut rx = events.subscribe();
    handle.add_job(job(1, "   \n\t ")).await.expect("add");
    let done = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ev = rx.recv().await.expect("bus");
            if ev.topic == "linkgrabber.job.state" && ev.payload["state"] == "completed" {
                return ev;
            }
        }
    })
    .await
    .expect("completed");
    assert_eq!(done.payload["no_links"], true);
    let snapshot = handle.query().await.expect("query");
    assert!(snapshot.links.is_empty());
    assert!(snapshot.packages.is_empty());
    assert_eq!(
        snapshot
            .jobs
            .iter()
            .find(|j| j.id == JobId(1))
            .unwrap()
            .status,
        JobStatus::Completed
    );
    handle.shutdown().await.expect("shutdown");
    task.join().await.expect("task joined");
}

#[tokio::test]
async fn follow_redirect_rule_crawls_final_target() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Get,
        "https://redir.test/start",
        FixtureResponse::new(302).location("https://files.test/final.bin"),
    );
    transport.expect(
        Method::Get,
        "https://files.test/final.bin",
        FixtureResponse::ok().text("payload"),
    );
    transport.expect(
        Method::Head,
        "https://files.test/final.bin",
        FixtureResponse::ok().header("Content-Length", "7"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    deps.rules = vec![DeclRule::new(
        1,
        RuleType::FollowRedirect,
        r"^https://redir\.test/start$",
    )];
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://redir.test/start"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://files.test/final.bin");
}

struct MissingDecrypter;

#[async_trait]
impl DecrypterPlugin for MissingDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("MissingFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(
        &self,
        _input: CryptedLink,
        _cx: &mut CrawlContext,
    ) -> Result<(), PluginError> {
        Err(PluginError::decrypter(
            rd_plugin_api::DecrypterRetryReason::FileNotFound,
            "gone",
        ))
    }
}

#[tokio::test]
async fn decrypter_file_not_found_groups_in_permanent_offline_package() {
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(MissingDecrypter);
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/missing"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    let package = &snapshot.packages[0];
    assert_eq!(package.kind, rd_core::CrawledPackageKind::POffline);
    assert_eq!(snapshot.links[0].availability, Availability::Offline);
}

#[tokio::test]
async fn deep_decrypt_rule_enforces_max_depth_as_filtered() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Get,
        "https://d.test/1",
        FixtureResponse::ok()
            .header("Content-Type", "text/html")
            .text("<a href=\"https://d.test/2\">next</a>"),
    );
    transport.expect(
        Method::Get,
        "https://d.test/2",
        FixtureResponse::ok()
            .header("Content-Type", "text/html")
            .text("<a href=\"https://d.test/3\">next</a>"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let mut rule = DeclRule::new(1, RuleType::DeepDecrypt, r"^https://d\.test/.*$");
    rule.max_decrypt_depth = 1;
    deps.rules = vec![rule];
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://d.test/1"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert!(snapshot.links.is_empty());
    assert_eq!(snapshot.jobs[0].filtered, 1);
    assert_eq!(
        transport
            .recorded()
            .iter()
            .filter(|req| req.method == Method::Get)
            .count(),
        2
    );
}

struct RecordingDelay {
    between: Arc<AtomicUsize>,
    retries: Arc<AtomicUsize>,
    retry_wait: Option<Arc<Notify>>,
    retry_duration: Duration,
}

impl RecordingDelay {
    fn zero() -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let between = Arc::new(AtomicUsize::new(0));
        let retries = Arc::new(AtomicUsize::new(0));
        (
            Self {
                between: between.clone(),
                retries: retries.clone(),
                retry_wait: None,
                retry_duration: Duration::ZERO,
            },
            between,
            retries,
        )
    }
}

impl CrawlDelayPolicy for RecordingDelay {
    fn between_batches(&self, _plugin_id: &PluginId) -> Option<Duration> {
        self.between.fetch_add(1, Ordering::SeqCst);
        None
    }

    fn retry_delay(&self, _reason: DecrypterRetryReason, _attempt: u32) -> Duration {
        self.retries.fetch_add(1, Ordering::SeqCst);
        if let Some(notify) = &self.retry_wait {
            notify.notify_one();
        }
        self.retry_duration
    }
}

struct RetryDecrypter {
    reason: DecrypterRetryReason,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl DecrypterPlugin for RetryDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("RetryFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(
        &self,
        _input: CryptedLink,
        _cx: &mut CrawlContext,
    ) -> Result<(), PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(PluginError::decrypter(self.reason, "retry reason message"))
    }
}

#[tokio::test]
async fn retry_placeholder_geo_preserves_metadata_without_retry_storm() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RetryDecrypter {
        reason: DecrypterRetryReason::Geo,
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, mut deps) = base_env(registry);
    let (delay, between, retries) = RecordingDelay::zero();
    deps.delay_policy = Some(Arc::new(delay));
    let (handle, _task) = LinkGrabberService::new(deps);
    let mut j = job(1, "https://crypt.test/geo");
    j.package_name = Some("RetryPkg".to_string());
    j.destination_folder = Some("/tmp/retry".to_string());
    j.custom_source_url = Some("https://source.test/page".to_string());
    handle.add_job(j).await.expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(retries.load(Ordering::SeqCst), 0);
    assert_eq!(between.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot.links.len(), 1);
    let link = &snapshot.links[0];
    assert_eq!(link.hoster, RETRY_HOST);
    assert_eq!(link.plugin_id, PluginId::hoster(RETRY_HOST));
    assert_eq!(
        parse_retry_placeholder_url(&link.url),
        Some((
            DecrypterRetryReason::Geo,
            "https://crypt.test/geo".to_string()
        ))
    );
    assert_eq!(link.availability, Availability::Uncheckable);
    assert_eq!(
        link.properties.get("retryReason").and_then(Value::as_str),
        Some("GEO")
    );
    assert_eq!(
        link.properties
            .get("retryOriginalUrl")
            .and_then(Value::as_str),
        Some("https://crypt.test/geo")
    );
    assert_eq!(
        link.properties
            .get("tempUnavailable")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        link.properties
            .get("destinationFolder")
            .and_then(Value::as_str),
        Some("/tmp/retry")
    );
    assert_eq!(link.url_origin.as_deref(), Some("https://source.test/page"));
    assert_eq!(snapshot.packages[0].name, "RetryPkg");
}

#[tokio::test]
async fn host_retry_is_bounded_then_emits_placeholder() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RetryDecrypter {
        reason: DecrypterRetryReason::Host,
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, mut deps) = base_env(registry);
    deps.config.retry_max_count = 2;
    let (delay, _between, retries) = RecordingDelay::zero();
    deps.delay_policy = Some(Arc::new(delay));
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/host"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(retries.load(Ordering::SeqCst), 2);
    assert_eq!(snapshot.links.len(), 1);
    let link = &snapshot.links[0];
    assert_eq!(link.hoster, RETRY_HOST);
    assert_eq!(
        link.properties.get("retryReason").and_then(Value::as_str),
        Some("HOST")
    );
    assert_eq!(
        link.properties.get("retryCount").and_then(Value::as_u64),
        Some(2)
    );
}

#[tokio::test]
async fn pending_retry_wait_is_cancelled_by_job_abort() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RetryDecrypter {
        reason: DecrypterRetryReason::Host,
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, mut deps) = base_env(registry);
    let retry_wait = Arc::new(Notify::new());
    let policy = RecordingDelay {
        between: Arc::new(AtomicUsize::new(0)),
        retries: Arc::new(AtomicUsize::new(0)),
        retry_wait: Some(retry_wait.clone()),
        retry_duration: Duration::from_secs(60),
    };
    deps.delay_policy = Some(Arc::new(policy));
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/cancel-retry"))
        .await
        .expect("add");
    tokio::time::timeout(Duration::from_secs(2), retry_wait.notified())
        .await
        .expect("retry scheduled");
    handle.abort_job(JobId(1)).await.expect("abort");
    let snapshot = wait_snapshot(&handle, |s| {
        s.jobs
            .iter()
            .any(|j| j.id == JobId(1) && j.status == JobStatus::Cancelled)
    })
    .await;
    assert!(snapshot.links.is_empty());
    assert!(snapshot.unhandled.is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let after = handle.query().await.expect("query");
    assert!(after.links.is_empty());
}

#[tokio::test]
async fn ignore_retry_tasks_suppresses_placeholder() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RetryDecrypter {
        reason: DecrypterRetryReason::Captcha,
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, mut deps) = base_env(registry);
    let store = MemoryPluginConfigStore::new();
    store
        .set("ignore_retry_tasks", serde_json::json!(["CAPTCHA"]))
        .expect("set ignore config");
    deps.plugin_config = Some(Arc::new(store));
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/captcha"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(snapshot.links.is_empty());
    assert!(snapshot.unhandled.is_empty());
    assert_eq!(snapshot.jobs[0].filtered, 1);
}

#[tokio::test]
async fn unsupported_drm_fails_with_explanation_and_no_retry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(RetryDecrypter {
        reason: DecrypterRetryReason::UnsupportedDrm,
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/drm"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(snapshot.links.is_empty());
    assert_eq!(snapshot.unhandled.len(), 1);
    assert_eq!(
        snapshot.unhandled[0]
            .properties
            .get("error")
            .and_then(Value::as_str),
        Some("retry reason message")
    );
}

struct BatchDecrypter {
    batches: usize,
}

#[async_trait]
impl DecrypterPlugin for BatchDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("BatchFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(&self, _input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        for index in 0..self.batches {
            let link = CrawledLink::new(
                LinkId(0),
                format!("https://files.test/batch-{index}.bin"),
                PluginId::hoster("files.test"),
                0,
            );
            cx.distribute(vec![link]);
        }
        Ok(())
    }
}

#[tokio::test]
async fn distribution_delay_applies_only_between_batches() {
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(BatchDecrypter { batches: 2 });
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry = registry_with(Some(decrypter), Some(hoster));
    let (_transport, _events, mut deps) = base_env(registry);
    let (delay, between, _retries) = RecordingDelay::zero();
    deps.delay_policy = Some(Arc::new(delay));
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/batches"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 2);
    assert_eq!(between.load(Ordering::SeqCst), 1);

    let single: Arc<dyn DecrypterPlugin> = Arc::new(BatchDecrypter { batches: 1 });
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry = registry_with(Some(single), Some(hoster));
    let (_transport, _events, mut deps) = base_env(registry);
    let (delay, between, _retries) = RecordingDelay::zero();
    deps.delay_policy = Some(Arc::new(delay));
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(2, "https://crypt.test/single-batch"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(2)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(between.load(Ordering::SeqCst), 0);
}

struct ConcurrentDecrypter {
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
    started: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

#[async_trait]
impl DecrypterPlugin for ConcurrentDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("ConcurrentFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(active, Ordering::SeqCst);
        self.started.add_permits(1);
        let permit = self
            .release
            .acquire()
            .await
            .map_err(|_| PluginError::stopped())?;
        permit.forget();
        self.active.fetch_sub(1, Ordering::SeqCst);
        let path = Url::parse(&input.url)
            .map(|url| url.path().trim_start_matches('/').to_string())
            .unwrap_or_else(|_| "file".to_string());
        let link = CrawledLink::new(
            LinkId(0),
            format!("https://files.test/{path}.bin"),
            PluginId::hoster("files.test"),
            0,
        );
        cx.distribute(vec![link]);
        Ok(())
    }
}

fn registry_with_decrypter_manifest(
    dec_manifest: PluginManifest,
    decrypter: Arc<dyn DecrypterPlugin>,
    hoster: Option<Arc<dyn HostPlugin>>,
) -> PluginRegistry {
    let mut builder = PluginRegistryBuilder::new()
        .add_decrypter(dec_manifest, decrypter)
        .expect("decrypter manifest");
    if let Some(hoster) = hoster {
        let host = hoster.id().name().to_string();
        builder = builder
            .add_host(
                manifest(
                    hoster.id().as_str(),
                    PluginKind::Host,
                    hoster.id().name(),
                    vec![host],
                    Vec::new(),
                ),
                hoster,
            )
            .expect("host manifest");
    }
    builder.build()
}

#[tokio::test]
async fn manifest_delay_override_disables_batch_wait() {
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(BatchDecrypter { batches: 2 });
    let id = decrypter.id().clone();
    let mut dec_manifest = manifest(
        id.as_str(),
        PluginKind::Decrypter,
        id.name(),
        Vec::new(),
        vec![r"^https://crypt\.test/.*".to_string()],
    );
    dec_manifest
        .extra
        .insert("distribute_delay_min_ms".to_string(), serde_json::json!(0));
    dec_manifest
        .extra
        .insert("distribute_delay_max_ms".to_string(), serde_json::json!(0));
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry = registry_with_decrypter_manifest(dec_manifest, decrypter, Some(hoster));
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    let started = tokio::time::Instant::now();
    handle
        .add_job(job(1, "https://crypt.test/batches"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 2);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "manifest delay override should skip the default 1000 ms config wait"
    );
}

#[tokio::test]
async fn manifest_max_concurrent_allows_parallel_same_plugin_decrypts() {
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(ConcurrentDecrypter {
        active: active.clone(),
        max_active: max_active.clone(),
        started: started.clone(),
        release: release.clone(),
    });
    let id = decrypter.id().clone();
    let mut dec_manifest = manifest(
        id.as_str(),
        PluginKind::Decrypter,
        id.name(),
        Vec::new(),
        vec![r"^https://crypt\.test/.*".to_string()],
    );
    dec_manifest.max_concurrent = Some(2);
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let registry = registry_with_decrypter_manifest(dec_manifest, decrypter, Some(hoster));
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/one"))
        .await
        .expect("add 1");
    let first = tokio::time::timeout(Duration::from_secs(2), started.acquire())
        .await
        .expect("first started")
        .expect("permit 1");
    handle
        .add_job(job(2, "https://crypt.test/two"))
        .await
        .expect("add 2");
    let second = tokio::time::timeout(Duration::from_secs(2), started.acquire())
        .await
        .expect("second started")
        .expect("permit 2");
    assert_eq!(max_active.load(Ordering::SeqCst), 2);
    release.add_permits(2);
    drop(first);
    drop(second);
    let _ = wait_job_done(&handle, JobId(1)).await;
    let _ = wait_job_done(&handle, JobId(2)).await;
    let snapshot = handle.query().await.expect("query");
    let mut urls: Vec<String> = snapshot.links.iter().map(|link| link.url.clone()).collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![
            "https://files.test/one.bin".to_string(),
            "https://files.test/two.bin".to_string()
        ]
    );
}

struct DepthDecrypter {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl DecrypterPlugin for DepthDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("DepthFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }
    fn max_decrypt_depth(&self) -> Option<u32> {
        Some(0)
    }
    async fn decrypt(&self, _input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let link = CrawledLink::new(
            LinkId(0),
            "https://crypt.test/again",
            PluginId::hoster("fake"),
            0,
        );
        cx.distribute(vec![link]);
        Ok(())
    }
}

#[tokio::test]
async fn plugin_max_decrypt_depth_bounds_recursion() {
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(DepthDecrypter {
        calls: calls.clone(),
    });
    let registry = registry_with(Some(decrypter), None);
    let (_transport, _events, mut deps) = base_env(registry);
    deps.config.direct_http_permission = DirectHttpPermission::RulesOnly;
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/root"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(snapshot.links.is_empty());
    assert_eq!(snapshot.unhandled.len(), 1);
}

struct NamedDecrypter {
    id: PluginId,
    features: PluginFeatures,
    called: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl DecrypterPlugin for NamedDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }
    fn features(&self) -> PluginFeatures {
        self.features
    }
    async fn decrypt(
        &self,
        _input: CryptedLink,
        _cx: &mut CrawlContext,
    ) -> Result<(), PluginError> {
        self.called
            .lock()
            .expect("called lock")
            .push(self.id.as_str().to_string());
        Ok(())
    }
}

#[tokio::test]
async fn generic_decrypter_runs_after_concrete_decrypter() {
    let called = Arc::new(Mutex::new(Vec::new()));
    let generic: Arc<dyn DecrypterPlugin> = Arc::new(NamedDecrypter {
        id: PluginId::decrypter("AaaGeneric"),
        features: PluginFeatures::GENERIC,
        called: called.clone(),
    });
    let concrete: Arc<dyn DecrypterPlugin> = Arc::new(NamedDecrypter {
        id: PluginId::decrypter("ZzzConcrete"),
        features: PluginFeatures::empty(),
        called: called.clone(),
    });
    let mut builder = PluginRegistryBuilder::new();
    for plugin in [generic, concrete] {
        let id = plugin.id().clone();
        builder = builder
            .add_decrypter(
                manifest(
                    id.as_str(),
                    PluginKind::Decrypter,
                    id.name(),
                    Vec::new(),
                    vec![r"^https://crypt\.test/.*".to_string()],
                ),
                plugin,
            )
            .expect("manifest");
    }
    let registry = builder.build();
    let (_transport, _events, deps) = base_env(registry);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://crypt.test/order"))
        .await
        .expect("add");
    let _ = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(
        called.lock().expect("called lock").as_slice(),
        &["decrypter:ZzzConcrete".to_string()]
    );
}

#[tokio::test]
async fn embedded_query_link_is_crawled_before_directhttp() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Head,
        "https://files.test/embedded.bin",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"embedded.bin\"",
            )
            .header("Content-Length", "9"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(
            1,
            "https://page.test/go?url=https%3A%2F%2Ffiles.test%2Fembedded.bin",
        ))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://files.test/embedded.bin");
    assert_eq!(snapshot.links[0].name, "embedded.bin");
}

#[tokio::test]
async fn embedded_fallback_retries_original_once_when_embedded_unhandled() {
    let (_transport, _events, mut deps) = base_env(rd_plugins::registry());
    deps.config.direct_http_permission = DirectHttpPermission::Forbidden;
    let (handle, _task) = LinkGrabberService::new(deps);
    let page = "https://page.test/go?url=https%3A%2F%2Funknown.test%2Fnotwanted";
    handle.add_job(job(1, page)).await.expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.unhandled.len(), 1);
    assert_eq!(snapshot.unhandled[0].url, page);
    assert!(snapshot.links.is_empty());
}

#[tokio::test]
async fn rewrite_rules_run_before_file_container_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shortcut = dir.path().join("link.url");
    std::fs::write(
        &shortcut,
        "[InternetShortcut]\r\nURL=https://files.test/original.bin\r\n",
    )
    .expect("write shortcut");
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Head,
        "https://files.test/rewritten.bin",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"rewritten.bin\"",
            )
            .header("Content-Length", "5"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let mut rewrite = DeclRule::new(1, RuleType::Rewrite, r"^file://.*$");
    rewrite.rewrite_replace_with = Some("https://files.test/rewritten.bin".to_string());
    deps.rules = vec![rewrite];
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, &format!("file://{}", shortcut.display())))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://files.test/rewritten.bin");
    assert_eq!(snapshot.links[0].name, "rewritten.bin");
}

#[test]
fn normalize_url_key_normalizes_percent_escaped_paths() {
    assert_eq!(
        normalize_url_key("https://example.test/a%2Fb"),
        normalize_url_key("https://example.test/a%2fb")
    );
    assert_eq!(
        normalize_url_key("https://example.test/%7Euser"),
        normalize_url_key("https://example.test/~user")
    );
    assert_ne!(
        normalize_url_key("https://example.test/a/b"),
        normalize_url_key("https://example.test/a?b")
    );
}

struct GenericDefectDecrypter {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl DecrypterPlugin for GenericDefectDecrypter {
    fn id(&self) -> &PluginId {
        static ID: std::sync::LazyLock<PluginId> =
            std::sync::LazyLock::new(|| PluginId::decrypter("GenericDefectFake"));
        &ID
    }
    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }
    async fn decrypt(
        &self,
        _input: CryptedLink,
        _cx: &mut CrawlContext,
    ) -> Result<(), PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "generic plugin cannot import remote container",
        ))
    }
}

fn registry_with_directhttp_and_decrypter(decrypter: Arc<dyn DecrypterPlugin>) -> PluginRegistry {
    let hoster: Arc<dyn HostPlugin> = Arc::new(rd_plugins::DirectHttp::new());
    let id = decrypter.id().clone();
    PluginRegistryBuilder::new()
        .add_host(rd_plugins::direct_http::manifest(), hoster)
        .expect("directhttp manifest")
        .add_decrypter(
            manifest(
                id.as_str(),
                PluginKind::Decrypter,
                id.name(),
                Vec::new(),
                vec![r"^https://container\.test/.*".to_string()],
            ),
            decrypter,
        )
        .expect("decrypter manifest")
        .build()
}

#[tokio::test]
async fn remote_container_auto_import_runs_before_generic_decrypter() {
    assert!(LinkGrabberConfig::default().auto_import_container);
    let calls = Arc::new(AtomicUsize::new(0));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(GenericDefectDecrypter {
        calls: calls.clone(),
    });
    let registry = registry_with_directhttp_and_decrypter(decrypter);
    let (transport, _events, deps) = base_env(registry);
    transport.expect(
        Method::Get,
        "https://container.test/remote.nzb",
        FixtureResponse::ok()
            .header(
                "Content-Disposition",
                "attachment; filename=\"remote.nzb\"",
            )
            .text(
                "<?xml version=\"1.0\"?><nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\"><file subject=\"Remote.File.mkv\"><groups><group>alt.binaries.test</group></groups></file></nzb>",
            ),
    );
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://container.test/remote.nzb"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot.links.len(), 1);
    assert!(snapshot.links[0].url.starts_with("nzb://"));
    assert_eq!(
        transport
            .recorded()
            .iter()
            .filter(|req| req.method == Method::Get)
            .count(),
        1
    );
}

#[tokio::test]
async fn remote_container_auto_import_can_be_disabled() {
    let transport = Arc::new(FixtureTransport::new());
    transport.always(
        Method::Head,
        "https://container.test/remote.nzb",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"remote.nzb\"")
            .header("Content-Length", "10"),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    deps.config.auto_import_container = false;
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://container.test/remote.nzb"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://container.test/remote.nzb");
    assert_eq!(snapshot.links[0].plugin_id, PluginId::hoster("directhttp"));
    assert_eq!(
        transport
            .recorded()
            .iter()
            .filter(|req| req.method == Method::Get)
            .count(),
        0
    );

    // Per-plugin config can also disable auto-import while the global flag stays default.
    let transport2 = Arc::new(FixtureTransport::new());
    transport2.always(
        Method::Head,
        "https://container.test/remote.nzb",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"remote.nzb\"")
            .header("Content-Length", "10"),
    );
    let events2 = EventBus::new(64);
    let http2: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport2));
    let clock2: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids2: Arc<dyn IdGen> = SeqIdGen::at(1);
    let mut deps2 = LinkGrabberDeps::new(
        Arc::new(rd_plugins::registry()),
        http2,
        events2,
        clock2,
        ids2,
    );
    let store = MemoryPluginConfigStore::new();
    store
        .set("auto_import_container", serde_json::json!(false))
        .expect("set plugin auto import");
    deps2.plugin_config = Some(Arc::new(store));
    let (handle2, _task2) = LinkGrabberService::new(deps2);
    handle2
        .add_job(job(2, "https://container.test/remote.nzb"))
        .await
        .expect("add 2");
    let snapshot2 = wait_job_done(&handle2, JobId(2)).await;
    assert_eq!(snapshot2.links.len(), 1);
    assert_eq!(snapshot2.links[0].plugin_id, PluginId::hoster("directhttp"));
}

#[tokio::test]
async fn remote_container_auto_import_uses_length_and_type_signal() {
    let body = format!(
        "<sfdl><container><download><url>https://sfdl.test/remote.bin</url></download></container></sfdl>{}",
        " ".repeat(30)
    );
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Get,
        "https://container.test/big.sfdl",
        FixtureResponse::ok()
            .header("Content-Type", "application/octet-stream")
            .header("Content-Length", body.len().to_string())
            .text(&body),
    );
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(Arc::new(rd_plugins::registry()), http, events, clock, ids);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "https://container.test/big.sfdl"))
        .await
        .expect("add");
    let snapshot = wait_job_done(&handle, JobId(1)).await;
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].url, "https://sfdl.test/remote.bin");
}

#[tokio::test]
async fn directhttp_virtual_url_normalizes_and_skips_other_plugins() {
    let transport = Arc::new(FixtureTransport::new());
    transport.expect(
        Method::Head,
        "https://files.test/direct.bin",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"direct.bin\"")
            .header("Content-Length", "4")
            .header("Accept-Ranges", "bytes"),
    );
    transport.expect(
        Method::Head,
        "http://files.test/plain.bin",
        FixtureResponse::ok()
            .header("Content-Disposition", "attachment; filename=\"plain.bin\"")
            .header("Content-Length", "3"),
    );
    let called = Arc::new(Mutex::new(Vec::new()));
    let decrypter: Arc<dyn DecrypterPlugin> = Arc::new(NamedDecrypter {
        id: PluginId::decrypter("FileDecrypter"),
        features: PluginFeatures::empty(),
        called: called.clone(),
    });
    let id = decrypter.id().clone();
    let hoster: Arc<dyn HostPlugin> = Arc::new(FilesHoster);
    let direct: Arc<dyn HostPlugin> = Arc::new(rd_plugins::DirectHttp::new());
    let registry = PluginRegistryBuilder::new()
        .add_host(rd_plugins::direct_http::manifest(), direct)
        .expect("directhttp manifest")
        .add_host(
            manifest(
                hoster.id().as_str(),
                PluginKind::Host,
                hoster.id().name(),
                vec![hoster.id().name().to_string()],
                Vec::new(),
            ),
            hoster,
        )
        .expect("files host manifest")
        .add_decrypter(
            manifest(
                id.as_str(),
                PluginKind::Decrypter,
                id.name(),
                Vec::new(),
                vec![r"^https://files\.test/.*".to_string()],
            ),
            decrypter,
        )
        .expect("decrypter manifest")
        .build();
    let events = EventBus::new(64);
    let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(EPOCH));
    let ids: Arc<dyn IdGen> = SeqIdGen::at(1);
    let deps = LinkGrabberDeps::new(Arc::new(registry), http, events, clock, ids);
    let (handle, _task) = LinkGrabberService::new(deps);
    handle
        .add_job(job(1, "directhttp://https://files.test/direct.bin"))
        .await
        .expect("add 1");
    let _ = wait_job_done(&handle, JobId(1)).await;
    handle
        .add_job(job(2, "directhttp://files.test/plain.bin"))
        .await
        .expect("add 2");
    let _ = wait_job_done(&handle, JobId(2)).await;
    assert!(called.lock().expect("called lock").is_empty());
    let snapshot = handle.query().await.expect("query");
    let mut by_url: std::collections::BTreeMap<String, PluginId> = snapshot
        .links
        .iter()
        .map(|link| (link.url.clone(), link.plugin_id.clone()))
        .collect();
    assert_eq!(
        by_url.remove("https://files.test/direct.bin"),
        Some(PluginId::hoster("directhttp"))
    );
    assert_eq!(
        by_url.remove("http://files.test/plain.bin"),
        Some(PluginId::hoster("directhttp"))
    );
    assert!(by_url.is_empty());
}

#[tokio::test]
async fn deep_inspector_detects_directory_index_and_biases_on_deep_analyse() {
    let inspector = DeepInspector::new();
    let listing = Response {
        status: 200,
        url: Url::parse("https://site.test/pub/").unwrap(),
        headers: vec![("Content-Type".to_string(), "text/html".to_string())],
        body: ResponseBody::from_bytes(
            b"<html><head><title>Index of /pub</title></head><body><h1>Index of /pub</h1><a href=\"../\">../</a><a href=\"file.bin\">file.bin</a></body></html>"
                .to_vec(),
        ),
    };
    match inspector.inspect(listing, false).await.expect("inspect") {
        DeepOutcome::Page {
            links,
            directory_index,
            ..
        } => {
            assert!(directory_index);
            assert!(links.iter().any(|link| link.url.ends_with("/pub/file.bin")));
        }
        other => panic!("expected directory page, got {other:?}"),
    }

    let sniff = || Response {
        status: 200,
        url: Url::parse("https://site.test/raw").unwrap(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("Content-Length".to_string(), "64".to_string()),
        ],
        body: ResponseBody::from_bytes(
            b"<html><body><a href=\"/next.bin\">next</a></body></html>".to_vec(),
        ),
    };
    match inspector.inspect(sniff(), true).await.expect("inspect") {
        DeepOutcome::Page { links, .. } => {
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].url, "https://site.test/next.bin");
        }
        other => panic!("expected biased page, got {other:?}"),
    }
    match inspector.inspect(sniff(), false).await.expect("inspect") {
        DeepOutcome::File { .. } => {}
        other => panic!("expected file without deep_analyse, got {other:?}"),
    }
}
