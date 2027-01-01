//! Offline plugin test harness: scripted HTTP fixtures, deterministic clock, matcher tables.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rd_core::{
    AccountId, AccountType, Availability, CrawledLink, DownloadLink, FixedClock, LinkId, PackageId,
    PluginId,
};
use rd_http::testkit::{fixture_engine, FixtureTransport};
use rd_http::{BrowserProfile, HttpClient};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ConfigSchema, MemoryPluginConfigStore, PluginConfigStore};
use crate::context::{
    AccountHandle, CrawlContext, DownloadableSpec, PluginContext, PluginEnvironment,
};
use crate::error::PluginError;
use crate::logger::PluginLogger;
use crate::manifest::{ManifestError, PluginManifest, ValidatedManifest};
use crate::registry::PluginRegistry;
use crate::traits::HostPlugin;

pub use rd_http::testkit::fixture_engine as http_fixture_engine;
pub use rd_http::testkit::FixtureResponse as ResponseFixture;
pub use rd_http::testkit::{FixtureResponse, RecordedRequest};
pub use rd_http::Method;

/// Fixed epoch used by test clocks (2023-11-14T22:13:20Z).
pub const TEST_EPOCH_MS: i64 = 1_700_000_000_000;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_temp_dir() -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("rd-plugin-test-{}-{n}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Scripted HTTP fixture transport wrapper; never touches the network.
#[derive(Debug, Clone)]
pub struct MockHttp {
    transport: Arc<FixtureTransport>,
}

impl Default for MockHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl MockHttp {
    /// Empty scripted transport.
    pub fn new() -> Self {
        Self {
            transport: Arc::new(FixtureTransport::new()),
        }
    }

    /// Queue a one-shot response matched by method and URL glob (`*`, `?`).
    pub fn expect(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.transport.expect(method, url_pattern, response);
        self
    }

    /// Queue a repeating response matched by method and URL glob.
    pub fn always(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.transport.always(method, url_pattern, response);
        self
    }

    /// Engine driving this fixture transport.
    pub fn engine(&self) -> rd_http::HttpEngine {
        fixture_engine(&self.transport)
    }

    /// Object-safe HTTP client driving this fixture transport.
    pub fn client(&self) -> Arc<dyn HttpClient> {
        Arc::new(self.engine())
    }

    /// Requests recorded so far.
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.transport.recorded()
    }

    /// Number of unmatched one-shot expectations still queued.
    pub fn remaining(&self) -> usize {
        self.transport.remaining()
    }

    /// Total requests received.
    pub fn request_count(&self) -> usize {
        self.transport.request_count()
    }

    /// Panic when scripted expectations were not consumed (hidden-request guard).
    #[track_caller]
    pub fn assert_all_consumed(&self) {
        let remaining = self.remaining();
        assert_eq!(
            remaining, 0,
            "unconsumed scripted HTTP expectations: {remaining}"
        );
    }

    /// Drop all expectations and recorded requests.
    pub fn clear(&self) {
        self.transport.clear();
    }
}

/// Builder for a deterministic [`PluginContext`] backed by [`MockHttp`].
pub struct MockPluginContext {
    plugin_id: PluginId,
    env: PluginEnvironment,
    mock_http: MockHttp,
    http_override: Option<Arc<dyn HttpClient>>,
    config: Arc<MemoryPluginConfigStore>,
    clock: Arc<FixedClock>,
    logger: PluginLogger,
    cancel: CancellationToken,
    temp_dir: PathBuf,
}

impl MockPluginContext {
    /// New builder with `env = Unknown`, `FixedClock`, in-memory config and empty HTTP fixtures.
    pub fn new(plugin_id: PluginId) -> Self {
        Self {
            plugin_id,
            env: PluginEnvironment::Unknown,
            mock_http: MockHttp::new(),
            http_override: None,
            config: Arc::new(MemoryPluginConfigStore::new()),
            clock: FixedClock::shared(TEST_EPOCH_MS),
            logger: PluginLogger::default(),
            cancel: CancellationToken::new(),
            temp_dir: test_temp_dir(),
        }
    }

    /// Select the invocation environment.
    pub fn env(mut self, env: PluginEnvironment) -> Self {
        self.env = env;
        self
    }

    /// Replace the HTTP client entirely.
    pub fn http(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http_override = Some(http);
        self
    }

    /// Queue a scripted HTTP response on the fixture transport.
    pub fn expect(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.mock_http.expect(method, url_pattern, response);
        self
    }

    /// Queue a repeating scripted HTTP response.
    pub fn always(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.mock_http.always(method, url_pattern, response);
        self
    }

    /// Replace the config store.
    pub fn config(mut self, config: Arc<MemoryPluginConfigStore>) -> Self {
        self.config = config;
        self
    }

    /// Install a schema-validated config store pre-filled with declared defaults.
    pub fn with_schema(mut self, schema: ConfigSchema) -> Self {
        self.config = Arc::new(MemoryPluginConfigStore::with_schema(schema));
        self
    }

    /// Pre-populate one config value.
    pub fn with_config_value(self, key: &str, value: Value) -> Self {
        if let Err(err) = self.config.set(key, value) {
            panic!("invalid test config value for {key}: {err}");
        }
        self
    }

    /// Replace the deterministic clock.
    pub fn clock(mut self, clock: Arc<FixedClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replace the cancellation token.
    pub fn cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Replace the logger.
    pub fn logger(mut self, logger: PluginLogger) -> Self {
        self.logger = logger;
        self
    }

    /// Replace the scratch directory.
    pub fn temp_dir(mut self, temp_dir: PathBuf) -> Self {
        self.temp_dir = temp_dir;
        self
    }

    /// Shared fixture transport.
    pub fn mock_http(&self) -> &MockHttp {
        &self.mock_http
    }

    /// Shared in-memory config store.
    pub fn config_store(&self) -> &Arc<MemoryPluginConfigStore> {
        &self.config
    }

    /// Clock epoch plus elapsed ms.
    pub fn now_ms(&self) -> i64 {
        rd_core::Clock::now_ms(&*self.clock)
    }

    /// Snapshot a [`PluginContext`] sharing this builder's stores.
    pub fn context(&self) -> PluginContext {
        let http = self
            .http_override
            .clone()
            .unwrap_or_else(|| self.mock_http.client());
        PluginContext::new(
            self.plugin_id.clone(),
            self.env,
            http,
            self.config.clone(),
            self.clock.clone(),
            self.temp_dir.clone(),
        )
        .with_logger(self.logger.clone())
        .with_cancel(self.cancel.clone())
    }

    /// Consume the builder into a [`PluginContext`].
    pub fn build(self) -> PluginContext {
        self.context()
    }
}

/// Convenience harness running host plugin calls against scripted fixtures.
pub struct PluginTestHarness {
    mock: MockPluginContext,
}

impl PluginTestHarness {
    /// Create a harness for `plugin_id` in `env`.
    pub fn new(plugin_id: PluginId, env: PluginEnvironment) -> Self {
        Self {
            mock: MockPluginContext::new(plugin_id).env(env),
        }
    }

    /// Queue a scripted HTTP response.
    pub fn expect(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.mock.expect(method, url_pattern, response);
        self
    }

    /// Queue a repeating scripted HTTP response.
    pub fn always(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.mock.always(method, url_pattern, response);
        self
    }

    /// Underlying context builder.
    pub fn mock(&self) -> &MockPluginContext {
        &self.mock
    }

    /// Fresh context snapshot for direct calls.
    pub fn context(&self) -> PluginContext {
        self.mock.context()
    }

    /// Deterministic link for the harness plugin id.
    pub fn link(&self, url: &str) -> DownloadLink {
        self.link_with_id(LinkId(1), url)
    }

    /// Deterministic link with an explicit id.
    pub fn link_with_id(&self, id: LinkId, url: &str) -> DownloadLink {
        DownloadLink::new(
            id,
            PackageId(1),
            url,
            self.mock.plugin_id.clone(),
            self.mock.now_ms(),
        )
    }

    /// Deterministic account handle.
    pub fn account(&self, host: &str, account_type: AccountType) -> AccountHandle {
        AccountHandle::new(AccountId(1), host, "tester", account_type)
    }

    /// Run `plugin.check_link` against the harness context.
    pub async fn check_link(
        &self,
        plugin: &dyn HostPlugin,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
    ) -> Result<Availability, PluginError> {
        plugin.check_link(link, account, &self.mock.context()).await
    }

    /// Run `plugin.handle` against the harness context.
    pub async fn handle(
        &self,
        plugin: &dyn HostPlugin,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
    ) -> Result<DownloadableSpec, PluginError> {
        plugin.handle(link, account, &self.mock.context()).await
    }

    /// Requests recorded by the fixture transport.
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.mock.mock_http().recorded()
    }

    /// Assert all scripted HTTP expectations were consumed.
    #[track_caller]
    pub fn assert_all_consumed(&self) {
        self.mock.mock_http().assert_all_consumed();
    }
}

/// Harness for decrypter plugins collecting links emitted via `CrawlContext::distribute`.
pub struct CrawlHarness {
    plugin_id: PluginId,
    env: PluginEnvironment,
    mock_http: MockHttp,
    config: Arc<MemoryPluginConfigStore>,
    clock: Arc<FixedClock>,
    logger: PluginLogger,
    cancel: CancellationToken,
    temp_dir: PathBuf,
    links: Arc<Mutex<Vec<CrawledLink>>>,
}

impl CrawlHarness {
    /// Create a crawler harness in `PluginEnvironment::Crawler`.
    pub fn new(plugin_id: PluginId) -> Self {
        Self {
            plugin_id,
            env: PluginEnvironment::Crawler,
            mock_http: MockHttp::new(),
            config: Arc::new(MemoryPluginConfigStore::new()),
            clock: FixedClock::shared(TEST_EPOCH_MS),
            logger: PluginLogger::default(),
            cancel: CancellationToken::new(),
            temp_dir: test_temp_dir(),
            links: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Queue a scripted HTTP response.
    pub fn expect(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.mock_http.expect(method, url_pattern, response);
        self
    }

    /// Replace the config store.
    pub fn config(mut self, config: Arc<MemoryPluginConfigStore>) -> Self {
        self.config = config;
        self
    }

    /// Fresh crawl context wired to the collecting sink.
    pub fn context(&self) -> CrawlContext {
        let links = self.links.clone();
        let sink = move |batch: Vec<CrawledLink>| {
            links
                .lock()
                .expect("crawl harness lock poisoned")
                .extend(batch);
        };
        CrawlContext::new(
            self.plugin_id.clone(),
            self.mock_http.client(),
            BrowserProfile::new(),
            self.config.clone(),
            self.clock.clone(),
        )
        .with_sink(sink)
        .with_env(self.env)
        .with_cancel(self.cancel.clone())
        .with_logger(self.logger.clone())
        .with_temp_dir(self.temp_dir.clone())
    }

    /// Snapshot of distributed links.
    pub fn links(&self) -> Vec<CrawledLink> {
        self.links
            .lock()
            .expect("crawl harness lock poisoned")
            .clone()
    }

    /// Drain distributed links.
    pub fn take_links(&self) -> Vec<CrawledLink> {
        std::mem::take(&mut *self.links.lock().expect("crawl harness lock poisoned"))
    }

    /// Requests recorded by the fixture transport.
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.mock_http.recorded()
    }

    /// Assert all scripted HTTP expectations were consumed.
    #[track_caller]
    pub fn assert_all_consumed(&self) {
        self.mock_http.assert_all_consumed();
    }
}

/// Parse and validate manifest JSON in one step.
pub fn validate_manifest_json(input: &str) -> Result<ValidatedManifest, ManifestError> {
    PluginManifest::parse_json(input)?.validate()
}

/// Validate a manifest, panicking with the plugin id and reason on failure.
#[track_caller]
pub fn assert_manifest_valid(manifest: &PluginManifest) -> ValidatedManifest {
    match manifest.validate() {
        Ok(validated) => validated,
        Err(err) => panic!("manifest {} invalid: {err}", manifest.id),
    }
}

/// First matching plugin for `url`: decrypter chain first, otherwise host lookup.
pub fn matched_plugin_id(registry: &PluginRegistry, url: &Url) -> Option<String> {
    if let Some(decrypter) = registry.decrypter_chain(url).first() {
        return Some(decrypter.id().to_string());
    }
    registry
        .host_plugin_for(url)
        .map(|plugin| plugin.id().to_string())
}

/// Assert URL → plugin id cases; `"unhandled"`, `"none"` or `""` expect no match.
#[track_caller]
pub fn assert_matcher_table(registry: &PluginRegistry, cases: &[(&str, &str)]) {
    for (url, expected) in cases {
        let parsed =
            Url::parse(url).unwrap_or_else(|err| panic!("invalid matcher url {url}: {err}"));
        let got = matched_plugin_id(registry, &parsed);
        if matches!(*expected, "unhandled" | "none" | "") {
            assert!(got.is_none(), "url {url}: expected unhandled, got {got:?}");
        } else {
            assert_eq!(got.as_deref(), Some(*expected), "url {url}");
        }
    }
}

/// Assert a golden matcher table JSON fixture: `[{ "url", "expected_plugin_id" }]` or `{ "cases": [...] }`.
#[track_caller]
pub fn assert_matcher_table_json(registry: &PluginRegistry, json: &str) {
    let value: Value = serde_json::from_str(json)
        .unwrap_or_else(|err| panic!("invalid matcher table json: {err}"));
    let cases = value
        .get("cases")
        .unwrap_or(&value)
        .as_array()
        .unwrap_or_else(|| panic!("matcher table must be an array or {{ \"cases\": [...] }}"));
    for (index, case) in cases.iter().enumerate() {
        let url = case
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("matcher case {index} missing url"));
        let expected = case
            .get("expected_plugin_id")
            .and_then(Value::as_str)
            .unwrap_or("unhandled");
        assert_matcher_table(registry, &[(url, expected)]);
    }
}

/// Re-exported fixture helpers for plugin test suites.
pub use rd_http::testkit::{fixture_engine as build_fixture_engine, glob_match};
