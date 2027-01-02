//! Call contexts, account handles, and value types passed across the plugin boundary.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rd_core::{
    AccountId, AccountType, Availability, Clock, CrawledLink, DownloadLink, HashInfo, PluginId,
};
use rd_http::{BrowserProfile, CookieJar, HttpClient};
use rd_security::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::config::PluginConfigStore;
use crate::logger::PluginLogger;

/// Explicit environment of one plugin invocation; replaces legacy thread-locals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginEnvironment {
    Unknown,
    Download,
    Crawler,
    LinkCheck,
    CaptchaSolving,
    AccountCheck,
}

/// Per-plugin limits for free/premium slots and inter-start gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLimits {
    pub free_slots: usize,
    pub premium_slots: Option<usize>,
    pub timegap: Duration,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            free_slots: 1,
            premium_slots: None,
            timegap: Duration::from_millis(50),
        }
    }
}

/// Context handed to every host/decrypter/account plugin call.
#[derive(Clone)]
pub struct PluginContext {
    pub env: PluginEnvironment,
    pub plugin_id: PluginId,
    pub http: Arc<dyn HttpClient>,
    pub config: Arc<dyn PluginConfigStore>,
    pub clock: Arc<dyn Clock>,
    pub logger: PluginLogger,
    pub cancel: CancellationToken,
    pub temp_dir: PathBuf,
}

impl fmt::Debug for PluginContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginContext")
            .field("env", &self.env)
            .field("plugin_id", &self.plugin_id)
            .field("temp_dir", &self.temp_dir)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl PluginContext {
    /// Build a context with a fresh logger and cancellation token.
    pub fn new(
        plugin_id: PluginId,
        env: PluginEnvironment,
        http: Arc<dyn HttpClient>,
        config: Arc<dyn PluginConfigStore>,
        clock: Arc<dyn Clock>,
        temp_dir: PathBuf,
    ) -> Self {
        Self {
            env,
            plugin_id,
            http,
            config,
            clock,
            logger: PluginLogger::default(),
            cancel: CancellationToken::new(),
            temp_dir,
        }
    }

    pub fn with_http(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http = http;
        self
    }

    pub fn with_config(mut self, config: Arc<dyn PluginConfigStore>) -> Self {
        self.config = config;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_logger(mut self, logger: PluginLogger) -> Self {
        self.logger = logger;
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn with_temp_dir(mut self, temp_dir: PathBuf) -> Self {
        self.temp_dir = temp_dir;
        self
    }

    pub fn with_env(mut self, env: PluginEnvironment) -> Self {
        self.env = env;
        self
    }
}

/// Read-only account view passed to host plugins; secrets stay in `rd-accounts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountHandle {
    pub id: AccountId,
    pub host: String,
    pub username: String,
    pub account_type: AccountType,
    pub valid: bool,
    pub multihost: bool,
    pub traffic_left: Option<i64>,
    pub valid_until: Option<i64>,
    pub properties: BTreeMap<String, Value>,
}

impl Default for AccountHandle {
    fn default() -> Self {
        Self {
            id: AccountId(0),
            host: String::new(),
            username: String::new(),
            account_type: AccountType::Unknown,
            valid: true,
            multihost: false,
            traffic_left: None,
            valid_until: None,
            properties: BTreeMap::new(),
        }
    }
}

impl AccountHandle {
    /// Build an account handle for `host` and `username`.
    pub fn new(
        id: AccountId,
        host: impl Into<String>,
        username: impl Into<String>,
        account_type: AccountType,
    ) -> Self {
        Self {
            id,
            host: host.into(),
            username: username.into(),
            account_type,
            valid: true,
            multihost: false,
            traffic_left: None,
            valid_until: None,
            properties: BTreeMap::new(),
        }
    }

    pub fn with_multihost(mut self) -> Self {
        self.multihost = true;
        self
    }

    /// Set remaining traffic in bytes.
    pub fn with_traffic_left(mut self, bytes: i64) -> Self {
        self.traffic_left = Some(bytes);
        self
    }

    /// Set the expiry timestamp in epoch ms.
    pub fn with_valid_until(mut self, epoch_ms: i64) -> Self {
        self.valid_until = Some(epoch_ms);
        self
    }

    pub fn mark_invalid(mut self) -> Self {
        self.valid = false;
        self
    }

    /// True for premium/lifetime accounts.
    pub fn is_premium(&self) -> bool {
        self.account_type.is_premium()
    }

    /// Case-insensitive host comparison.
    pub fn host_matches(&self, host: &str) -> bool {
        self.host.eq_ignore_ascii_case(host)
    }
}
/// Account login input handed to host plugins; secrets are redacted in `Debug`.
pub struct AccountLogin {
    pub account: AccountHandle,
    pub password: SecretString,
    pub cookies: CookieJar,
}

impl Clone for AccountLogin {
    fn clone(&self) -> Self {
        Self {
            account: self.account.clone(),
            password: SecretString::new(self.password.expose_secret().to_owned()),
            cookies: self.cookies.clone(),
        }
    }
}

impl fmt::Debug for AccountLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountLogin")
            .field("account", &self.account)
            .field("password", &"[redacted]")
            .field("cookies", &format_args!("{} cookie(s)", self.cookies.len()))
            .finish()
    }
}

/// Account check output returned by host plugins.
#[derive(Debug, Clone, Default)]
pub struct AccountLoginResult {
    pub info: rd_core::AccountInfo,
    pub cookies: Option<CookieJar>,
    pub properties: BTreeMap<String, Value>,
}

/// Result of `request_file_information`/`check_link`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: Option<i64>,
    pub hash_info: Option<HashInfo>,
    pub availability: Option<Availability>,
}

impl FileInfo {
    /// File info with only a name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            size: None,
            hash_info: None,
            availability: None,
        }
    }
}

/// Final download plan returned by `HostPlugin::handle`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadableSpec {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub filename: Option<String>,
    pub size: Option<i64>,
    pub resumeable: bool,
    pub max_chunks: u32,
    pub range_supported: Option<bool>,
    pub hash_info: Option<HashInfo>,
    pub traffic_required: Option<i64>,
}

impl Default for DownloadableSpec {
    fn default() -> Self {
        Self {
            url: String::new(),
            headers: Vec::new(),
            filename: None,
            size: None,
            resumeable: false,
            max_chunks: 1,
            range_supported: None,
            hash_info: None,
            traffic_required: None,
        }
    }
}

impl DownloadableSpec {
    /// Spec for `url` with default limits (1 chunk, not resumeable).
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// Add request headers applied by the engine.
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Set the known file size in bytes.
    pub fn with_size(mut self, size: i64) -> Self {
        self.size = Some(size);
        self
    }
}

/// Crypted link handed to a decrypter plugin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CryptedLink {
    pub url: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub container_url: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
}

impl CryptedLink {
    /// Crypted link with only a URL.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }
}

/// Raw link emitted by a container plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawLink {
    pub url: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub size: Option<i64>,
}

impl RawLink {
    /// Raw link with only a URL.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            name: None,
            size: None,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_size(mut self, size: i64) -> Self {
        self.size = Some(size);
        self
    }
}

/// Container file payload for `ContainerPlugin`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerInput {
    pub bytes: Vec<u8>,
    pub path: Option<PathBuf>,
    pub password: Option<String>,
}

impl ContainerInput {
    /// Container payload from raw bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            path: None,
            password: None,
        }
    }

    /// Attach the source file path (used for extension sniffing).
    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Lowercase extension without the leading dot, when a path is present.
    pub fn extension(&self) -> Option<String> {
        let ext = self.path.as_ref()?.extension()?.to_str()?;
        Some(ext.to_ascii_lowercase())
    }
}

/// Sink invoked by decrypter plugins to stream crawl results.
pub type DistributeSink = Arc<dyn Fn(Vec<CrawledLink>) + Send + Sync>;

/// Context passed to decrypter and container plugins.
#[derive(Clone)]
pub struct CrawlContext {
    pub http: Arc<dyn HttpClient>,
    pub profile: BrowserProfile,
    pub config: Arc<dyn PluginConfigStore>,
    pub clock: Arc<dyn Clock>,
    pub logger: PluginLogger,
    pub cancel: CancellationToken,
    pub plugin_id: PluginId,
    pub env: PluginEnvironment,
    pub temp_dir: PathBuf,
    pub sink: DistributeSink,
}

impl fmt::Debug for CrawlContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrawlContext")
            .field("plugin_id", &self.plugin_id)
            .field("env", &self.env)
            .field("temp_dir", &self.temp_dir)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl CrawlContext {
    /// Build a crawl context with no-op distribution sink.
    pub fn new(
        plugin_id: PluginId,
        http: Arc<dyn HttpClient>,
        profile: BrowserProfile,
        config: Arc<dyn PluginConfigStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            http,
            profile,
            config,
            clock,
            logger: PluginLogger::default(),
            cancel: CancellationToken::new(),
            plugin_id,
            env: PluginEnvironment::Crawler,
            temp_dir: std::env::temp_dir(),
            sink: Arc::new(|_links| {}),
        }
    }

    pub fn with_sink<F>(mut self, sink: F) -> Self
    where
        F: Fn(Vec<CrawledLink>) + Send + Sync + 'static,
    {
        self.sink = Arc::new(sink);
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn with_logger(mut self, logger: PluginLogger) -> Self {
        self.logger = logger;
        self
    }

    pub fn with_temp_dir(mut self, temp_dir: PathBuf) -> Self {
        self.temp_dir = temp_dir;
        self
    }

    pub fn with_env(mut self, env: PluginEnvironment) -> Self {
        self.env = env;
        self
    }

    /// Stream discovered links to the parent crawler.
    pub fn distribute(&self, links: Vec<CrawledLink>) {
        if links.is_empty() {
            return;
        }
        (self.sink)(links);
    }

    /// Derive a [`PluginContext`] view of this crawl context.
    pub fn plugin_context(&self) -> PluginContext {
        PluginContext {
            env: self.env,
            plugin_id: self.plugin_id.clone(),
            http: self.http.clone(),
            config: self.config.clone(),
            clock: self.clock.clone(),
            logger: self.logger.clone(),
            cancel: self.cancel.clone(),
            temp_dir: self.temp_dir.clone(),
        }
    }
}

/// Request for user input from a decrypter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInputRequest {
    pub title: String,
    pub message: String,
    #[serde(default)]
    pub default: Option<String>,
}

impl UserInputRequest {
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            default: None,
        }
    }
}

/// Bundled argument view for host availability checks.
///
/// Trait methods take the fields directly (`&mut DownloadLink`, `Option<&AccountHandle>`,
/// `&PluginContext`); this wrapper only groups them for callers that prefer one handle.
pub struct LinkCheckCtx<'a> {
    pub link: &'a mut DownloadLink,
    pub account: Option<&'a AccountHandle>,
    pub cx: &'a PluginContext,
}

impl<'a> LinkCheckCtx<'a> {
    /// Bundle the direct trait arguments.
    pub fn new(
        link: &'a mut DownloadLink,
        account: Option<&'a AccountHandle>,
        cx: &'a PluginContext,
    ) -> Self {
        Self { link, account, cx }
    }

    /// Run `plugin.check_link` with the bundled arguments.
    pub async fn check_link(
        self,
        plugin: &dyn crate::traits::HostPlugin,
    ) -> Result<Availability, crate::error::PluginError> {
        plugin.check_link(self.link, self.account, self.cx).await
    }
}

/// Bundled argument view for download handling.
pub struct DownloadContext<'a> {
    pub link: &'a mut DownloadLink,
    pub account: Option<&'a AccountHandle>,
    pub cx: &'a PluginContext,
}

impl<'a> DownloadContext<'a> {
    /// Bundle the direct trait arguments.
    pub fn new(
        link: &'a mut DownloadLink,
        account: Option<&'a AccountHandle>,
        cx: &'a PluginContext,
    ) -> Self {
        Self { link, account, cx }
    }

    /// Run `plugin.handle` with the bundled arguments.
    pub async fn handle(
        self,
        plugin: &dyn crate::traits::HostPlugin,
    ) -> Result<DownloadableSpec, crate::error::PluginError> {
        plugin.handle(self.link, self.account, self.cx).await
    }
}
