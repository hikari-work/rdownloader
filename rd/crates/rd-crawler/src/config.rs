//! Linkgrabber/crawler configuration and defaults.

use std::sync::Arc;
use std::time::Duration;

use rd_config::ConfigService;
use rd_core::PluginId;
use rd_plugin_api::{DecrypterRetryReason, PluginRegistry};
use serde_json::Value;

use crate::deep::DeepLimits;

/// Default minimum delay between distributed decrypter batches (legacy 1000 ms).
pub const DEFAULT_DISTRIBUTE_DELAY_MIN_MS: u64 = 1000;
/// Default maximum delay between distributed decrypter batches (legacy 5000 ms).
pub const DEFAULT_DISTRIBUTE_DELAY_MAX_MS: u64 = 5000;
/// Default maximum automatic decrypter retries per link.
pub const DEFAULT_RETRY_MAX_COUNT: u32 = 3;
/// Default backoff before retrying a decrypter link after a hoster problem.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 1000;
/// Default backoff before retrying after a hoster rate limit.
pub const DEFAULT_RATE_LIMIT_RETRY_DELAY_MS: u64 = 30_000;

/// Manifest `extra` keys overriding a plugin's distribution delay range (ms).
pub const MANIFEST_DISTRIBUTE_DELAY_MIN: &str = "distribute_delay_min_ms";
/// Manifest `extra` key for the upper bound of the distribution delay range (ms).
pub const MANIFEST_DISTRIBUTE_DELAY_MAX: &str = "distribute_delay_max_ms";

/// Pacing delays for decrypter distribution batches and retry backoff.
pub trait CrawlDelayPolicy: Send + Sync {
    /// Delay before the next distributed batch; `None` disables waiting.
    fn between_batches(&self, plugin_id: &PluginId) -> Option<Duration>;
    /// Backoff before retrying `reason` on retry attempt `attempt` (1-based).
    fn retry_delay(&self, reason: DecrypterRetryReason, attempt: u32) -> Duration;
}

struct ConfigDelayPolicy {
    config: LinkGrabberConfig,
    registry: Arc<PluginRegistry>,
}

impl ConfigDelayPolicy {
    fn plugin_delay_range(&self, plugin_id: &PluginId) -> (u64, u64) {
        let mut low = self.config.distribute_delay_min_ms;
        let mut high = self.config.distribute_delay_max_ms;
        if let Some(extra) = self
            .registry
            .descriptor(plugin_id)
            .map(|descriptor| &descriptor.manifest.extra)
        {
            if let Some(value) = extra
                .get(MANIFEST_DISTRIBUTE_DELAY_MIN)
                .and_then(Value::as_u64)
            {
                low = value;
            }
            if let Some(value) = extra
                .get(MANIFEST_DISTRIBUTE_DELAY_MAX)
                .and_then(Value::as_u64)
            {
                high = value;
            }
        }
        (low, high)
    }
}

impl CrawlDelayPolicy for ConfigDelayPolicy {
    fn between_batches(&self, plugin_id: &PluginId) -> Option<Duration> {
        let (low, high) = self.plugin_delay_range(plugin_id);
        let ms = if high == 0 { low } else { low.min(high) };
        (ms > 0).then(|| Duration::from_millis(ms))
    }

    fn retry_delay(&self, reason: DecrypterRetryReason, attempt: u32) -> Duration {
        let base = if reason == DecrypterRetryReason::HostRateLimit {
            self.config.rate_limit_retry_delay_ms
        } else {
            self.config.retry_delay_ms
        };
        Duration::from_millis(base.saturating_mul(u64::from(attempt.max(1))))
    }
}

/// Build the default delay policy from config and plugin manifest extras.
pub(crate) fn default_delay_policy(
    config: &LinkGrabberConfig,
    registry: Arc<PluginRegistry>,
) -> Arc<dyn CrawlDelayPolicy> {
    Arc::new(ConfigDelayPolicy {
        config: config.clone(),
        registry,
    })
}

/// DirectHTTP permission mode (docs/rust-gpui/07-linkgrabber-and-crawler.md §13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectHttpPermission {
    /// Unclaimed HTTP(S) links go to DirectHTTP (default).
    #[default]
    Always,
    /// Only links claimed by a `DIRECTHTTP` rule use DirectHTTP.
    RulesOnly,
    /// Unclaimed HTTP(S) links stay unhandled.
    Forbidden,
}

/// Linkgrabber and crawler configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkGrabberConfig {
    /// Crawler worker cap (default 12).
    pub crawler_threads: usize,
    /// Linkchecker worker cap (default 4).
    pub linkchecker_threads: usize,
    /// Run linkcheck before adding links (default true).
    pub do_link_check: bool,
    /// DirectHTTP permission.
    pub direct_http_permission: DirectHttpPermission,
    /// Global auto-confirm default.
    pub auto_confirm: bool,
    /// Global auto-start default.
    pub auto_start: bool,
    /// Persist linkgrabber tree through the configured store.
    pub save_enabled: bool,
    /// Hard recursion depth guard for decrypter/embedded recursion.
    pub max_crawl_depth: i32,
    /// Auto-import remote container URLs (`.dlc`, `.ccf`, `.rsdf`, `.nzb`, `.sfdl`); default true.
    pub auto_import_container: bool,
    /// Deep inspector limits.
    pub deep_limits: DeepLimits,
    /// Minimum save debounce delay in milliseconds (default 5000).
    pub save_min_delay_ms: u64,
    /// Maximum save debounce delay in milliseconds (default 60000).
    pub save_max_delay_ms: u64,
    /// Minimum delay between distributed decrypter batches (default 1000).
    pub distribute_delay_min_ms: u64,
    /// Maximum delay between distributed decrypter batches (default 5000).
    pub distribute_delay_max_ms: u64,
    /// Maximum automatic decrypter retries per link (default 3).
    pub retry_max_count: u32,
    /// Retry backoff after hoster failures (default 1000).
    pub retry_delay_ms: u64,
    /// Retry backoff after hoster rate limits (default 30000).
    pub rate_limit_retry_delay_ms: u64,
}

impl Default for LinkGrabberConfig {
    fn default() -> Self {
        Self {
            crawler_threads: 12,
            linkchecker_threads: 4,
            do_link_check: true,
            direct_http_permission: DirectHttpPermission::Always,
            auto_confirm: false,
            auto_start: false,
            save_enabled: true,
            max_crawl_depth: 16,
            auto_import_container: true,
            deep_limits: DeepLimits::default(),
            save_min_delay_ms: 5000,
            save_max_delay_ms: 60_000,
            distribute_delay_min_ms: DEFAULT_DISTRIBUTE_DELAY_MIN_MS,
            distribute_delay_max_ms: DEFAULT_DISTRIBUTE_DELAY_MAX_MS,
            retry_max_count: DEFAULT_RETRY_MAX_COUNT,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            rate_limit_retry_delay_ms: DEFAULT_RATE_LIMIT_RETRY_DELAY_MS,
        }
    }
}

fn namespace_bool(cfg: &ConfigService, namespace: &str, keys: &[&str]) -> Option<bool> {
    let snapshot = cfg.snapshot();
    let ns = snapshot.namespaces.get(namespace)?;
    for key in keys {
        if let Some(value) = ns.values.get(*key).or_else(|| ns.unknown.get(*key)) {
            if let Some(flag) = value.as_bool() {
                return Some(flag);
            }
        }
    }
    None
}

impl LinkGrabberConfig {
    /// Read available config keys, falling back to contract defaults.
    pub fn from_config(cfg: &ConfigService) -> Self {
        let mut out = Self::default();
        let crawler = cfg.get_key(&rd_config::general::CRAWLER_THREADS);
        out.crawler_threads = usize::try_from(crawler.clamp(1, 128)).unwrap_or(12);
        let linkchecker = cfg.get_key(&rd_config::general::LINK_CHECK_THREADS);
        out.linkchecker_threads = usize::try_from(linkchecker.clamp(1, 64)).unwrap_or(4);
        out.auto_confirm = namespace_bool(
            cfg,
            "linkgrabber",
            &["AutoConfirmEnabled", "auto_confirm_enabled"],
        )
        .or_else(|| {
            namespace_bool(
                cfg,
                "linkcollector",
                &["AutoConfirmEnabled", "auto_confirm_enabled"],
            )
        })
        .unwrap_or(false);
        out.auto_start = namespace_bool(
            cfg,
            "linkgrabber",
            &["AutoStartEnabled", "auto_start_enabled"],
        )
        .or_else(|| {
            namespace_bool(
                cfg,
                "linkcollector",
                &["AutoStartEnabled", "auto_start_enabled"],
            )
        })
        .unwrap_or(false);
        if let Some(save) = namespace_bool(
            cfg,
            "linkgrabber",
            &["SaveLinkgrabberListEnabled", "save_enabled"],
        )
        .or_else(|| {
            namespace_bool(
                cfg,
                "linkcollector",
                &["SaveLinkgrabberListEnabled", "save_enabled"],
            )
        }) {
            out.save_enabled = save;
        }
        if let Some(auto_import) = namespace_bool(
            cfg,
            "linkgrabber",
            &[
                "AutoImportContainerEnabled",
                "autoImportContainer",
                "auto_import_container",
            ],
        )
        .or_else(|| {
            namespace_bool(
                cfg,
                "linkcrawler",
                &[
                    "AutoImportContainerEnabled",
                    "autoImportContainer",
                    "auto_import_container",
                ],
            )
        })
        .or_else(|| {
            namespace_bool(
                cfg,
                "linkcollector",
                &[
                    "AutoImportContainerEnabled",
                    "autoImportContainer",
                    "auto_import_container",
                ],
            )
        }) {
            out.auto_import_container = auto_import;
        }
        out
    }
}
