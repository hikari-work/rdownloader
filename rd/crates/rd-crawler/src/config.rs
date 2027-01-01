//! Linkgrabber/crawler configuration and defaults.

use rd_config::ConfigService;

use crate::deep::DeepLimits;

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
    /// Deep inspector limits.
    pub deep_limits: DeepLimits,
    /// Minimum save debounce delay in milliseconds (default 5000).
    pub save_min_delay_ms: u64,
    /// Maximum save debounce delay in milliseconds (default 60000).
    pub save_max_delay_ms: u64,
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
            deep_limits: DeepLimits::default(),
            save_min_delay_ms: 5000,
            save_max_delay_ms: 60_000,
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
        out
    }
}
