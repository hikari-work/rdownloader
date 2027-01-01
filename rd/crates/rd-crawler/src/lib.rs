//! Linkgrabber and crawler crate for RDownloader
//! (docs/rust-gpui/07-linkgrabber-and-crawler.md).
//!
//! Owns URL extraction, crawl rules, deep inspection, built-in container parsers,
//! the crawl pipeline and the single-owner [`LinkGrabberService`].

pub mod config;
pub mod container;
pub mod deep;
pub mod dupe;
pub mod embedded;
pub mod error;
pub mod linkchecker;
pub mod linkname_cleaner;
pub mod pipeline;
pub mod retry;
pub mod rules;
pub mod service;
pub mod types;
pub mod url_extract;

pub use config::{
    CrawlDelayPolicy, DirectHttpPermission, LinkGrabberConfig, DEFAULT_DISTRIBUTE_DELAY_MAX_MS,
    DEFAULT_DISTRIBUTE_DELAY_MIN_MS, DEFAULT_RATE_LIMIT_RETRY_DELAY_MS, DEFAULT_RETRY_DELAY_MS,
    DEFAULT_RETRY_MAX_COUNT, MANIFEST_DISTRIBUTE_DELAY_MAX, MANIFEST_DISTRIBUTE_DELAY_MIN,
};
pub use container::{
    builtin_containers, DlcContainer, DlcKeyError, DlcKeyProvider, InternetShortcutContainer,
    NoDlcKeyProvider, NzbContainer, SfdlContainer, MAX_CONTAINER_BYTES, MIN_DLC_BYTES,
};
pub use deep::{
    is_directory_index, media_child_url, DeepClass, DeepInspector, DeepLimits, DeepOutcome,
    MediaKind, DEFAULT_DEEP_DECRYPT_EPUB_FILE_SIZE_LIMIT, DEFAULT_DEEP_DECRYPT_FILE_SIZE_LIMIT,
    DEFAULT_DEEP_DECRYPT_LOAD_LIMIT,
};
pub use dupe::{is_dupe, normalize_url_key};
pub use embedded::extract_embedded_urls;
pub use error::CrawlerError;
pub use linkchecker::{map_availability, LinkChecker, ROUND_SIZE};
pub use linkname_cleaner::{
    clean_display_name, clean_package_name, derive_package_name_from_filename, is_archive_name,
    strip_archive_suffix,
};
pub use retry::{
    is_retry_placeholder_url, parse_retry_placeholder_url, reason_from_error, retry_ignored,
    retry_placeholder_url, RetryAction, RETRY_HOST, RETRY_SCHEME,
};
pub use rules::{rule_from_core, DeclRuleEvaluator, RuleEvaluator};
pub use service::{
    CrawledStore, LinkGrabberCommand, LinkGrabberDeps, LinkGrabberHandle, LinkGrabberService,
    LinkGrabberTask, VARIOUS_PACKAGE_LIMIT,
};
pub use types::{
    prop_bool, prop_str, props, AutoAction, ConfirmBatch, CrawledLinkFlags, JobStatus,
    LinkGrabberJob, LinkGrabberSnapshot,
};
pub use url_extract::{extract_file_uris, extract_urls, file_uri_to_path};

/// Build the built-in plugin registry snapshot (`rd-plugins::registry`).
pub fn builtin_registry() -> std::sync::Arc<rd_plugin_api::PluginRegistry> {
    std::sync::Arc::new(rd_plugins::registry())
}
