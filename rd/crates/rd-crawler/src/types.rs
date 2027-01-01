//! Public linkgrabber types: flags, snapshots, job state, confirm batches.

use std::collections::BTreeMap;

use rd_core::{
    Availability, CrawledLink, CrawledPackage, JobId, LinkId, LinkOrigin, PackageId, Priority,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

bitflags::bitflags! {
    /// Per-link crawl flags (docs/rust-gpui/07-linkgrabber-and-crawler.md §1, §10.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct CrawledLinkFlags: u32 {
        /// Link is enabled in the linkgrabber.
        const ENABLED = 1 << 0;
        /// Job requested deep analysis for this link.
        const CRAWL_DEEP = 1 << 1;
        /// Link may be auto-confirmed.
        const AUTO_CONFIRM = 1 << 2;
        /// Link may be auto-started.
        const AUTO_START = 1 << 3;
        /// Packagizer/plugin forced auto-start.
        const FORCED_AUTO_START = 1 << 4;
    }
}

impl Default for CrawledLinkFlags {
    fn default() -> Self {
        Self::ENABLED
    }
}

/// Lifecycle state of one crawl job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Accepted, waiting for a crawler worker.
    Queued,
    /// Crawl pipeline running.
    Running,
    /// Crawl finished; links processed (possibly zero).
    Completed,
    /// Aborted by user, clear or shutdown; links discarded.
    Cancelled,
    /// Crawl failed (for example container error).
    Failed,
}

/// Snapshot entry for one crawl job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkGrabberJob {
    /// Job id.
    pub id: JobId,
    /// Origin of the add action.
    pub origin: LinkOrigin,
    /// Current state.
    pub status: JobStatus,
    /// Links produced by the crawler before dedupe.
    pub total: usize,
    /// Links newly added to the linkgrabber tree.
    pub added: usize,
    /// Duplicate links rejected across jobs.
    pub dupes: usize,
    /// Links dropped by filters, depth or empty results.
    pub filtered: u64,
    /// Unhandled links recorded for the job.
    pub unhandled: usize,
    /// Effective auto-confirm flag.
    pub auto_confirm: bool,
    /// Effective auto-start flag.
    pub auto_start: bool,
    /// Creation timestamp (epoch ms).
    pub created: i64,
    /// Finish timestamp (epoch ms).
    pub finished: Option<i64>,
}

/// Suggested confirm batch emitted when auto-confirm is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmBatch {
    /// Jobs that contributed links to this batch.
    pub job_ids: Vec<JobId>,
    /// Links suggested for confirm.
    pub link_ids: Vec<LinkId>,
    /// Packages containing those links.
    pub package_ids: Vec<PackageId>,
    /// True only when every link may be auto-started.
    pub auto_start: bool,
}

/// Hook notified when a confirm batch is ready; the host may move the links.
pub trait AutoAction: Send + Sync {
    /// Called once per completed auto-confirm job batch.
    fn on_confirm_ready(&self, batch: &ConfirmBatch);
}

/// Immutable view of the linkgrabber tree and job state.
#[derive(Debug, Clone)]
pub struct LinkGrabberSnapshot {
    /// Monotonic version bumped on every change.
    pub version: u64,
    /// Packages in display order.
    pub packages: Vec<CrawledPackage>,
    /// Links in package/link order.
    pub links: Vec<CrawledLink>,
    /// Links left unhandled by the crawler, in discovery order.
    pub unhandled: Vec<CrawledLink>,
    /// Per-link flags.
    pub flags: BTreeMap<LinkId, CrawledLinkFlags>,
    /// Per-link priority overrides.
    pub priorities: BTreeMap<LinkId, Priority>,
    /// Known crawl jobs in insertion order.
    pub jobs: Vec<LinkGrabberJob>,
    /// Global auto-confirm setting.
    pub auto_confirm: bool,
    /// Global auto-start setting.
    pub auto_start: bool,
    /// Whether crawling persistence is enabled.
    pub save_enabled: bool,
}

impl LinkGrabberSnapshot {
    /// Flags for a link, if present.
    pub fn flags(&self, id: LinkId) -> Option<CrawledLinkFlags> {
        self.flags.get(&id).copied()
    }

    /// Priority for a link, if present.
    pub fn priority(&self, id: LinkId) -> Option<Priority> {
        self.priorities.get(&id).copied()
    }

    /// Find a package by id.
    pub fn package(&self, id: PackageId) -> Option<&CrawledPackage> {
        self.packages.iter().find(|pkg| pkg.id == id)
    }

    /// Find a link by id.
    pub fn link(&self, id: LinkId) -> Option<&CrawledLink> {
        self.links.iter().find(|link| link.id == id)
    }

    /// Highest availability seen across all links.
    pub fn online_count(&self) -> usize {
        self.links
            .iter()
            .filter(|link| link.availability == Availability::Online)
            .count()
    }
}

/// Internal property keys stored in `CrawledLink.properties`.
pub mod props {
    /// Original filename before cleaning.
    pub const ORIGINAL_NAME: &str = "originalName";
    /// Serialized [`CrawledLinkFlags`] bits.
    pub const FLAGS: &str = "crawledFlags";
    /// Serialized priority (i8).
    pub const PRIORITY: &str = "crawledPriority";
    /// Explicit desired package name from job or rule (wins over packagizer).
    pub const EXPLICIT_PACKAGE_NAME: &str = "explicitPackageName";
    /// Desired package name from packagizer output.
    pub const PACKAGE_NAME: &str = "packageName";
    /// Desired destination folder.
    pub const DESTINATION_FOLDER: &str = "destinationFolder";
    /// Package key from `PackageInfo`.
    pub const PACKAGE_KEY: &str = "packageKey";
    /// Package comment from `PackageInfo`.
    pub const COMMENT: &str = "comment";
    /// Bypass the Various package when true.
    pub const IGNORE_VARIOUS: &str = "ignoreVarious";
    /// Permanent offline marker (decrypter FileNotFound).
    pub const PERMANENT_OFFLINE: &str = "permanentOffline";
    /// Permission denied marker.
    pub const PERMISSION_DENIED: &str = "permissionDenied";
    /// Rule password capture.
    pub const CRAWL_PASSWORD: &str = "crawlPassword";
    /// Link check error text for unhandled/failed links.
    pub const ERROR: &str = "error";
    /// Resumeable flag reported by check_link.
    pub const RESUMEABLE: &str = "resumeable";
    /// Single-result decrypter content URL (multi-result uses `url_container`).
    pub const URL_CONTENT: &str = "urlContent";
    /// Extra properties captured by rules.
    pub const RULE_PROPERTY_PREFIX: &str = "rule.";
    /// Decrypter retry reason wire name on a `LinkCrawlerRetry` placeholder.
    pub const RETRY_REASON: &str = "retryReason";
    /// Decrypter plugin id that produced the failure.
    pub const RETRY_SOURCE_PLUGIN: &str = "retrySourcePlugin";
    /// Original crypted URL encoded by a retry placeholder.
    pub const RETRY_ORIGINAL_URL: &str = "retryOriginalUrl";
    /// Number of automatic retries already attempted.
    pub const RETRY_COUNT: &str = "retryCount";
    /// Marker for temporary availability blocks (geo/IP/blocked).
    pub const TEMP_UNAVAILABLE: &str = "tempUnavailable";
}

/// Read a string property.
pub fn prop_str<'a>(link: &'a CrawledLink, key: &str) -> Option<&'a str> {
    link.properties.get(key).and_then(Value::as_str)
}

/// Read a boolean property.
pub fn prop_bool(link: &CrawledLink, key: &str) -> bool {
    link.properties
        .get(key)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
