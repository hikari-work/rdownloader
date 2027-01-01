//! Local UI snapshots and host status consumed by the desktop view-models.
//!
//! `rd-gpui` never touches `rd-store` or `rd-http`: `rd-host` will project its
//! service snapshots into [`AppState`] and implement [`crate::bridge::AppBackend`].

use std::collections::{BTreeMap, HashMap};

use rd_core::{
    AccountInfo, CaptchaChallenge, CrawledLink, CrawledPackage, DownloadLink, DownloadPackage,
    LinkId, PackageId,
};
use serde_json::Value;

/// Main window tabs in legacy order (doc 16 §2.1).
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, Debug, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Tab {
    /// Downloads view.
    #[default]
    Downloads,
    /// Linkgrabber view.
    Linkgrabber,
    /// Settings view.
    Settings,
    /// MyJD view.
    MyJd,
}

impl Tab {
    /// All tabs in display order.
    pub const ALL: [Tab; 4] = [Tab::Downloads, Tab::Linkgrabber, Tab::Settings, Tab::MyJd];

    /// `rd-i18n` key for the tab label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Downloads => "tab.downloads",
            Self::Linkgrabber => "tab.linkgrabber",
            Self::Settings => "tab.settings",
            Self::MyJd => "tab.myjd",
        }
    }

    /// Zero-based tab index.
    pub fn index(self) -> usize {
        match self {
            Self::Downloads => 0,
            Self::Linkgrabber => 1,
            Self::Settings => 2,
            Self::MyJd => 3,
        }
    }

    /// Tab at `index` (wraps).
    pub fn from_index(index: usize) -> Tab {
        Self::ALL[index % Self::ALL.len()]
    }

    /// Next tab in display order, wrapping.
    pub fn next(self) -> Tab {
        Self::from_index(self.index() + 1)
    }

    /// Previous tab in display order, wrapping.
    pub fn previous(self) -> Tab {
        Self::from_index(self.index() + Self::ALL.len() - 1)
    }
}

/// Height of the docked status bar in logical pixels (doc 16 §2.3).
pub const STATUS_BAR_HEIGHT: f32 = 22.0;
/// Default compact table row height in logical pixels (doc 16 §3.3).
pub const ROW_HEIGHT: f32 = 24.0;
/// Virtualized list overscan window in rows (doc 19 §4.2).
pub const OVERSCAN_ROWS: usize = 5;

/// Watchdog state shown in the status bar.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    /// No download slots active.
    #[default]
    Stopped,
    /// Engine is running and may schedule downloads.
    Running,
    /// Engine is paused.
    Paused,
}

/// Countdown shown by the auto-confirm indicator.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AutoConfirmStatus {
    /// Milliseconds until the next auto-confirm action fires.
    pub remaining_ms: i64,
    /// Package or job the auto-confirm applies to, when known.
    pub label: Option<String>,
}

/// Linkgrabber snapshot subset owned by the crawler service.
#[derive(Clone, Debug, Default)]
pub struct LinkGrabberSnapshot {
    /// Crawled packages in display order.
    pub packages: Vec<CrawledPackage>,
    /// Crawled links keyed by id.
    pub links: BTreeMap<LinkId, CrawledLink>,
    /// Number of crawler jobs still running.
    pub active_jobs: usize,
}

impl LinkGrabberSnapshot {
    /// Number of crawled links currently listed.
    pub fn len(&self) -> usize {
        self.links.len()
    }

    /// True when no crawled links are present.
    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }
}

/// Aggregated runtime status for toolbar, status bar and indicators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostStatus {
    /// Download watchdog state.
    pub engine: EngineState,
    /// Total current download speed in bytes per second.
    pub speed_bps: i64,
    /// Crawler workers have active jobs.
    pub crawler_active: bool,
    /// Linkchecker workers have active checks.
    pub linkcheck_active: bool,
    /// Number of linkchecks currently running.
    pub linkcheck_checks: usize,
    /// Links waiting for user action, reconnect or a free slot.
    pub skipped_links: usize,
    /// Auto-confirm countdown when active.
    pub auto_confirm: Option<AutoConfirmStatus>,
    /// Reconnect handshake currently running.
    pub reconnect_active: bool,
    /// Clipboard monitoring toggle state.
    pub clipboard_monitor: bool,
    /// Silent mode toggle state.
    pub silent_mode: bool,
    /// Speed limiter toggle state.
    pub speed_limiter_active: bool,
    /// Global premium accounts toggle state.
    pub global_premium: bool,
    /// Always-on-top toggle state.
    pub always_on_top: bool,
    /// Update check is available in this build (P2 hidden when false).
    pub update_available: bool,
}

impl Default for HostStatus {
    fn default() -> Self {
        Self {
            engine: EngineState::Stopped,
            speed_bps: 0,
            crawler_active: false,
            linkcheck_active: false,
            linkcheck_checks: 0,
            skipped_links: 0,
            auto_confirm: None,
            reconnect_active: false,
            clipboard_monitor: false,
            silent_mode: false,
            speed_limiter_active: false,
            global_premium: false,
            always_on_top: false,
            update_available: false,
        }
    }
}

/// MyJD connection state.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MyJdState {
    /// Not connected.
    #[default]
    Disconnected,
    /// Login or connect request in flight.
    Connecting,
    /// Connected to the MyJD server.
    Connected,
    /// Last attempt failed.
    Error,
}

/// MyJD status snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MyJdStatus {
    /// Connection state.
    pub state: MyJdState,
    /// Error or status text supplied by the backend, not translated.
    pub message: Option<String>,
    /// Connected device name.
    pub device_name: Option<String>,
}

/// Complete immutable snapshot the UI renders from.
#[derive(Clone, Debug, Default)]
pub struct AppState {
    /// Monotonic snapshot revision; changes on any structural or status update.
    pub revision: u64,
    /// Initial snapshot is still loading.
    pub loading: bool,
    /// Backend error to surface instead of the table.
    pub error: Option<String>,
    /// Download packages in display order.
    pub packages: Vec<DownloadPackage>,
    /// Download links keyed by id; iteration order keeps insertion order stable.
    pub links: BTreeMap<LinkId, DownloadLink>,
    /// Linkgrabber tree.
    pub linkgrabber: LinkGrabberSnapshot,
    /// Pending manual captcha challenges.
    pub captcha: Vec<CaptchaChallenge>,
    /// Account snapshot entries.
    pub accounts: Vec<AccountInfo>,
    /// Config values keyed by `"<namespace>.<key>"`.
    pub config: BTreeMap<String, Value>,
    /// Aggregated host status.
    pub status: HostStatus,
    /// MyJD connection state.
    pub myjd: MyJdStatus,
    /// OS tray is available in the running environment.
    pub has_tray: bool,
    /// OS trash API is available in the running environment.
    pub trash_available: bool,
}

impl AppState {
    /// Empty initial snapshot with no links, no error and no loading flag.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Reads a config value using namespace and key.
    pub fn config_value(&self, namespace: &str, key: &str) -> Option<&Value> {
        self.config.get(&format!("{namespace}.{key}"))
    }

    /// Links belonging to `package`, in id order.
    pub fn package_link_ids(&self, package: PackageId) -> Vec<LinkId> {
        self.links
            .values()
            .filter(|l| l.package_id == package)
            .map(|l| l.id)
            .collect()
    }

    /// True when a link is enabled, unfinished and without an error state.
    pub fn is_link_active(link: &DownloadLink) -> bool {
        link.enabled
            && link.final_state.is_none()
            && !link.status.contains(rd_core::LinkStatus::FINISHED)
            && !link.status.is_error()
    }

    /// Count of links currently downloading (engine running and link active).
    pub fn running_count(&self) -> usize {
        if self.status.engine != EngineState::Running {
            return 0;
        }
        self.links
            .values()
            .filter(|l| Self::is_link_active(l))
            .count()
    }

    /// Count of active (unfinished, enabled) links regardless of engine state.
    pub fn active_link_count(&self) -> usize {
        self.links
            .values()
            .filter(|l| Self::is_link_active(l))
            .count()
    }

    /// Links per package for download snapshots, preserving id order.
    pub fn links_by_package(&self) -> HashMap<PackageId, Vec<LinkId>> {
        let mut map: HashMap<PackageId, Vec<LinkId>> = HashMap::new();
        for link in self.links.values() {
            map.entry(link.package_id).or_default().push(link.id);
        }
        map
    }
}
