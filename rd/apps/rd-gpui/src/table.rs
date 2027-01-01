//! Download table projection: sort, filter, expand/collapse, selection,
//! scroll/selection snapshots and coalesced row deltas (doc 16 §3, doc 19 §4.2).
//!
//! The projection is a pure library layer over an immutable [`TableSnapshot`]
//! so it can be unit tested without GPUI. Structural changes replace the
//! snapshot and recompute; live cell updates patch the row overlay without
//! touching the visible `Vec<NodeId>`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use rd_core::{
    Availability, CrawledLink, CrawledPackage, DownloadLink, DownloadPackage, FinalLinkState,
    LinkId, LinkStatus, PackageId, Priority, SkipReason,
};
use serde::{Deserialize, Serialize};

use crate::search::{SearchCategory, SearchError, SearchMatcher, SearchQuery};
use crate::state::{AppState, EngineState};

/// Table column identifiers shared by Downloads and Linkgrabber (doc 16 §3.1, §4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    /// File / package name with expand chevron.
    File,
    /// Linkgrabber variant label.
    Variant,
    /// Part index for split packages.
    Part,
    /// Total size.
    Size,
    /// Hoster label.
    Hoster,
    /// Source URL.
    Url,
    /// Active connection or proxy info.
    Connection,
    /// Candidate gateway or route.
    CandidateGateway,
    /// Account currently used.
    CandidateAccount,
    /// Current plugin task text.
    Task,
    /// Remaining bytes.
    Remaining,
    /// Enabled checkbox.
    EnabledDisabled,
    /// Created timestamp.
    AddedDate,
    /// Modified timestamp.
    ModifiedDate,
    /// Finish timestamp.
    FinishedDate,
    /// Elapsed download time.
    Duration,
    /// Current speed.
    Speed,
    /// Estimated remaining time.
    Eta,
    /// Bytes loaded.
    Loaded,
    /// Progress bar and percentage.
    Progress,
    /// Priority label.
    Priority,
    /// Availability label.
    Availability,
    /// Destination folder.
    DownloadFolder,
    /// Extraction target.
    ExtractTo,
    /// User comment.
    Comment,
    /// Link identifier.
    LinkId,
    /// Stored download password (masked).
    DownloadPassword,
    /// Hash info and status.
    Checksum,
    /// Extension or category.
    FileType,
    /// Captcha pending flag.
    HasCaptcha,
    /// Captcha attempt counter.
    CaptchaAttempts,
    /// Current captcha type.
    CaptchaType,
    /// Expected captcha type.
    ExpectedCaptchaType,
    /// Formatted size duplicate.
    FileSize,
    /// Package row child count.
    FileCount,
    /// Package row enabled child count.
    EnabledFileCount,
    /// Stop mark marker.
    StopSign,
    /// Row index within package.
    Index,
}

impl Column {
    /// `rd-i18n` key for the column header.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::File => "column.file",
            Self::Variant => "column.variant",
            Self::Part => "column.part",
            Self::Size => "column.size",
            Self::Hoster => "column.hoster",
            Self::Url => "column.url",
            Self::Connection => "column.connection",
            Self::CandidateGateway => "column.candidate_gateway",
            Self::CandidateAccount => "column.candidate_account",
            Self::Task => "column.task",
            Self::Remaining => "column.remaining",
            Self::EnabledDisabled => "column.enabled_disabled",
            Self::AddedDate => "column.added_date",
            Self::ModifiedDate => "column.modified_date",
            Self::FinishedDate => "column.finished_date",
            Self::Duration => "column.duration",
            Self::Speed => "column.speed",
            Self::Eta => "column.eta",
            Self::Loaded => "column.loaded",
            Self::Progress => "column.progress",
            Self::Priority => "column.priority",
            Self::Availability => "column.availability",
            Self::DownloadFolder => "column.download_folder",
            Self::ExtractTo => "column.extract_to",
            Self::Comment => "column.comment",
            Self::LinkId => "column.link_id",
            Self::DownloadPassword => "column.download_password",
            Self::Checksum => "column.checksum",
            Self::FileType => "column.file_type",
            Self::HasCaptcha => "column.has_captcha",
            Self::CaptchaAttempts => "column.captcha_attempts",
            Self::CaptchaType => "column.captcha_type",
            Self::ExpectedCaptchaType => "column.expected_captcha_type",
            Self::FileSize => "column.file_size",
            Self::FileCount => "column.file_count",
            Self::EnabledFileCount => "column.enabled_file_count",
            Self::StopSign => "column.stop_sign",
            Self::Index => "column.index",
        }
    }
}

/// Sortable row keys (doc 16 §3.1 and task list).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortColumn {
    /// Name / package name.
    Name,
    /// Total size.
    Size,
    /// Hoster label.
    Hoster,
    /// Completion ratio.
    Progress,
    /// Current speed.
    Speed,
    /// Remaining seconds.
    Eta,
    /// Bytes loaded.
    Loaded,
    /// Priority -3..=3.
    Priority,
    /// Availability state.
    Availability,
    /// Added/created timestamp.
    Added,
    /// Finished timestamp.
    Finished,
    /// Elapsed duration.
    Duration,
}

impl SortColumn {
    /// Maps a table column to its sort key, when the column is sortable.
    pub fn from_column(column: Column) -> Option<Self> {
        match column {
            Column::File => Some(Self::Name),
            Column::Size | Column::FileSize | Column::Remaining => Some(Self::Size),
            Column::Hoster => Some(Self::Hoster),
            Column::Progress => Some(Self::Progress),
            Column::Speed => Some(Self::Speed),
            Column::Eta => Some(Self::Eta),
            Column::Loaded => Some(Self::Loaded),
            Column::Priority => Some(Self::Priority),
            Column::Availability => Some(Self::Availability),
            Column::AddedDate => Some(Self::Added),
            Column::FinishedDate => Some(Self::Finished),
            Column::Duration => Some(Self::Duration),
            _ => None,
        }
    }

    /// True when the key reads a live-patched field.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Size | Self::Progress | Self::Speed | Self::Eta | Self::Loaded | Self::Duration
        )
    }
}

/// Sort direction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    /// Ascending order.
    #[default]
    Asc,
    /// Descending order.
    Desc,
}

/// Tri-state sort: default (no sort), ascending, descending.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct SortState {
    /// Active sort column; `None` restores snapshot order.
    pub column: Option<SortColumn>,
    /// Direction when a column is active.
    pub direction: SortDirection,
}

impl SortState {
    /// Sort indicator shown on `column`'s header when it is the active sort.
    pub fn indicator(&self, column: Column) -> Option<SortDirection> {
        let target = SortColumn::from_column(column)?;
        (self.column == Some(target)).then_some(self.direction)
    }

    /// Header click cycle: ascending -> descending -> default.
    pub fn click(&mut self, column: SortColumn) {
        match self.column {
            Some(active) if active == column => match self.direction {
                SortDirection::Asc => self.direction = SortDirection::Desc,
                SortDirection::Desc => {
                    self.column = None;
                    self.direction = SortDirection::Asc;
                }
            },
            _ => {
                self.column = Some(column);
                self.direction = SortDirection::Asc;
            }
        }
    }
}

/// Quick filter status preset for the Downloads bottom bar.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusPreset {
    /// No status restriction.
    #[default]
    All,
    /// Running or started links.
    Running,
    /// Finished links.
    Finished,
    /// Failed or error links.
    Failed,
    /// Links with a skip reason.
    Skipped,
    /// Links waiting for a captcha.
    Captcha,
}

impl StatusPreset {
    /// `rd-i18n` key for the preset label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::All => "quick_filter.all",
            Self::Running => "quick_filter.running",
            Self::Finished => "quick_filter.finished",
            Self::Failed => "quick_filter.failed",
            Self::Skipped => "quick_filter.skipped",
            Self::Captcha => "quick_filter.captcha",
        }
    }
}

/// Persistent quick filter: hoster, extension, exception rule or status preset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFilter {
    /// Restrict to one hoster (case-insensitive).
    pub hoster: Option<String>,
    /// Restrict to one lowercase file extension without dot.
    pub extension: Option<String>,
    /// Restrict to links matched by one exception rule name.
    pub exception: Option<String>,
    /// Restrict to one status preset.
    pub status: StatusPreset,
}

impl QuickFilter {
    /// True when no quick filter is active.
    pub fn is_empty(&self) -> bool {
        self.hoster.is_none()
            && self.extension.is_none()
            && self.exception.is_none()
            && self.status == StatusPreset::All
    }

    /// Clears all quick filter criteria.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Row identity: a package row or a link row.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeId {
    /// Package row.
    Package(PackageId),
    /// Link row.
    Link(LinkId),
}

impl NodeId {
    /// Package id when this is a package row or a link's owning package.
    pub fn package_id(self, snapshot: &TableSnapshot) -> Option<PackageId> {
        match self {
            Self::Package(id) => Some(id),
            Self::Link(id) => snapshot.links.get(&id).map(|l| l.package_id),
        }
    }
}

/// Package row in a table snapshot.
#[derive(Clone, Debug)]
pub struct TablePackage {
    /// Package id.
    pub id: PackageId,
    /// Package name.
    pub name: Arc<str>,
    /// Package comment.
    pub comment: Option<Arc<str>>,
    /// Download folder.
    pub download_folder: Arc<str>,
    /// Priority.
    pub priority: Priority,
    /// Expanded state stored by the backend.
    pub expanded: bool,
    /// Enabled state.
    pub enabled: bool,
    /// Display order.
    pub order: u32,
    /// Created timestamp (ms).
    pub created: i64,
    /// Modified timestamp (ms).
    pub modified: i64,
    /// Ordered link ids belonging to the package.
    pub links: Vec<LinkId>,
}

impl Default for TablePackage {
    fn default() -> Self {
        Self {
            id: PackageId(0),
            name: Arc::from(""),
            comment: None,
            download_folder: Arc::from(""),
            priority: Priority::default(),
            expanded: true,
            enabled: true,
            order: 0,
            created: 0,
            modified: 0,
            links: Vec::new(),
        }
    }
}

/// Link row in a table snapshot.
#[derive(Clone, Debug)]
pub struct TableLink {
    /// Link id.
    pub id: LinkId,
    /// Owning package id.
    pub package_id: PackageId,
    /// Display name.
    pub name: Arc<str>,
    /// Source URL.
    pub url: Arc<str>,
    /// Hoster label.
    pub hoster: Arc<str>,
    /// Known size; `None` when unknown.
    pub size: Option<i64>,
    /// Bytes loaded so far.
    pub bytes_loaded: i64,
    /// Link status bits.
    pub status: LinkStatus,
    /// Plugin status or error text.
    pub status_text: Option<Arc<str>>,
    /// Final state when finished or failed.
    pub final_state: Option<FinalLinkState>,
    /// Availability.
    pub availability: Availability,
    /// Priority.
    pub priority: Priority,
    /// Enabled flag.
    pub enabled: bool,
    /// Current speed in bytes per second.
    pub speed_bps: i64,
    /// Remaining seconds when known.
    pub eta_secs: Option<u32>,
    /// Elapsed duration in seconds.
    pub duration_secs: i64,
    /// Comment (inherits package comment when absent).
    pub comment: Option<Arc<str>>,
    /// Download folder.
    pub download_folder: Arc<str>,
    /// Extraction target.
    pub extract_to: Option<Arc<str>>,
    /// Stored download password (masked by the renderer).
    pub password: Option<Arc<str>>,
    /// File extension/category without dot, lowercase.
    pub file_type: Arc<str>,
    /// Added timestamp (ms).
    pub added: i64,
    /// Modified timestamp (ms).
    pub modified: i64,
    /// Finished timestamp (ms).
    pub finished_at: Option<i64>,
    /// Checksum display string.
    pub checksum: Option<Arc<str>>,
    /// Current captcha type.
    pub captcha_type: Option<Arc<str>>,
    /// Expected captcha type.
    pub expected_captcha_type: Option<Arc<str>>,
    /// Captcha attempt counter.
    pub captcha_attempts: u32,
    /// Captcha pending flag.
    pub has_captcha: bool,
    /// Skip reason when skipped.
    pub skip_reason: Option<SkipReason>,
    /// Stop mark marker.
    pub stop_mark: bool,
    /// Row index within the package.
    pub index: usize,
    /// Part index for split packages.
    pub part: Option<u32>,
    /// Exception rule name matched by the quick filter sidebar.
    pub exception: Option<Arc<str>>,
    /// Link is active while the engine runs.
    pub running: bool,
    /// Number of connection chunks configured for the link (0 = default).
    pub chunks: u32,
}

impl Default for TableLink {
    fn default() -> Self {
        Self {
            id: LinkId(0),
            package_id: PackageId(0),
            name: Arc::from(""),
            url: Arc::from(""),
            hoster: Arc::from(""),
            size: None,
            bytes_loaded: 0,
            status: LinkStatus::empty(),
            status_text: None,
            final_state: None,
            availability: Availability::Unchecked,
            priority: Priority::Normal,
            enabled: true,
            speed_bps: 0,
            eta_secs: None,
            duration_secs: 0,
            comment: None,
            download_folder: Arc::from(""),
            extract_to: None,
            password: None,
            file_type: Arc::from(""),
            added: 0,
            modified: 0,
            finished_at: None,
            checksum: None,
            captcha_type: None,
            expected_captcha_type: None,
            captcha_attempts: 0,
            has_captcha: false,
            skip_reason: None,
            stop_mark: false,
            index: 0,
            part: None,
            exception: None,
            running: false,
            chunks: 0,
        }
    }
}

/// Immutable table content shared with the UI thread.
#[derive(Clone, Debug, Default)]
pub struct TableSnapshot {
    /// Packages in display order.
    pub packages: Vec<TablePackage>,
    /// Links keyed by id.
    pub links: HashMap<LinkId, TableLink>,
    /// Content version; the projection recomputes only when it changes.
    pub content_version: u64,
}

impl TableSnapshot {
    /// Builds a snapshot and its package index.
    pub fn new(
        content_version: u64,
        packages: Vec<TablePackage>,
        links: HashMap<LinkId, TableLink>,
    ) -> Self {
        Self {
            packages,
            links,
            content_version,
        }
    }

    /// Projects the Downloads host snapshot.
    pub fn from_downloads(state: &AppState) -> Self {
        let mut by_package = state.links_by_package();
        let mut packages = Vec::with_capacity(state.packages.len());
        let mut links = HashMap::with_capacity(state.links.len());
        let running_engine = state.status.engine == EngineState::Running;
        let mut known_packages: HashSet<PackageId> = HashSet::new();
        for pkg in &state.packages {
            known_packages.insert(pkg.id);
            let child_ids = by_package.remove(&pkg.id).unwrap_or_default();
            for (index, id) in child_ids.iter().enumerate() {
                if let Some(link) = state.links.get(id) {
                    links.insert(
                        *id,
                        table_link_from_download(link, pkg, index, running_engine),
                    );
                }
            }
            packages.push(table_package_from_download(pkg, child_ids));
        }
        // Links whose package is missing still render under a synthetic package.
        for (pkg_id, ids) in by_package {
            if ids.is_empty() {
                continue;
            }
            let name: Arc<str> = if known_packages.contains(&pkg_id) {
                Arc::from("")
            } else {
                Arc::from("Various")
            };
            let pkg = DownloadPackage::new(pkg_id, name.to_string(), String::new(), u32::MAX, 0);
            for (index, id) in ids.iter().enumerate() {
                if let Some(link) = state.links.get(id) {
                    links.insert(
                        *id,
                        table_link_from_download(link, &pkg, index, running_engine),
                    );
                }
            }
            packages.push(table_package_from_download(&pkg, ids));
        }
        Self::new(state.revision, packages, links)
    }

    /// Projects the Linkgrabber host snapshot.
    pub fn from_linkgrabber(state: &AppState) -> Self {
        let lg = &state.linkgrabber;
        let mut by_package: HashMap<PackageId, Vec<LinkId>> = HashMap::new();
        let mut orphans: Vec<LinkId> = Vec::new();
        let mut known: HashSet<PackageId> = lg.packages.iter().map(|p| p.id).collect();
        for link in lg.links.values() {
            match link.package_id {
                Some(pkg) if known.contains(&pkg) => {
                    by_package.entry(pkg).or_default().push(link.id);
                }
                Some(pkg) => {
                    known.insert(pkg);
                    by_package.entry(pkg).or_default().push(link.id);
                }
                None => orphans.push(link.id),
            }
        }
        let mut packages = Vec::with_capacity(lg.packages.len() + 1);
        let mut links = HashMap::with_capacity(lg.links.len());
        let mut emitted: HashSet<PackageId> = HashSet::new();
        for pkg in &lg.packages {
            let child_ids = by_package.remove(&pkg.id).unwrap_or_default();
            for (index, id) in child_ids.iter().enumerate() {
                if let Some(link) = lg.links.get(id) {
                    links.insert(*id, table_link_from_crawled(link, pkg, index));
                }
            }
            packages.push(table_package_from_crawled(pkg, child_ids));
            emitted.insert(pkg.id);
        }
        for (pkg_id, child_ids) in by_package {
            if emitted.contains(&pkg_id) || child_ids.is_empty() {
                continue;
            }
            let fallback = CrawledPackage::new(
                pkg_id,
                "Various",
                rd_core::CrawledPackageKind::Normal,
                u32::MAX,
                0,
            );
            for (index, id) in child_ids.iter().enumerate() {
                if let Some(link) = lg.links.get(id) {
                    links.insert(*id, table_link_from_crawled(link, &fallback, index));
                }
            }
            packages.push(table_package_from_crawled(&fallback, child_ids));
        }
        if !orphans.is_empty() {
            let fallback = CrawledPackage::new(
                PackageId(u64::MAX),
                "Various",
                rd_core::CrawledPackageKind::Various,
                u32::MAX,
                0,
            );
            for (index, id) in orphans.iter().enumerate() {
                if let Some(link) = lg.links.get(id) {
                    links.insert(*id, table_link_from_crawled(link, &fallback, index));
                }
            }
            packages.push(table_package_from_crawled(&fallback, orphans));
        }
        Self::new(state.revision, packages, links)
    }

    /// Looks up a package by id.
    pub fn package(&self, id: PackageId) -> Option<&TablePackage> {
        self.packages.iter().find(|p| p.id == id)
    }
}

fn extension_of(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn table_package_from_download(pkg: &DownloadPackage, links: Vec<LinkId>) -> TablePackage {
    TablePackage {
        id: pkg.id,
        name: Arc::from(pkg.name.as_str()),
        comment: pkg.comment.as_deref().map(Arc::from),
        download_folder: Arc::from(pkg.download_folder.as_str()),
        priority: pkg.priority,
        expanded: pkg.expanded,
        enabled: pkg.enabled,
        order: pkg.order,
        created: pkg.created,
        modified: pkg.modified,
        links,
    }
}

fn table_package_from_crawled(pkg: &CrawledPackage, links: Vec<LinkId>) -> TablePackage {
    TablePackage {
        id: pkg.id,
        name: Arc::from(pkg.name.as_str()),
        comment: pkg.comment.as_deref().map(Arc::from),
        download_folder: Arc::from(pkg.download_folder.as_deref().unwrap_or("")),
        priority: pkg.priority,
        expanded: pkg.expanded,
        enabled: pkg.enabled,
        order: pkg.order,
        created: pkg.created,
        modified: pkg.modified,
        links,
    }
}

fn table_link_from_download(
    link: &DownloadLink,
    pkg: &DownloadPackage,
    index: usize,
    running_engine: bool,
) -> TableLink {
    let status_text = link
        .status_info
        .status_text
        .clone()
        .or_else(|| link.status_info.error_message.clone());
    let checksum = link
        .hash_info
        .as_ref()
        .map(|h| Arc::from(format!("{}:{}", h.kind.as_str(), h.hex).as_str()));
    let duration_secs = match link.finished_at {
        Some(finished) if finished > link.created => (finished - link.created) / 1000,
        _ => 0,
    };
    let prop_str = |key: &str| -> Option<Arc<str>> {
        link.properties
            .get(key)
            .and_then(|v| v.as_str())
            .map(Arc::from)
    };
    TableLink {
        id: link.id,
        package_id: pkg.id,
        name: Arc::from(link.name.as_str()),
        url: Arc::from(link.url.as_str()),
        hoster: Arc::from(link.hoster.as_str()),
        size: link.total_bytes(),
        bytes_loaded: link.bytes_loaded,
        status: link.status,
        status_text: status_text.map(|s| Arc::from(s.as_str())),
        final_state: link.final_state,
        availability: link.availability,
        priority: link.priority,
        enabled: link.enabled,
        speed_bps: 0,
        eta_secs: None,
        duration_secs,
        comment: link
            .comment
            .as_deref()
            .or(pkg.comment.as_deref())
            .map(Arc::from),
        download_folder: Arc::from(pkg.download_folder.as_str()),
        extract_to: link
            .archive
            .as_ref()
            .filter(|a| a.auto_extract)
            .map(|_| Arc::from(pkg.download_folder.as_str())),
        password: link.download_password.as_deref().map(Arc::from),
        file_type: Arc::from(extension_of(&link.name).as_str()),
        added: link.created,
        modified: link.modified,
        finished_at: link.finished_at,
        checksum,
        captcha_type: prop_str("captchaType"),
        expected_captcha_type: prop_str("expectedCaptchaType"),
        captcha_attempts: link.status_info.retry_count,
        has_captcha: link.status.intersects(LinkStatus::ERROR_CAPTCHA),
        skip_reason: link.skip_reason,
        stop_mark: link
            .properties
            .get("stopmark")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        index,
        part: link
            .properties
            .get("part")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32),
        exception: prop_str("exception"),
        running: running_engine && AppState::is_link_active(link),
        chunks: link.chunks,
    }
}

fn table_link_from_crawled(link: &CrawledLink, pkg: &CrawledPackage, index: usize) -> TableLink {
    let prop_str = |key: &str| -> Option<Arc<str>> {
        link.properties
            .get(key)
            .and_then(|v| v.as_str())
            .map(Arc::from)
    };
    TableLink {
        id: link.id,
        package_id: pkg.id,
        name: Arc::from(link.name.as_str()),
        url: Arc::from(link.url.as_str()),
        hoster: Arc::from(link.hoster.as_str()),
        size: link.size.filter(|s| *s >= 0),
        bytes_loaded: 0,
        status: LinkStatus::empty(),
        status_text: None,
        final_state: None,
        availability: link.availability,
        priority: pkg.priority,
        enabled: link.enabled,
        speed_bps: 0,
        eta_secs: None,
        duration_secs: 0,
        comment: link
            .properties
            .get("comment")
            .and_then(|v| v.as_str())
            .or(pkg.comment.as_deref())
            .map(Arc::from),
        download_folder: Arc::from(pkg.download_folder.as_deref().unwrap_or("")),
        extract_to: None,
        password: prop_str("downloadPassword"),
        file_type: Arc::from(extension_of(&link.name).as_str()),
        added: link.created,
        modified: link.modified,
        finished_at: None,
        checksum: prop_str("checksum"),
        captcha_type: prop_str("captchaType"),
        expected_captcha_type: prop_str("expectedCaptchaType"),
        captcha_attempts: 0,
        has_captcha: prop_str("captchaType").is_some(),
        skip_reason: None,
        stop_mark: false,
        index,
        part: link
            .properties
            .get("part")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32),
        exception: prop_str("exception"),
        running: false,
        chunks: 0,
    }
}

/// Live row patch applied on top of an immutable snapshot row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RowPatch {
    /// New known size (outer `Some` = field present, inner value may be `None`).
    pub size: Option<Option<i64>>,
    /// Bytes loaded.
    pub loaded: Option<i64>,
    /// Speed in bytes per second.
    pub speed_bps: Option<i64>,
    /// Remaining seconds.
    pub eta_secs: Option<Option<u32>>,
    /// Elapsed duration in seconds.
    pub duration_secs: Option<i64>,
    /// Status bits.
    pub status: Option<LinkStatus>,
    /// Status text.
    pub status_text: Option<Option<Arc<str>>>,
    /// Final state.
    pub final_state: Option<Option<FinalLinkState>>,
    /// Running flag.
    pub running: Option<bool>,
}

impl RowPatch {
    /// True when the patch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.size.is_none()
            && self.loaded.is_none()
            && self.speed_bps.is_none()
            && self.eta_secs.is_none()
            && self.duration_secs.is_none()
            && self.status.is_none()
            && self.status_text.is_none()
            && self.final_state.is_none()
            && self.running.is_none()
    }

    /// Merges `newer` into `self`; newer present fields win.
    pub fn merge(&mut self, newer: RowPatch) {
        if newer.size.is_some() {
            self.size = newer.size;
        }
        if newer.loaded.is_some() {
            self.loaded = newer.loaded;
        }
        if newer.speed_bps.is_some() {
            self.speed_bps = newer.speed_bps;
        }
        if newer.eta_secs.is_some() {
            self.eta_secs = newer.eta_secs;
        }
        if newer.duration_secs.is_some() {
            self.duration_secs = newer.duration_secs;
        }
        if newer.status.is_some() {
            self.status = newer.status;
        }
        if newer.status_text.is_some() {
            self.status_text = newer.status_text;
        }
        if newer.final_state.is_some() {
            self.final_state = newer.final_state;
        }
        if newer.running.is_some() {
            self.running = newer.running;
        }
    }
}

/// Structural change published immediately and never dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StructuralOp {
    /// Package added.
    AddPackage(PackageId),
    /// Package removed.
    RemovePackage(PackageId),
    /// Link added to a package.
    AddLink(LinkId, PackageId),
    /// Link removed.
    RemoveLink(LinkId),
    /// Link moved to another package or index.
    MoveLink {
        /// Moved link.
        link: LinkId,
        /// Target package; `None` keeps the current package.
        to: Option<PackageId>,
        /// New index within the target package.
        index: usize,
    },
    /// Package expanded state changed.
    SetExpanded {
        /// Package id.
        package: PackageId,
        /// New expanded flag.
        expanded: bool,
    },
    /// Node renamed.
    Rename {
        /// Renamed node.
        node: NodeId,
        /// New name.
        name: String,
    },
    /// Full resync required.
    Reset,
}

/// Delta batch ready for the UI.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeltaBatch {
    /// Structural ops, applied in order.
    pub structural: Vec<StructuralOp>,
    /// Coalesced row patches keyed by link id.
    pub rows: Vec<(LinkId, RowPatch)>,
    /// Snapshot epoch; mismatch forces a resync.
    pub epoch: u64,
}

/// Minimum spacing between row delta batches (4 Hz).
pub const DELTA_MIN_INTERVAL_MS: i64 = 250;

/// Coalesces row deltas into deadline-based batches while keeping structural
/// ops immediate (doc 19 §4.1).
#[derive(Debug)]
pub struct Coalescer {
    interval_ms: i64,
    epoch: u64,
    pending_rows: BTreeMap<LinkId, RowPatch>,
    pending_structural: Vec<StructuralOp>,
    deadline_ms: Option<i64>,
    last_publish_ms: Option<i64>,
}

impl Coalescer {
    /// Creates a coalescer; `interval_ms` is clamped to at least 250 ms.
    pub fn new(interval_ms: i64) -> Self {
        Self {
            interval_ms: interval_ms.max(DELTA_MIN_INTERVAL_MS),
            epoch: 0,
            pending_rows: BTreeMap::new(),
            pending_structural: Vec::new(),
            deadline_ms: None,
            last_publish_ms: None,
        }
    }

    /// Effective minimum interval between row batches.
    pub fn interval_ms(&self) -> i64 {
        self.interval_ms
    }

    /// Snapshot epoch carried by produced batches.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Updates the epoch; pending data is kept for resync detection.
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// Queues a row patch; the first pending patch starts the batch deadline.
    pub fn push_row(&mut self, id: LinkId, patch: RowPatch, now_ms: i64) {
        if patch.is_empty() {
            return;
        }
        match self.pending_rows.get_mut(&id) {
            Some(existing) => existing.merge(patch),
            None => {
                self.pending_rows.insert(id, patch);
            }
        }
        if self.deadline_ms.is_none() {
            self.deadline_ms = Some(now_ms + self.interval_ms);
        }
    }

    /// Queues a structural op for the next immediate publication.
    pub fn push_structural(&mut self, op: StructuralOp) {
        self.pending_structural.push(op);
    }

    /// True when structural ops are waiting.
    pub fn has_pending_structural(&self) -> bool {
        !self.pending_structural.is_empty()
    }

    /// True when row patches are waiting.
    pub fn has_pending_rows(&self) -> bool {
        !self.pending_rows.is_empty()
    }

    /// Takes all pending structural ops immediately; rows are not included.
    pub fn take_structural(&mut self) -> Option<DeltaBatch> {
        if self.pending_structural.is_empty() {
            return None;
        }
        Some(DeltaBatch {
            structural: std::mem::take(&mut self.pending_structural),
            rows: Vec::new(),
            epoch: self.epoch,
        })
    }

    /// Takes the merged row batch when its deadline elapsed (or when forced).
    pub fn flush_rows(&mut self, now_ms: i64, force: bool) -> Option<DeltaBatch> {
        if self.pending_rows.is_empty() {
            return None;
        }
        let due = force || self.deadline_ms.is_some_and(|deadline| now_ms >= deadline);
        if !due {
            return None;
        }
        let rows: Vec<(LinkId, RowPatch)> =
            std::mem::take(&mut self.pending_rows).into_iter().collect();
        self.deadline_ms = None;
        self.last_publish_ms = Some(now_ms);
        Some(DeltaBatch {
            structural: Vec::new(),
            rows,
            epoch: self.epoch,
        })
    }

    /// Deadline in milliseconds of the pending row batch.
    pub fn next_deadline_ms(&self) -> Option<i64> {
        if self.pending_rows.is_empty() {
            None
        } else {
            self.deadline_ms
        }
    }

    /// Last time rows were published.
    pub fn last_publish_ms(&self) -> Option<i64> {
        self.last_publish_ms
    }
}

/// Aggregate values for a package row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PackageAggregate {
    /// Total child links.
    pub link_count: usize,
    /// Enabled child links.
    pub enabled_count: usize,
    /// Sum of known child sizes (`None` when no child has a size).
    pub size: Option<i64>,
    /// Sum of loaded bytes.
    pub loaded: i64,
    /// Sum of child speeds.
    pub speed_bps: i64,
    /// Max remaining ETA in seconds.
    pub eta_secs: Option<u32>,
    /// Sum of child durations.
    pub duration_secs: i64,
    /// Aggregated availability.
    pub availability: Availability,
    /// Finish timestamp when all children finished.
    pub finished_at: Option<i64>,
    /// True when all children are finished.
    pub all_finished: bool,
    /// Aggregate progress ratio 0..=1 when known.
    pub progress: Option<f32>,
}

/// Selection set with anchor and lead nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    selected: HashSet<NodeId>,
    anchor: Option<NodeId>,
    lead: Option<NodeId>,
}

impl Selection {
    /// True when `node` is selected.
    pub fn contains(&self, node: NodeId) -> bool {
        self.selected.contains(&node)
    }

    /// Number of selected nodes.
    pub fn len(&self) -> usize {
        self.selected.len()
    }

    /// True when nothing is selected.
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    /// Iterates selected nodes.
    pub fn iter(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.selected.iter().copied()
    }

    /// Anchor node used for range selection and row moves.
    pub fn anchor(&self) -> Option<NodeId> {
        self.anchor
    }

    /// Lead (focused) node.
    pub fn lead(&self) -> Option<NodeId> {
        self.lead
    }

    /// Selected nodes in deterministic order.
    pub fn to_vec(&self) -> Vec<NodeId> {
        let mut v: Vec<NodeId> = self.selected.iter().copied().collect();
        v.sort();
        v
    }

    /// Serializable snapshot.
    pub fn snapshot(&self) -> SelectionSnapshot {
        SelectionSnapshot {
            selected: self.to_vec(),
            anchor: self.anchor,
            lead: self.lead,
        }
    }

    /// Restores a snapshot.
    pub fn restore(snapshot: &SelectionSnapshot) -> Self {
        let selected = snapshot.selected.iter().copied().collect();
        Self {
            selected,
            anchor: snapshot.anchor,
            lead: snapshot.lead,
        }
    }

    fn set_only(&mut self, node: NodeId) {
        self.selected.clear();
        self.selected.insert(node);
        self.anchor = Some(node);
        self.lead = Some(node);
    }
}

/// Serializable selection snapshot (persisted per table id).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionSnapshot {
    /// Selected node ids.
    pub selected: Vec<NodeId>,
    /// Anchor node.
    pub anchor: Option<NodeId>,
    /// Lead node.
    pub lead: Option<NodeId>,
}

/// Selection mouse interaction mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SelectMode {
    /// Replace selection with the clicked node.
    Replace,
    /// Toggle the clicked node (Ctrl/Cmd+click).
    Toggle,
    /// Select the visible range from anchor to node (Shift+click).
    Range,
}

/// Visible viewport state used for snapshot/restore and virtualization.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Viewport {
    /// First visible row index.
    pub first_row: usize,
    /// Pixel offset into the first visible row.
    pub offset_px: f32,
    /// Number of rows fitting in the viewport.
    pub visible_rows: usize,
}

/// Scroll target computed after a restore or reveal.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ScrollPosition {
    /// Row index to place at the top of the viewport.
    pub first_row: usize,
    /// Pixel offset into that row.
    pub offset_px: f32,
}

/// Selection and scroll snapshot captured when search engages (doc 16 §3.5).
#[derive(Clone, Debug, PartialEq)]
pub struct TableStateSnapshot {
    /// Selection at capture time.
    pub selection: SelectionSnapshot,
    /// Distance in rows from the lead node to the viewport top, when visible.
    pub lead_viewport_row: Option<usize>,
    /// First visible node at capture time.
    pub first_visible: Option<NodeId>,
    /// Pixel offset into the first visible node.
    pub first_visible_offset_px: f32,
    /// Top edge node.
    pub top_edge: Option<NodeId>,
    /// Bottom edge node.
    pub bottom_edge: Option<NodeId>,
}

#[derive(Clone, Debug)]
enum SortKey {
    Text(String),
    Int(i64),
    OptInt(Option<i64>),
    Float(f32),
    Priority(i8),
    Availability(i64),
}

impl SortKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::OptInt(a), Self::OptInt(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(b),
            (Self::Priority(a), Self::Priority(b)) => a.cmp(b),
            (Self::Availability(a), Self::Availability(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }
}

/// Sorted/filtered projection over a [`TableSnapshot`].
#[derive(Clone, Debug)]
pub struct TableProjection {
    snapshot: Arc<TableSnapshot>,
    sort: SortState,
    search: SearchQuery,
    matcher: Option<SearchMatcher>,
    quick: QuickFilter,
    expand_overrides: HashMap<PackageId, bool>,
    order: Vec<NodeId>,
    visible: Vec<NodeId>,
    visible_index: HashMap<NodeId, usize>,
    live: HashMap<LinkId, RowPatch>,
    selection: Selection,
    viewport: Viewport,
    pending_scroll: Option<ScrollPosition>,
    search_snapshot: Option<TableStateSnapshot>,
    search_selection_changed: bool,
    recompute_count: u64,
    live_sort_dirty: bool,
}

impl TableProjection {
    /// Builds a projection from a shared snapshot (default sort/filter).
    pub fn build(snapshot: Arc<TableSnapshot>) -> Self {
        let mut projection = Self {
            snapshot,
            sort: SortState::default(),
            search: SearchQuery::default(),
            matcher: None,
            quick: QuickFilter::default(),
            expand_overrides: HashMap::new(),
            order: Vec::new(),
            visible: Vec::new(),
            visible_index: HashMap::new(),
            live: HashMap::new(),
            selection: Selection::default(),
            viewport: Viewport::default(),
            pending_scroll: None,
            search_snapshot: None,
            search_selection_changed: false,
            recompute_count: 0,
            live_sort_dirty: false,
        };
        projection.recompute();
        projection
    }

    /// Underlying snapshot.
    pub fn snapshot(&self) -> &Arc<TableSnapshot> {
        &self.snapshot
    }

    /// Current sort state.
    pub fn sort(&self) -> SortState {
        self.sort
    }

    /// Current effective search query.
    pub fn search(&self) -> &SearchQuery {
        &self.search
    }

    /// Current quick filter.
    pub fn quick_filter(&self) -> &QuickFilter {
        &self.quick
    }

    /// Number of full recomputes performed (benchmark and test counter).
    pub fn recompute_count(&self) -> u64 {
        self.recompute_count
    }

    /// All rows in tree order (packages plus expanded children).
    pub fn order(&self) -> &[NodeId] {
        &self.order
    }

    /// Filtered rows in display order.
    pub fn visible(&self) -> &[NodeId] {
        &self.visible
    }

    /// Number of visible rows.
    pub fn visible_len(&self) -> usize {
        self.visible.len()
    }

    /// Visible node at `index`.
    pub fn node_at(&self, index: usize) -> Option<NodeId> {
        self.visible.get(index).copied()
    }

    /// Visible index of `node`.
    pub fn index_of(&self, node: NodeId) -> Option<usize> {
        self.visible_index.get(&node).copied()
    }

    /// Viewport state.
    pub fn viewport(&self) -> Viewport {
        self.viewport
    }

    /// Selection model.
    pub fn selection(&self) -> &Selection {
        &self.selection
    }

    /// Expanded state for a package.
    pub fn is_expanded(&self, package: PackageId) -> bool {
        if let Some(flag) = self.expand_overrides.get(&package) {
            return *flag;
        }
        self.snapshot
            .packages
            .iter()
            .find(|p| p.id == package)
            .map(|p| p.expanded)
            .unwrap_or(false)
    }

    /// True while a search state snapshot is being held.
    pub fn has_search_snapshot(&self) -> bool {
        self.search_snapshot.is_some()
    }

    /// Sets sort state and recomputes only when it changed.
    pub fn set_sort(&mut self, sort: SortState) {
        if self.sort == sort {
            return;
        }
        let anchor = self.visible.get(self.viewport.first_row).copied();
        let offset = self.viewport.offset_px;
        let lead = self.selection.lead;
        self.sort = sort;
        self.recompute();
        self.after_reorder(anchor, offset, lead);
    }

    /// Tri-state header click on a column.
    pub fn click_sort(&mut self, column: Column) {
        let Some(sort_col) = SortColumn::from_column(column) else {
            return;
        };
        let mut sort = self.sort;
        sort.click(sort_col);
        self.set_sort(sort);
    }

    /// Applies a search query. Invalid regex patterns return `Err` and leave
    /// the previous filter and results unchanged.
    pub fn set_search(&mut self, query: SearchQuery) -> Result<(), SearchError> {
        let matcher = query.compile()?;
        if self.search == query {
            return Ok(());
        }
        let was_empty = self.search.is_empty();
        let will_be_empty = query.is_empty();
        if was_empty && !will_be_empty {
            self.search_snapshot = Some(self.take_state_snapshot());
            self.search_selection_changed = false;
        }
        self.search = query;
        self.matcher = matcher;
        self.recompute();
        if !was_empty && will_be_empty {
            self.end_search();
        }
        Ok(())
    }

    fn end_search(&mut self) {
        let Some(snapshot) = self.search_snapshot.take() else {
            return;
        };
        let user_changed = std::mem::take(&mut self.search_selection_changed);
        if !user_changed {
            self.restore_state_snapshot(&snapshot);
        }
    }

    /// Sets quick filter, preserving selection/scroll where possible.
    pub fn set_quick_filter(&mut self, quick: QuickFilter) {
        if self.quick == quick {
            return;
        }
        let old_lead = self.selection.lead;
        let old_lead_row = old_lead.and_then(|l| self.viewport_row_of(l));
        let old_selection = self.selection.clone();
        let old_first_visible = self.visible.get(self.viewport.first_row).copied();
        let offset = self.viewport.offset_px;
        self.quick = quick;
        self.recompute();
        let remapped = self.remap_selection(&old_selection);
        if remapped != self.selection {
            self.selection = remapped;
            if self.search_snapshot.is_some() {
                // Programmatic quick-filter selection counts as user selection.
                self.search_selection_changed = true;
            }
        }
        let lead = self
            .selection
            .lead
            .or_else(|| old_lead.and_then(|l| self.map_present(l)));
        self.scroll_to_lead_or_anchor(lead, old_lead_row, old_first_visible, offset);
    }

    /// Expands or collapses a package and recomputes when it changed.
    pub fn set_expanded(&mut self, package: PackageId, expanded: bool) {
        if self.is_expanded(package) == expanded {
            return;
        }
        let anchor = self.visible.get(self.viewport.first_row).copied();
        let offset = self.viewport.offset_px;
        let lead = self.selection.lead;
        self.expand_overrides.insert(package, expanded);
        self.recompute();
        self.after_reorder(anchor, offset, lead);
    }

    /// Toggles a package's expanded state.
    pub fn toggle_expanded(&mut self, package: PackageId) {
        let next = !self.is_expanded(package);
        self.set_expanded(package, next);
    }

    /// Applies a row delta to the live overlay without rebuilding `visible`.
    pub fn apply_row_delta(&mut self, id: LinkId, patch: RowPatch) {
        if patch.is_empty() {
            return;
        }
        match self.live.get_mut(&id) {
            Some(existing) => existing.merge(patch),
            None => {
                self.live.insert(id, patch);
            }
        }
        if self.sort.column.is_some_and(SortColumn::is_live) {
            self.live_sort_dirty = true;
        }
    }

    /// Re-sorts once when a live sort column received patches.
    pub fn flush_live_sort(&mut self) {
        if !self.live_sort_dirty {
            return;
        }
        self.live_sort_dirty = false;
        let anchor = self.visible.get(self.viewport.first_row).copied();
        let offset = self.viewport.offset_px;
        let lead = self.selection.lead;
        self.recompute();
        self.after_reorder(anchor, offset, lead);
    }

    /// Applies a structural snapshot; recomputes only on content version change.
    pub fn apply_structural(&mut self, snapshot: Arc<TableSnapshot>) {
        if snapshot.content_version == self.snapshot.content_version {
            return;
        }
        let anchor = self.visible.get(self.viewport.first_row).copied();
        let offset = self.viewport.offset_px;
        let old_selection = self.selection.clone();
        let old_lead_row = old_selection.lead.and_then(|l| self.viewport_row_of(l));
        self.snapshot = snapshot;
        self.live
            .retain(|id, _| self.snapshot.links.contains_key(id));
        self.expand_overrides
            .retain(|pkg, _| self.snapshot.packages.iter().any(|p| p.id == *pkg));
        self.recompute();
        let remapped = self.remap_selection(&old_selection);
        self.selection = remapped;
        let lead = self.selection.lead;
        self.scroll_to_lead_or_anchor(lead, old_lead_row, anchor, offset);
    }

    fn after_reorder(&mut self, anchor: Option<NodeId>, offset: f32, lead: Option<NodeId>) {
        if let Some(new_lead) = lead.and_then(|l| self.map_present(l)) {
            if self.index_of(new_lead).is_some() {
                self.selection.lead = Some(new_lead);
            }
        }
        if let Some(anchor) = anchor {
            if let Some(idx) = self.index_of(anchor) {
                self.pending_scroll = Some(ScrollPosition {
                    first_row: idx,
                    offset_px: offset,
                });
                return;
            }
        }
        self.clamp_viewport();
    }

    fn scroll_to_lead_or_anchor(
        &mut self,
        lead: Option<NodeId>,
        old_lead_row: Option<usize>,
        anchor: Option<NodeId>,
        offset: f32,
    ) {
        if let Some(lead) = lead {
            if let Some(idx) = self.index_of(lead) {
                let first_row = idx.saturating_sub(old_lead_row.unwrap_or(0));
                self.pending_scroll = Some(ScrollPosition {
                    first_row,
                    offset_px: offset,
                });
                return;
            }
        }
        if let Some(top) = self.topmost_selected() {
            self.pending_scroll = Some(ScrollPosition {
                first_row: self.index_of(top).unwrap_or(0),
                offset_px: 0.0,
            });
            return;
        }
        if let Some(anchor) = anchor {
            if let Some(idx) = self.index_of(anchor) {
                self.pending_scroll = Some(ScrollPosition {
                    first_row: idx,
                    offset_px: offset,
                });
                return;
            }
        }
        if let Some(first) = anchor {
            if let Some(idx) = self.index_of(first) {
                self.pending_scroll = Some(ScrollPosition {
                    first_row: idx,
                    offset_px: offset,
                });
                return;
            }
        }
        self.clamp_viewport();
    }

    fn clamp_viewport(&mut self) {
        let max_first = self.visible.len().saturating_sub(1);
        self.viewport.first_row = self.viewport.first_row.min(max_first);
    }

    /// Updates the viewport used for snapshots.
    pub fn set_viewport(&mut self, first_row: usize, offset_px: f32, visible_rows: usize) {
        self.viewport = Viewport {
            first_row,
            offset_px,
            visible_rows,
        };
    }

    /// Takes a pending scroll target produced by restore/reorder.
    pub fn take_pending_scroll(&mut self) -> Option<ScrollPosition> {
        self.pending_scroll.take()
    }

    /// Captures selection and scroll state.
    pub fn take_state_snapshot(&self) -> TableStateSnapshot {
        self.state_snapshot()
    }

    fn state_snapshot(&self) -> TableStateSnapshot {
        let lead = self.selection.lead;
        let bottom_index = if self.viewport.visible_rows == 0 {
            None
        } else {
            Some(self.viewport.first_row + self.viewport.visible_rows - 1)
        };
        TableStateSnapshot {
            selection: self.selection.snapshot(),
            lead_viewport_row: lead.and_then(|l| self.viewport_row_of(l)),
            first_visible: self.visible.get(self.viewport.first_row).copied(),
            first_visible_offset_px: self.viewport.offset_px,
            top_edge: self.visible.get(self.viewport.first_row).copied(),
            bottom_edge: bottom_index.and_then(|i| self.visible.get(i).copied()),
        }
    }

    fn restore_state_snapshot(&mut self, snapshot: &TableStateSnapshot) {
        let restored = Selection::restore(&snapshot.selection);
        let mut remapped = self.remap_selection(&restored);
        if remapped.lead.is_none() {
            remapped.lead = remapped.anchor;
        }
        self.selection = remapped;
        let lead = self.selection.lead;
        let offset = snapshot.first_visible_offset_px;
        if let (Some(lead), Some(row)) = (lead, snapshot.lead_viewport_row) {
            if let Some(idx) = self.index_of(lead) {
                self.pending_scroll = Some(ScrollPosition {
                    first_row: idx.saturating_sub(row),
                    offset_px: offset,
                });
                return;
            }
        }
        if let Some(top) = self.topmost_selected() {
            self.pending_scroll = Some(ScrollPosition {
                first_row: self.index_of(top).unwrap_or(0),
                offset_px: 0.0,
            });
            return;
        }
        if let Some(first) = snapshot.first_visible {
            if let Some(idx) = self.index_of(first) {
                self.pending_scroll = Some(ScrollPosition {
                    first_row: idx,
                    offset_px: offset,
                });
            }
        }
    }

    fn viewport_row_of(&self, node: NodeId) -> Option<usize> {
        let idx = self.index_of(node)?;
        let first = self.viewport.first_row;
        if idx < first {
            return None;
        }
        if self.viewport.visible_rows == 0 {
            return (idx == first).then_some(0);
        }
        if idx < first + self.viewport.visible_rows {
            Some(idx - first)
        } else {
            None
        }
    }

    fn topmost_selected(&self) -> Option<NodeId> {
        self.selection
            .iter()
            .filter_map(|n| self.index_of(n).map(|i| (i, n)))
            .min_by_key(|(i, _)| *i)
            .map(|(_, n)| n)
    }

    fn map_present(&self, node: NodeId) -> Option<NodeId> {
        if self.visible_index.contains_key(&node) {
            return Some(node);
        }
        match node {
            NodeId::Link(id) => {
                let pkg = self.snapshot.links.get(&id)?.package_id;
                self.visible_index
                    .contains_key(&NodeId::Package(pkg))
                    .then_some(NodeId::Package(pkg))
            }
            NodeId::Package(id) => self
                .visible_index
                .contains_key(&NodeId::Package(id))
                .then_some(NodeId::Package(id)),
        }
    }

    fn remap_selection(&self, old: &Selection) -> Selection {
        let mut selected = HashSet::new();
        for node in old.iter() {
            if let Some(mapped) = self.map_present(node) {
                selected.insert(mapped);
            }
        }
        let anchor = old.anchor.and_then(|n| self.map_present(n));
        let mut lead = old.lead.and_then(|n| self.map_present(n));
        if lead.is_none() {
            lead = selected
                .iter()
                .copied()
                .min_by_key(|n| self.index_of(*n).unwrap_or(usize::MAX));
        }
        Selection {
            selected,
            anchor,
            lead,
        }
    }

    /// Click selection (replace/toggle/range).
    pub fn select_click(&mut self, node: NodeId, mode: SelectMode) {
        if self.index_of(node).is_none() {
            return;
        }
        match mode {
            SelectMode::Replace => self.selection.set_only(node),
            SelectMode::Toggle => {
                if self.selection.selected.remove(&node) {
                    if self.selection.lead == Some(node) {
                        self.selection.lead = self.selection.anchor;
                    }
                } else {
                    self.selection.selected.insert(node);
                    self.selection.lead = Some(node);
                }
                self.selection.anchor = Some(node);
            }
            SelectMode::Range => {
                let anchor = self.selection.anchor.unwrap_or(node);
                let (Some(a), Some(b)) = (self.index_of(anchor), self.index_of(node)) else {
                    self.selection.set_only(node);
                    self.mark_user_selection();
                    return;
                };
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                self.selection.selected = self.visible[lo..=hi].iter().copied().collect();
                self.selection.anchor = Some(anchor);
                self.selection.lead = Some(node);
            }
        }
        self.mark_user_selection();
    }

    /// Selects every visible row.
    pub fn select_all_visible(&mut self) {
        if self.visible.is_empty() {
            return;
        }
        self.selection.selected = self.visible.iter().copied().collect();
        self.selection.anchor = self.visible.first().copied();
        self.selection.lead = self.visible.last().copied();
        self.mark_user_selection();
    }

    /// Clears the selection.
    pub fn clear_selection(&mut self) {
        self.selection = Selection::default();
        self.mark_user_selection();
    }

    /// Programmatic single selection (e.g. context anchor).
    pub fn select_only(&mut self, node: NodeId) {
        if self.index_of(node).is_some() {
            self.selection.set_only(node);
            self.mark_user_selection();
        }
    }

    /// Moves the lead by `delta` visible rows, optionally extending selection.
    pub fn move_lead(&mut self, delta: isize, extend: bool) {
        if self.visible.is_empty() {
            return;
        }
        let current = self
            .selection
            .lead
            .and_then(|l| self.index_of(l))
            .unwrap_or(0) as isize;
        let target = (current + delta).clamp(0, self.visible.len() as isize - 1) as usize;
        let node = self.visible[target];
        if extend {
            let anchor = self.selection.anchor.unwrap_or(node);
            self.selection.anchor = Some(anchor);
            if let (Some(a), Some(b)) = (self.index_of(anchor), self.index_of(node)) {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                self.selection.selected = self.visible[lo..=hi].iter().copied().collect();
            }
        } else {
            self.selection.selected.clear();
            self.selection.selected.insert(node);
            self.selection.anchor = Some(node);
        }
        self.selection.lead = Some(node);
        self.mark_user_selection();
        self.pending_scroll = Some(ScrollPosition {
            first_row: target,
            offset_px: 0.0,
        });
    }

    /// Post-rebuild hook: selects a node and scrolls it into view.
    pub fn select_and_reveal(&mut self, node: NodeId) {
        let Some(mapped) = self.map_present(node) else {
            return;
        };
        self.selection.set_only(mapped);
        if let Some(idx) = self.index_of(mapped) {
            self.pending_scroll = Some(ScrollPosition {
                first_row: idx,
                offset_px: 0.0,
            });
        }
    }

    fn mark_user_selection(&mut self) {
        if self.search_snapshot.is_some() {
            self.search_selection_changed = true;
        }
    }

    /// Effective known size for a link including live patches.
    pub fn effective_size(&self, id: LinkId) -> Option<i64> {
        let link = self.snapshot.links.get(&id)?;
        match self.live.get(&id).and_then(|p| p.size) {
            Some(size) => size,
            None => link.size,
        }
    }

    /// Effective loaded bytes.
    pub fn effective_loaded(&self, id: LinkId) -> i64 {
        let Some(link) = self.snapshot.links.get(&id) else {
            return 0;
        };
        self.live
            .get(&id)
            .and_then(|p| p.loaded)
            .unwrap_or(link.bytes_loaded)
    }

    /// Effective speed in bytes per second.
    pub fn effective_speed(&self, id: LinkId) -> i64 {
        let Some(link) = self.snapshot.links.get(&id) else {
            return 0;
        };
        self.live
            .get(&id)
            .and_then(|p| p.speed_bps)
            .unwrap_or(link.speed_bps)
    }

    /// Effective remaining seconds.
    pub fn effective_eta(&self, id: LinkId) -> Option<u32> {
        let link = self.snapshot.links.get(&id)?;
        match self.live.get(&id).and_then(|p| p.eta_secs) {
            Some(eta) => eta,
            None => link.eta_secs,
        }
    }

    /// Effective elapsed duration in seconds.
    pub fn effective_duration(&self, id: LinkId) -> i64 {
        let Some(link) = self.snapshot.links.get(&id) else {
            return 0;
        };
        self.live
            .get(&id)
            .and_then(|p| p.duration_secs)
            .unwrap_or(link.duration_secs)
    }

    /// Effective status bits.
    pub fn effective_status(&self, id: LinkId) -> LinkStatus {
        let Some(link) = self.snapshot.links.get(&id) else {
            return LinkStatus::empty();
        };
        self.live
            .get(&id)
            .and_then(|p| p.status)
            .unwrap_or(link.status)
    }

    /// Effective status text.
    pub fn effective_status_text(&self, id: LinkId) -> Option<&str> {
        let link = self.snapshot.links.get(&id)?;
        match self.live.get(&id).and_then(|p| p.status_text.as_ref()) {
            Some(text) => text.as_deref(),
            None => link.status_text.as_deref(),
        }
    }

    /// Effective final state.
    pub fn effective_final_state(&self, id: LinkId) -> Option<FinalLinkState> {
        let link = self.snapshot.links.get(&id)?;
        match self.live.get(&id).and_then(|p| p.final_state) {
            Some(state) => state,
            None => link.final_state,
        }
    }

    /// Effective running flag.
    pub fn effective_running(&self, id: LinkId) -> bool {
        let Some(link) = self.snapshot.links.get(&id) else {
            return false;
        };
        self.live
            .get(&id)
            .and_then(|p| p.running)
            .unwrap_or(link.running)
    }

    /// Aggregates child values for a package row, including live patches.
    pub fn aggregate(&self, package: PackageId) -> PackageAggregate {
        let Some(pkg) = self.snapshot.package(package) else {
            return PackageAggregate::default();
        };
        let mut agg = PackageAggregate {
            link_count: pkg.links.len(),
            availability: Availability::Unchecked,
            ..PackageAggregate::default()
        };
        let mut any_offline = false;
        let mut any_online = false;
        let mut all_uncheckable = !pkg.links.is_empty();
        let mut size_sum = 0i64;
        let mut any_size = false;
        let mut all_finished = !pkg.links.is_empty();
        let mut max_finished: Option<i64> = None;
        for id in &pkg.links {
            let Some(link) = self.snapshot.links.get(id) else {
                continue;
            };
            if link.enabled {
                agg.enabled_count += 1;
            }
            if let Some(size) = self.effective_size(*id) {
                any_size = true;
                size_sum += size.max(0);
            }
            agg.loaded += self.effective_loaded(*id);
            agg.speed_bps += self.effective_speed(*id);
            agg.duration_secs += self.effective_duration(*id);
            if let Some(eta) = self.effective_eta(*id) {
                agg.eta_secs = Some(agg.eta_secs.map_or(eta, |cur| cur.max(eta)));
            }
            match link.availability {
                Availability::Offline => any_offline = true,
                Availability::Online => any_online = true,
                Availability::Unchecked | Availability::Uncheckable => {}
            }
            if link.availability != Availability::Uncheckable {
                all_uncheckable = false;
            }
            let finished = self
                .effective_final_state(*id)
                .is_some_and(FinalLinkState::is_finished)
                || self.effective_status(*id).contains(LinkStatus::FINISHED);
            if finished {
                if let Some(at) = link.finished_at {
                    max_finished = Some(max_finished.map_or(at, |cur| cur.max(at)));
                }
            } else {
                all_finished = false;
            }
        }
        agg.size = any_size.then_some(size_sum);
        agg.availability = if any_offline {
            Availability::Offline
        } else if all_uncheckable {
            Availability::Uncheckable
        } else if any_online {
            Availability::Online
        } else {
            Availability::Unchecked
        };
        agg.all_finished = all_finished;
        agg.finished_at = if all_finished { max_finished } else { None };
        agg.progress = match agg.size {
            Some(total) if total > 0 => {
                Some((agg.loaded.clamp(0, total) as f32 / total as f32).clamp(0.0, 1.0))
            }
            _ if all_finished => Some(1.0),
            _ => None,
        };
        agg
    }

    fn recompute(&mut self) {
        self.recompute_count += 1;
        self.order.clear();
        self.visible.clear();
        self.visible_index.clear();

        let sort_column = self.sort.column;
        let descending = self.sort.direction == SortDirection::Desc;

        let mut package_entries: Vec<(usize, TablePackage)> =
            self.snapshot.packages.iter().cloned().enumerate().collect();
        if let Some(col) = sort_column {
            let mut keyed: Vec<(SortKey, usize, TablePackage)> = package_entries
                .into_iter()
                .map(|(idx, pkg)| {
                    let key = self.package_sort_key(&pkg, col);
                    (key, idx, pkg)
                })
                .collect();
            keyed.sort_by(|a, b| {
                let ord = a.0.cmp(&b.0);
                let ord = if descending { ord.reverse() } else { ord };
                ord.then_with(|| a.1.cmp(&b.1))
            });
            package_entries = keyed.into_iter().map(|(_, idx, pkg)| (idx, pkg)).collect();
        }

        // Precompute child ordering per package.
        let mut ordered_children: HashMap<PackageId, Vec<LinkId>> = HashMap::new();
        for (_, pkg) in &package_entries {
            let mut children: Vec<LinkId> = pkg
                .links
                .iter()
                .copied()
                .filter(|id| self.snapshot.links.contains_key(id))
                .collect();
            if let Some(col) = sort_column {
                let mut keyed: Vec<(SortKey, usize, LinkId)> = children
                    .into_iter()
                    .enumerate()
                    .map(|(idx, id)| (self.link_sort_key(id, col), idx, id))
                    .collect();
                keyed.sort_by(|a, b| {
                    let ord = a.0.cmp(&b.0);
                    let ord = if descending { ord.reverse() } else { ord };
                    ord.then_with(|| a.1.cmp(&b.1))
                });
                children = keyed.into_iter().map(|(_, _, id)| id).collect();
            }
            ordered_children.insert(pkg.id, children);
        }

        // Tree order (expand rules) and filter visibility.
        for (_, pkg) in &package_entries {
            let children = ordered_children.get(&pkg.id).cloned().unwrap_or_default();
            let expanded = self.is_expanded(pkg.id);
            let child_matches: Vec<bool> = children
                .iter()
                .map(|id| self.link_matches(*id, pkg))
                .collect();
            let any_child_matches = child_matches.iter().any(|m| *m);
            let pkg_visible = any_child_matches || self.package_matches(pkg);
            self.order.push(NodeId::Package(pkg.id));
            if pkg_visible {
                self.push_visible(NodeId::Package(pkg.id));
            }
            if expanded {
                for (idx, id) in children.iter().enumerate() {
                    self.order.push(NodeId::Link(*id));
                    if child_matches[idx] {
                        self.push_visible(NodeId::Link(*id));
                    }
                }
            }
        }
        self.clamp_viewport();
    }

    fn push_visible(&mut self, node: NodeId) {
        let idx = self.visible.len();
        self.visible.push(node);
        self.visible_index.insert(node, idx);
    }

    fn link_sort_key(&self, id: LinkId, col: SortColumn) -> SortKey {
        let Some(link) = self.snapshot.links.get(&id) else {
            return SortKey::Int(0);
        };
        match col {
            SortColumn::Name => SortKey::Text(link.name.to_lowercase()),
            SortColumn::Size => SortKey::OptInt(self.effective_size(id)),
            SortColumn::Hoster => SortKey::Text(link.hoster.to_lowercase()),
            SortColumn::Progress => {
                let size = self.effective_size(id);
                let loaded = self.effective_loaded(id);
                let ratio = match size {
                    Some(total) if total > 0 => (loaded.clamp(0, total) as f32) / total as f32,
                    _ if self
                        .effective_final_state(id)
                        .is_some_and(FinalLinkState::is_finished) =>
                    {
                        1.0
                    }
                    _ => -1.0,
                };
                SortKey::Float(ratio)
            }
            SortColumn::Speed => SortKey::Int(self.effective_speed(id)),
            SortColumn::Eta => SortKey::OptInt(self.effective_eta(id).map(i64::from)),
            SortColumn::Loaded => SortKey::Int(self.effective_loaded(id)),
            SortColumn::Priority => SortKey::Priority(link.priority.as_i8()),
            SortColumn::Availability => SortKey::Availability(link.availability.as_i64()),
            SortColumn::Added => SortKey::Int(link.added),
            SortColumn::Finished => SortKey::OptInt(link.finished_at),
            SortColumn::Duration => SortKey::Int(self.effective_duration(id)),
        }
    }

    fn package_sort_key(&self, pkg: &TablePackage, col: SortColumn) -> SortKey {
        let agg = self.aggregate(pkg.id);
        match col {
            SortColumn::Name => SortKey::Text(pkg.name.to_lowercase()),
            SortColumn::Size => SortKey::OptInt(agg.size),
            SortColumn::Hoster => {
                let hoster = pkg
                    .links
                    .first()
                    .and_then(|id| self.snapshot.links.get(id))
                    .map(|l| l.hoster.to_lowercase())
                    .unwrap_or_default();
                SortKey::Text(hoster)
            }
            SortColumn::Progress => SortKey::Float(agg.progress.unwrap_or(-1.0)),
            SortColumn::Speed => SortKey::Int(agg.speed_bps),
            SortColumn::Eta => SortKey::OptInt(agg.eta_secs.map(i64::from)),
            SortColumn::Loaded => SortKey::Int(agg.loaded),
            SortColumn::Priority => SortKey::Priority(pkg.priority.as_i8()),
            SortColumn::Availability => SortKey::Availability(agg.availability.as_i64()),
            SortColumn::Added => SortKey::Int(pkg.created),
            SortColumn::Finished => SortKey::OptInt(agg.finished_at),
            SortColumn::Duration => SortKey::Int(agg.duration_secs),
        }
    }

    fn package_matches(&self, pkg: &TablePackage) -> bool {
        if !self.quick.is_empty() {
            return false;
        }
        match &self.matcher {
            None => true,
            Some(matcher) => match self.search.category {
                SearchCategory::Filename | SearchCategory::Package => matcher.is_match(&pkg.name),
                SearchCategory::Filepath => {
                    let path = format!("{}/{}", pkg.download_folder, pkg.name);
                    matcher.is_match(&path)
                }
                SearchCategory::Hoster => false,
                SearchCategory::Comment | SearchCategory::CommentPackage => {
                    matcher.is_match(pkg.comment.as_deref().unwrap_or(""))
                }
                SearchCategory::Status => false,
            },
        }
    }

    fn quick_matches_link_raw(&self, id: LinkId) -> bool {
        let Some(link) = self.snapshot.links.get(&id) else {
            return false;
        };
        if let Some(hoster) = &self.quick.hoster {
            if !link.hoster.eq_ignore_ascii_case(hoster) {
                return false;
            }
        }
        if let Some(ext) = &self.quick.extension {
            if !link.file_type.as_ref().eq_ignore_ascii_case(ext) {
                return false;
            }
        }
        if let Some(exception) = &self.quick.exception {
            if link.exception.as_deref() != Some(exception.as_str()) {
                return false;
            }
        }
        self.status_matches(id)
    }

    fn link_matches(&self, id: LinkId, pkg: &TablePackage) -> bool {
        if !self.quick_matches_link_raw(id) {
            return false;
        }
        let Some(link) = self.snapshot.links.get(&id) else {
            return false;
        };
        match &self.matcher {
            None => true,
            Some(matcher) => match self.search.category {
                SearchCategory::Filename => matcher.is_match(&link.name),
                SearchCategory::Filepath => {
                    let path = format!("{}/{}", link.download_folder, link.name);
                    matcher.is_match(&path)
                }
                SearchCategory::Hoster => matcher.is_match(&link.hoster),
                SearchCategory::Package => matcher.is_match(&pkg.name),
                SearchCategory::Comment => matcher.is_match(link.comment.as_deref().unwrap_or("")),
                SearchCategory::CommentPackage => {
                    matcher.is_match(pkg.comment.as_deref().unwrap_or(""))
                }
                SearchCategory::Status => matcher.is_match(&self.status_tokens(id)),
            },
        }
    }

    fn status_matches(&self, id: LinkId) -> bool {
        let Some(link) = self.snapshot.links.get(&id) else {
            return false;
        };
        match self.quick.status {
            StatusPreset::All => true,
            StatusPreset::Running => self.effective_running(id),
            StatusPreset::Finished => {
                self.effective_final_state(id)
                    .is_some_and(FinalLinkState::is_finished)
                    || self.effective_status(id).contains(LinkStatus::FINISHED)
            }
            StatusPreset::Failed => {
                self.effective_final_state(id)
                    .is_some_and(|f| f.is_failed())
                    || self.effective_status(id).is_error()
            }
            StatusPreset::Skipped => link.skip_reason.is_some(),
            StatusPreset::Captcha => {
                link.has_captcha
                    || self
                        .effective_status(id)
                        .intersects(LinkStatus::ERROR_CAPTCHA)
            }
        }
    }

    fn status_tokens(&self, id: LinkId) -> String {
        let mut out = String::new();
        if let Some(link) = self.snapshot.links.get(&id) {
            if let Some(text) = self.effective_status_text(id) {
                out.push_str(text);
                out.push(' ');
            }
            if let Some(final_state) = self.effective_final_state(id) {
                out.push_str(&final_state.as_storage_str());
                out.push(' ');
            }
            if let Some(skip) = link.skip_reason {
                out.push_str(&format!("{skip:?} "));
            }
            let status = self.effective_status(id);
            if status.contains(LinkStatus::FINISHED) {
                out.push_str("finished ");
            }
            if status.is_error() {
                out.push_str("error ");
            }
            if status.intersects(LinkStatus::ERROR_CAPTCHA) {
                out.push_str("captcha ");
            }
            if self.effective_running(id) {
                out.push_str("running ");
            }
        }
        out
    }

    /// Bounded visible window for a fixed-row-height viewport with overscan.
    pub fn visible_window(
        &self,
        scroll_top_px: f32,
        row_height_px: f32,
        viewport_height_px: f32,
        overscan: usize,
    ) -> Range<usize> {
        compute_visible_window(
            self.visible.len(),
            scroll_top_px,
            row_height_px,
            viewport_height_px,
            overscan,
        )
    }
}

/// Computes the bounded row window including overscan (doc 19 §4.2).
pub fn compute_visible_window(
    len: usize,
    scroll_top_px: f32,
    row_height_px: f32,
    viewport_height_px: f32,
    overscan: usize,
) -> Range<usize> {
    if len == 0 || row_height_px <= 0.0 || !scroll_top_px.is_finite() {
        return 0..0;
    }
    let top = scroll_top_px.max(0.0);
    let first = (top / row_height_px).floor() as usize;
    let last_visible = ((top + viewport_height_px.max(0.0)) / row_height_px).ceil() as usize;
    let start = first.saturating_sub(overscan).min(len);
    let end = (last_visible + overscan).min(len).max(start);
    start..end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::MatchMode;
    use rd_core::{LinkId, PackageId};
    use std::time::Instant;

    fn link(
        id: u64,
        pkg: u64,
        name: &str,
        hoster: &str,
        size: Option<i64>,
        loaded: i64,
    ) -> TableLink {
        TableLink {
            id: LinkId(id),
            package_id: PackageId(pkg),
            name: Arc::from(name),
            url: Arc::from(format!("https://{hoster}/{name}").as_str()),
            hoster: Arc::from(hoster),
            size,
            bytes_loaded: loaded,
            file_type: Arc::from(
                name.rsplit_once('.')
                    .map(|(_, e)| e.to_ascii_lowercase())
                    .unwrap_or_default()
                    .as_str(),
            ),
            enabled: true,
            ..TableLink::default()
        }
    }

    fn package(id: u64, name: &str, expanded: bool, links: Vec<u64>) -> TablePackage {
        TablePackage {
            id: PackageId(id),
            name: Arc::from(name),
            expanded,
            enabled: true,
            created: id as i64 * 100,
            links: links.into_iter().map(LinkId).collect(),
            ..TablePackage::default()
        }
    }

    fn snapshot(packages: Vec<TablePackage>, links: Vec<TableLink>) -> Arc<TableSnapshot> {
        let map = links.into_iter().map(|l| (l.id, l)).collect();
        Arc::new(TableSnapshot::new(1, packages, map))
    }

    fn small_snapshot() -> Arc<TableSnapshot> {
        snapshot(
            vec![
                package(1, "Beta Pack", true, vec![10, 11, 12]),
                package(2, "Alpha Pack", false, vec![20, 21]),
            ],
            vec![
                link(10, 1, "b.txt", "host-b.com", Some(100), 50),
                link(11, 1, "a.mkv", "host-a.com", Some(300), 100),
                link(12, 1, "c.zip", "host-a.com", Some(200), 0),
                link(20, 2, "d.mp4", "host-b.com", Some(400), 0),
                link(21, 2, "e.bin", "host-c.com", Some(500), 0),
            ],
        )
    }

    #[test]
    fn default_order_respects_expanded_packages() {
        let p = TableProjection::build(small_snapshot());
        assert_eq!(
            p.visible(),
            &[
                NodeId::Package(PackageId(1)),
                NodeId::Link(LinkId(10)),
                NodeId::Link(LinkId(11)),
                NodeId::Link(LinkId(12)),
                NodeId::Package(PackageId(2)),
            ]
        );
        assert_eq!(p.order().len(), 5);
    }

    #[test]
    fn sort_cycles_asc_desc_default() {
        let mut p = TableProjection::build(small_snapshot());
        let base_recomputes = p.recompute_count();
        p.click_sort(Column::Size);
        assert_eq!(
            p.sort(),
            SortState {
                column: Some(SortColumn::Size),
                direction: SortDirection::Asc
            }
        );
        // Package 1 total 600, package 2 total 900.
        assert_eq!(p.node_at(0), Some(NodeId::Package(PackageId(1))));
        assert_eq!(p.node_at(1), Some(NodeId::Link(LinkId(10))));
        assert_eq!(p.node_at(2), Some(NodeId::Link(LinkId(12))));
        assert_eq!(p.node_at(3), Some(NodeId::Link(LinkId(11))));
        assert_eq!(p.node_at(4), Some(NodeId::Package(PackageId(2))));
        assert_eq!(p.recompute_count(), base_recomputes + 1);
        p.click_sort(Column::Size);
        assert_eq!(p.sort().direction, SortDirection::Desc);
        assert_eq!(p.node_at(0), Some(NodeId::Package(PackageId(2))));
        p.click_sort(Column::Size);
        assert_eq!(p.sort().column, None);
        assert_eq!(
            p.visible(),
            &[
                NodeId::Package(PackageId(1)),
                NodeId::Link(LinkId(10)),
                NodeId::Link(LinkId(11)),
                NodeId::Link(LinkId(12)),
                NodeId::Package(PackageId(2)),
            ]
        );
        // No change when clicking an unsortable column or same sort.
        let before = p.recompute_count();
        p.click_sort(Column::Part);
        p.set_sort(SortState::default());
        assert_eq!(p.recompute_count(), before);
    }

    #[test]
    fn sort_by_name_priority_and_live_speed() {
        let snap = snapshot(
            vec![
                package(1, "b", true, vec![10, 11]),
                package(2, "a", true, vec![20]),
            ],
            vec![
                TableLink {
                    priority: Priority::High,
                    ..link(10, 1, "z", "h", Some(10), 0)
                },
                TableLink {
                    priority: Priority::Low,
                    ..link(11, 1, "a", "h", Some(10), 0)
                },
                link(20, 2, "m", "h", Some(10), 0),
            ],
        );
        let mut p = TableProjection::build(snap);
        p.set_sort(SortState {
            column: Some(SortColumn::Name),
            direction: SortDirection::Asc,
        });
        assert_eq!(p.node_at(0), Some(NodeId::Package(PackageId(2))));
        p.set_sort(SortState {
            column: Some(SortColumn::Priority),
            direction: SortDirection::Desc,
        });
        assert_eq!(p.node_at(0), Some(NodeId::Package(PackageId(1))));
        // Highest priority link first within package.
        assert_eq!(p.node_at(1), Some(NodeId::Link(LinkId(10))));
        // Live speed sort waits for explicit flush.
        p.set_sort(SortState {
            column: Some(SortColumn::Speed),
            direction: SortDirection::Desc,
        });
        let before = p.recompute_count();
        let visible_before = p.visible().to_vec();
        p.apply_row_delta(
            LinkId(11),
            RowPatch {
                speed_bps: Some(500),
                ..RowPatch::default()
            },
        );
        assert_eq!(
            p.visible(),
            visible_before.as_slice(),
            "visible unchanged before flush"
        );
        assert_eq!(p.recompute_count(), before);
        p.flush_live_sort();
        assert_eq!(p.recompute_count(), before + 1);
        assert_eq!(p.node_at(1), Some(NodeId::Link(LinkId(11))));
    }

    #[test]
    fn search_categories_and_invalid_regex_noop() {
        let mut p = TableProjection::build(small_snapshot());
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "mkv".into(),
        })
        .unwrap();
        // Package 1 stays visible because a child matches.
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(11))]
        );
        // Invalid regex leaves previous results unchanged.
        let before = p.visible().to_vec();
        let err = p.set_search(SearchQuery {
            category: SearchCategory::Hoster,
            mode: MatchMode::Regex,
            text: "(".into(),
        });
        assert!(err.is_err());
        assert_eq!(p.visible(), before.as_slice());
        assert_eq!(p.search().text, "mkv");

        p.set_search(SearchQuery {
            category: SearchCategory::Hoster,
            mode: MatchMode::Plain,
            text: "HOST-B".into(),
        })
        .unwrap();
        assert_eq!(
            p.visible(),
            &[
                NodeId::Package(PackageId(1)),
                NodeId::Link(LinkId(10)),
                NodeId::Package(PackageId(2)),
            ]
        );

        // Collapsed package containing a matching node keeps the package row.
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "mp4".into(),
        })
        .unwrap();
        assert_eq!(p.visible(), &[NodeId::Package(PackageId(2))]);

        p.set_search(SearchQuery::default()).unwrap();
        assert_eq!(p.visible_len(), 5);
    }

    #[test]
    fn quick_filter_hoster_extension_exception_status() {
        let mut s = small_snapshot();
        let map = Arc::make_mut(&mut s);
        if let Some(l) = map.links.get_mut(&LinkId(12)) {
            l.exception = Some(Arc::from("skip-ads"));
            l.skip_reason = Some(SkipReason::Manual);
        }
        if let Some(l) = map.links.get_mut(&LinkId(11)) {
            l.final_state = Some(FinalLinkState::Finished);
            l.running = true;
        }
        if let Some(l) = map.links.get_mut(&LinkId(12)) {
            l.final_state = Some(FinalLinkState::Failed);
        }
        // Force package 2 expanded so its links are visible.
        if let Some(p) = map.packages.get_mut(1) {
            p.expanded = true;
        }
        let mut p = TableProjection::build(s);
        p.set_quick_filter(QuickFilter {
            extension: Some("mkv".into()),
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(11))]
        );
        p.set_quick_filter(QuickFilter {
            exception: Some("skip-ads".into()),
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(12))]
        );
        p.set_quick_filter(QuickFilter {
            hoster: Some("host-b.com".into()),
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[
                NodeId::Package(PackageId(1)),
                NodeId::Link(LinkId(10)),
                NodeId::Package(PackageId(2)),
                NodeId::Link(LinkId(20)),
            ]
        );
        p.set_quick_filter(QuickFilter {
            status: StatusPreset::Running,
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(11))]
        );
        p.set_quick_filter(QuickFilter {
            status: StatusPreset::Failed,
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(12))]
        );
        p.set_quick_filter(QuickFilter {
            status: StatusPreset::Skipped,
            ..QuickFilter::default()
        });
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Link(LinkId(12))]
        );
    }

    #[test]
    fn expand_collapse_recomputes_only_on_change() {
        let mut p = TableProjection::build(small_snapshot());
        let count = p.recompute_count();
        p.set_expanded(PackageId(1), false);
        assert_eq!(p.recompute_count(), count + 1);
        assert_eq!(
            p.visible(),
            &[NodeId::Package(PackageId(1)), NodeId::Package(PackageId(2))]
        );
        p.set_expanded(PackageId(1), false);
        assert_eq!(p.recompute_count(), count + 1);
        p.toggle_expanded(PackageId(2));
        assert_eq!(
            p.visible(),
            &[
                NodeId::Package(PackageId(1)),
                NodeId::Package(PackageId(2)),
                NodeId::Link(LinkId(20)),
                NodeId::Link(LinkId(21)),
            ]
        );
    }

    #[test]
    fn selection_modes_and_keyboard_range() {
        let mut p = TableProjection::build(small_snapshot());
        p.select_click(NodeId::Link(LinkId(10)), SelectMode::Replace);
        assert_eq!(p.selection().len(), 1);
        assert_eq!(p.selection().lead(), Some(NodeId::Link(LinkId(10))));
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Toggle);
        assert_eq!(p.selection().len(), 2);
        // Range selection uses the last clicked node (Link 11) as anchor.
        p.select_click(NodeId::Link(LinkId(10)), SelectMode::Range);
        assert_eq!(p.selection().len(), 2);
        p.clear_selection();
        p.select_click(NodeId::Link(LinkId(10)), SelectMode::Replace);
        p.select_click(NodeId::Link(LinkId(12)), SelectMode::Range);
        assert_eq!(p.selection().len(), 3);
        assert!(p.selection().contains(NodeId::Link(LinkId(11))));
        p.select_all_visible();
        assert_eq!(p.selection().len(), 5);
        p.clear_selection();
        assert!(p.selection().is_empty());
        p.select_click(NodeId::Package(PackageId(1)), SelectMode::Replace);
        p.move_lead(2, true);
        assert_eq!(p.selection().lead(), Some(NodeId::Link(LinkId(11))));
        p.move_lead(100, false);
        assert_eq!(p.selection().lead(), Some(NodeId::Package(PackageId(2))));
        assert_eq!(p.selection().len(), 1);
    }

    #[test]
    fn search_snapshot_restores_unless_user_changed_selection() {
        let mut p = TableProjection::build(small_snapshot());
        p.set_viewport(0, 4.0, 5);
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Replace);
        let snap = p.state_snapshot();
        assert!(snap.selection.selected.contains(&NodeId::Link(LinkId(11))));

        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "a.mkv".into(),
        })
        .unwrap();
        assert!(p.has_search_snapshot());
        // Scroll while searching does not drop the snapshot.
        p.set_viewport(0, 40.0, 1);
        p.set_search(SearchQuery::default()).unwrap();
        assert!(!p.has_search_snapshot());
        assert!(p.selection().contains(NodeId::Link(LinkId(11))));
        let scroll = p.take_pending_scroll().expect("restore scroll target");
        // Lead row (index 2) stays at the same viewport height (row 2 -> first_row 0).
        assert_eq!(scroll.first_row, 0);
        assert_eq!(scroll.offset_px, 4.0);
        assert_eq!(p.index_of(NodeId::Link(LinkId(11))), Some(2));

        // Changing search text does not start or end a search.
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "a.mkv".into(),
        })
        .unwrap();
        let snapshot_ptr = p.has_search_snapshot();
        assert!(snapshot_ptr);
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "mkv".into(),
        })
        .unwrap();
        assert!(p.has_search_snapshot());

        // User selection during search drops the snapshot.
        p.select_click(NodeId::Package(PackageId(1)), SelectMode::Replace);
        let dropped = {
            p.set_search(SearchQuery::default()).unwrap();
            p.has_search_snapshot()
        };
        assert!(!dropped);
        assert!(p.selection().contains(NodeId::Package(PackageId(1))));
        assert!(!p.selection().contains(NodeId::Link(LinkId(11))));
    }

    #[test]
    fn search_restore_maps_collapsed_child_to_package() {
        let mut p = TableProjection::build(small_snapshot());
        p.set_viewport(0, 0.0, 5);
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Replace);
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "b.txt".into(),
        })
        .unwrap();
        // While searching, collapse package 1: matching child maps to package row.
        p.set_expanded(PackageId(1), false);
        p.set_search(SearchQuery::default()).unwrap();
        assert!(p.selection().contains(NodeId::Package(PackageId(1))));
        assert!(!p.selection().contains(NodeId::Link(LinkId(11))));
    }

    #[test]
    fn sort_indicator_tracks_active_column_and_direction() {
        let mut p = TableProjection::build(small_snapshot());
        assert_eq!(p.sort().indicator(Column::Size), None);
        p.click_sort(Column::Size);
        assert_eq!(p.sort().indicator(Column::Size), Some(SortDirection::Asc));
        assert_eq!(p.sort().indicator(Column::Hoster), None);
        p.click_sort(Column::Size);
        assert_eq!(p.sort().indicator(Column::Size), Some(SortDirection::Desc));
        p.click_sort(Column::Size);
        assert_eq!(p.sort().indicator(Column::Size), None);
        assert_eq!(p.sort().indicator(Column::Variant), None);
    }

    #[test]
    fn select_and_reveal_after_rebuild_and_collapsed_package() {
        let mut p = TableProjection::build(small_snapshot());
        p.set_viewport(0, 0.0, 5);
        p.select_and_reveal(NodeId::Link(LinkId(11)));
        assert_eq!(p.selection().lead(), Some(NodeId::Link(LinkId(11))));
        assert_eq!(p.selection().len(), 1);
        let scroll = p.take_pending_scroll().expect("reveal scroll target");
        assert_eq!(scroll.first_row, 2);
        assert_eq!(scroll.offset_px, 0.0);
        // Hidden child of a collapsed package reveals its package row without expanding.
        p.set_expanded(PackageId(2), false);
        p.select_and_reveal(NodeId::Link(LinkId(21)));
        assert!(!p.is_expanded(PackageId(2)));
        assert_eq!(p.selection().lead(), Some(NodeId::Package(PackageId(2))));
        let scroll = p.take_pending_scroll().expect("package reveal scroll");
        assert_eq!(scroll.first_row, 4);
        // Structural rebuild removing a selected node drops it and keeps survivors.
        let mut next = small_snapshot();
        let map = Arc::make_mut(&mut next);
        map.content_version = 2;
        map.links.remove(&LinkId(11));
        if let Some(pkg) = map.packages.first_mut() {
            pkg.links.retain(|id| *id != LinkId(11));
        }
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Replace);
        p.select_click(NodeId::Package(PackageId(1)), SelectMode::Toggle);
        p.apply_structural(next);
        assert!(p.selection().contains(NodeId::Package(PackageId(1))));
        assert!(!p.selection().contains(NodeId::Link(LinkId(11))));
    }

    #[test]
    fn quick_filter_keeps_search_snapshot_when_selection_survives() {
        let mut p = TableProjection::build(small_snapshot());
        p.set_viewport(0, 0.0, 5);
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Replace);
        p.set_search(SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "mkv".into(),
        })
        .unwrap();
        assert!(p.has_search_snapshot());
        p.set_quick_filter(QuickFilter {
            hoster: Some("host-a.com".into()),
            ..QuickFilter::default()
        });
        assert!(p.selection().contains(NodeId::Link(LinkId(11))));
        assert!(p.has_search_snapshot());
        p.set_search(SearchQuery::default()).unwrap();
        assert!(!p.has_search_snapshot());
    }

    #[test]
    fn quick_filter_switch_preserves_selection_and_lead_row() {
        let s = small_snapshot();
        let mut p = TableProjection::build(s);
        p.set_viewport(0, 0.0, 3);
        p.select_click(NodeId::Link(LinkId(11)), SelectMode::Replace);
        let lead_row = p.viewport_row_of(NodeId::Link(LinkId(11))).unwrap();
        assert_eq!(lead_row, 2);
        p.set_quick_filter(QuickFilter {
            hoster: Some("host-a.com".into()),
            ..QuickFilter::default()
        });
        assert!(p.selection().contains(NodeId::Link(LinkId(11))));
        assert_eq!(p.selection().lead(), Some(NodeId::Link(LinkId(11))));
        let scroll = p.take_pending_scroll().unwrap();
        // Lead stays at the same viewport height: index 1 -> first_row 0.
        assert_eq!(scroll.first_row, 0);
        assert_eq!(p.index_of(NodeId::Link(LinkId(11))), Some(1));
    }

    #[test]
    fn table_link_carries_chunks_from_download_snapshot() {
        let mut state = AppState::empty();
        state
            .packages
            .push(DownloadPackage::new(PackageId(1), "Pack", "", 0, 0));
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            "https://h/file.bin",
            rd_core::PluginId::parse("hoster:directhttp").expect("plugin id"),
            0,
        );
        link.name = "file.bin".into();
        link.hoster = "h".into();
        link.chunks = 8;
        link.enabled = true;
        state.links.insert(LinkId(1), link);
        let snap = TableSnapshot::from_downloads(&state);
        assert_eq!(snap.links.get(&LinkId(1)).unwrap().chunks, 8);
    }

    #[test]
    fn apply_row_delta_patches_without_rebuild() {
        let mut p = TableProjection::build(small_snapshot());
        let visible_before = p.visible().to_vec();
        let recomputes = p.recompute_count();
        p.apply_row_delta(
            LinkId(11),
            RowPatch {
                loaded: Some(250),
                speed_bps: Some(1024),
                eta_secs: Some(Some(5)),
                ..RowPatch::default()
            },
        );
        assert_eq!(p.recompute_count(), recomputes);
        assert_eq!(p.visible(), visible_before.as_slice());
        assert_eq!(p.effective_loaded(LinkId(11)), 250);
        assert_eq!(p.effective_speed(LinkId(11)), 1024);
        assert_eq!(p.effective_eta(LinkId(11)), Some(5));
        // Package aggregate reflects live values.
        let agg = p.aggregate(PackageId(1));
        assert_eq!(agg.loaded, 300);
        assert_eq!(agg.speed_bps, 1024);
        assert_eq!(agg.eta_secs, Some(5));
    }

    #[test]
    fn structural_apply_recomputes_only_on_new_version() {
        let mut p = TableProjection::build(small_snapshot());
        let count = p.recompute_count();
        let same = Arc::new(TableSnapshot::new(1, Vec::new(), HashMap::new()));
        p.apply_structural(same);
        assert_eq!(p.recompute_count(), count);
        assert_eq!(p.visible_len(), 5);

        let mut next = small_snapshot();
        let map = Arc::make_mut(&mut next);
        map.content_version = 2;
        map.links.remove(&LinkId(10));
        if let Some(pkg) = map.packages.first_mut() {
            pkg.links.retain(|id| *id != LinkId(10));
        }
        p.apply_structural(next);
        assert_eq!(p.recompute_count(), count + 1);
        assert!(!p.visible().contains(&NodeId::Link(LinkId(10))));
    }

    #[test]
    fn visible_window_is_bounded_with_overscan() {
        let window = compute_visible_window(100_000, 1_000_000.0, 20.0, 600.0, 5);
        // First row 50_000, 30 visible rows + 5 overscan each side.
        assert_eq!(window.start, 49_995);
        assert_eq!(window.end, 50_035);
        assert!(window.len() <= 45);
        let top = compute_visible_window(10, 0.0, 20.0, 600.0, 5);
        assert_eq!(top, 0..10);
        let empty = compute_visible_window(0, 0.0, 20.0, 600.0, 5);
        assert_eq!(empty, 0..0);
        let past_end = compute_visible_window(5, 100_000.0, 20.0, 600.0, 5);
        assert_eq!(past_end, 5..5);
    }

    #[test]
    fn coalescer_merges_rows_at_four_hz_and_publishes_structural_immediately() {
        let mut c = Coalescer::new(250);
        assert_eq!(c.interval_ms(), 250);
        let mut short = Coalescer::new(5);
        assert_eq!(short.interval_ms(), 250);
        let _ = &mut short;

        c.push_row(
            LinkId(1),
            RowPatch {
                loaded: Some(10),
                ..RowPatch::default()
            },
            0,
        );
        c.push_row(
            LinkId(1),
            RowPatch {
                loaded: Some(20),
                speed_bps: Some(5),
                ..RowPatch::default()
            },
            100,
        );
        c.push_row(
            LinkId(2),
            RowPatch {
                loaded: Some(1),
                ..RowPatch::default()
            },
            120,
        );
        c.push_structural(StructuralOp::AddLink(LinkId(3), PackageId(1)));
        // Structural is immediate, independent of row deadline.
        let structural = c.take_structural().expect("immediate structural");
        assert_eq!(structural.structural.len(), 1);
        assert!(structural.rows.is_empty());
        assert!(c.take_structural().is_none());

        assert!(c.flush_rows(249, false).is_none());
        let batch = c.flush_rows(250, false).expect("due at 250ms");
        assert_eq!(batch.rows.len(), 2);
        let row1 = batch
            .rows
            .iter()
            .find(|(id, _)| *id == LinkId(1))
            .unwrap()
            .1
            .clone();
        assert_eq!(row1.loaded, Some(20));
        assert_eq!(row1.speed_bps, Some(5));
        assert_eq!(c.last_publish_ms(), Some(250));

        c.push_row(
            LinkId(1),
            RowPatch {
                loaded: Some(30),
                ..RowPatch::default()
            },
            251,
        );
        assert_eq!(c.next_deadline_ms(), Some(501));
        assert!(c.flush_rows(500, false).is_none());
        assert!(c.flush_rows(501, false).is_some());
        // Forced flush releases pending rows immediately.
        c.push_row(
            LinkId(1),
            RowPatch {
                loaded: Some(40),
                ..RowPatch::default()
            },
            600,
        );
        assert!(c.flush_rows(600, true).is_some());
    }

    #[test]
    fn coalescer_uses_fixed_clock_semantics() {
        use rd_core::FixedClock;
        use std::time::Duration;
        let clock = FixedClock::shared(1_000);
        let mut c = Coalescer::new(250);
        c.push_row(
            LinkId(1),
            RowPatch {
                loaded: Some(1),
                ..RowPatch::default()
            },
            clock.elapsed_ms() as i64,
        );
        clock.advance(Duration::from_millis(249));
        assert!(c.flush_rows(clock.elapsed_ms() as i64, false).is_none());
        clock.advance(Duration::from_millis(1));
        assert!(c.flush_rows(clock.elapsed_ms() as i64, false).is_some());
    }

    #[test]
    fn hundred_thousand_rows_sort_filter_and_window() {
        let packages_count = 2_000u64;
        let per_package = 50u64;
        let mut packages = Vec::with_capacity(packages_count as usize);
        let mut links = HashMap::with_capacity((packages_count * per_package) as usize);
        let mut id = 1u64;
        for p in 0..packages_count {
            let mut child_ids = Vec::with_capacity(per_package as usize);
            for i in 0..per_package {
                let lid = id;
                id += 1;
                let name = format!("file-{p:04}-{i:02}.bin");
                let hoster = format!("host-{}", lid % 7);
                links.insert(
                    LinkId(lid),
                    TableLink {
                        id: LinkId(lid),
                        package_id: PackageId(p + 1),
                        name: Arc::from(name.as_str()),
                        url: Arc::from(format!("https://{hoster}/{name}").as_str()),
                        hoster: Arc::from(hoster.as_str()),
                        size: Some((lid as i64 * 37) % 1_000_000),
                        bytes_loaded: 0,
                        enabled: true,
                        file_type: Arc::from("bin"),
                        ..TableLink::default()
                    },
                );
                child_ids.push(LinkId(lid));
            }
            packages.push(TablePackage {
                id: PackageId(p + 1),
                name: Arc::from(format!("package-{p:04}").as_str()),
                expanded: true,
                enabled: true,
                created: p as i64,
                links: child_ids,
                ..TablePackage::default()
            });
        }
        let snap = Arc::new(TableSnapshot::new(1, packages, links));
        let mut projection = TableProjection::build(snap);
        let built = projection.recompute_count();
        let start = Instant::now();
        projection.set_sort(SortState {
            column: Some(SortColumn::Size),
            direction: SortDirection::Desc,
        });
        projection
            .set_search(SearchQuery {
                category: SearchCategory::Filename,
                mode: MatchMode::Plain,
                text: "file-0123-".into(),
            })
            .unwrap();
        let elapsed = start.elapsed();
        eprintln!(
            "100k sort+filter debug={} elapsed={:?}",
            cfg!(debug_assertions),
            elapsed
        );
        assert_eq!(built, 1);
        // 50 matching links in package 123 plus its package row.
        assert_eq!(projection.visible_len(), 51);
        assert_eq!(projection.visible()[0], NodeId::Package(PackageId(124)));
        assert!(projection.visible()[1..]
            .iter()
            .all(|n| matches!(n, NodeId::Link(_))));
        // Verify descending sizes for the matching links.
        let mut prev = i64::MAX;
        for node in &projection.visible()[1..] {
            if let NodeId::Link(lid) = node {
                let size = projection.effective_size(*lid).unwrap();
                assert!(size <= prev, "sizes must be descending");
                prev = size;
            }
        }
        let window = projection.visible_window(0.0, 24.0, 600.0, 5);
        assert_eq!(window.start, 0);
        assert!(window.len() <= 25 + 5 + 1);
        assert_eq!(
            projection.index_of(NodeId::Package(PackageId(124))),
            Some(0)
        );
        if cfg!(debug_assertions) {
            assert!(
                elapsed.as_secs_f64() < 5.0,
                "debug build bound: {elapsed:?}"
            );
        } else {
            assert!(
                elapsed.as_millis() <= 150,
                "release sort+filter over 100k rows exceeded 150 ms: {elapsed:?}"
            );
        }
    }
}
