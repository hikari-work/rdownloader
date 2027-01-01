//! UI to host bridge: commands, backend trait, update coalescing and the
//! in-memory test double (doc 03 §6.1, doc 16 §9).

use std::sync::{Arc, Mutex};

use rd_core::{CaptchaAnswer, CaptchaId, IfFileExistsAction, LinkId, Priority, ServiceError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;

use crate::state::AppState;
use crate::table::{Coalescer, DeltaBatch, NodeId, RowPatch, StructuralOp, TableProjection};

/// Request built by the Add Links dialog and sent as one linkgrabber job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddLinksRequest {
    /// Raw multiline input.
    pub text: String,
    /// Destination folder.
    pub destination: String,
    /// Optional package name.
    pub package_name: Option<String>,
    /// Optional archive password.
    pub archive_password: Option<String>,
    /// Optional download password.
    pub download_password: Option<String>,
    /// Link priority.
    pub priority: Priority,
    /// Optional comment.
    pub comment: Option<String>,
    /// Extract archives after download.
    pub extract: bool,
    /// Deep link analysis toggle.
    pub deep_analyse: bool,
    /// Overwrite Packagizer results.
    pub overwrite_packagizer: bool,
}

/// Direct connection mode for MyJD.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectConnectMode {
    /// No direct connection.
    #[default]
    None,
    /// LAN only.
    Lan,
    /// Manual LAN/WAN port mapping.
    LanWanManual,
    /// LAN/WAN with UPnP.
    LanWanUpnp,
}

impl DirectConnectMode {
    /// All modes in legacy order.
    pub const ALL: [DirectConnectMode; 4] =
        [Self::None, Self::Lan, Self::LanWanManual, Self::LanWanUpnp];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lan => "lan",
            Self::LanWanManual => "lan_wan_manual",
            Self::LanWanUpnp => "lan_wan_upnp",
        }
    }

    /// `rd-i18n` key for the label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::None => "myjd.direct.none",
            Self::Lan => "myjd.direct.lan",
            Self::LanWanManual => "myjd.direct.lan_wan_manual",
            Self::LanWanUpnp => "myjd.direct.lan_wan_upnp",
        }
    }
}

/// Payload of a MyJD connect request.
#[derive(Clone, PartialEq, Eq)]
pub struct MyJdConnectRequest {
    /// Account email.
    pub email: String,
    /// Account password; never logged or rendered in clear.
    pub password: String,
    /// Device name.
    pub device_name: String,
    /// Connect automatically on startup.
    pub auto_connect: bool,
    /// Direct connect mode.
    pub direct_connect_mode: DirectConnectMode,
    /// Manual local port.
    pub local_port: u16,
    /// Manual remote port.
    pub remote_port: u16,
}

impl std::fmt::Debug for MyJdConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyJdConnectRequest")
            .field("email", &self.email)
            .field("password", &"[redacted]")
            .field("device_name", &self.device_name)
            .field("auto_connect", &self.auto_connect)
            .field("direct_connect_mode", &self.direct_connect_mode)
            .field("local_port", &self.local_port)
            .field("remote_port", &self.remote_port)
            .finish()
    }
}

/// Manual captcha dialog actions (doc 16 §5).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaAction {
    /// Submit the entered answer; the dialog default action.
    Submit,
    /// Skip this single link.
    SkipSingle,
    /// Block the hoster.
    BlockHoster,
    /// Block the package.
    BlockPackage,
    /// Block all captchas of this type.
    BlockAll,
    /// Stop all downloads.
    StopDownloads,
    /// Abort the dialog.
    Abort,
}

impl CaptchaAction {
    /// All actions in button order.
    pub const ALL: [CaptchaAction; 7] = [
        Self::Submit,
        Self::SkipSingle,
        Self::BlockHoster,
        Self::BlockPackage,
        Self::BlockAll,
        Self::StopDownloads,
        Self::Abort,
    ];

    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Submit => "action.submit",
            Self::SkipSingle => "action.skip_single",
            Self::BlockHoster => "action.block_hoster",
            Self::BlockPackage => "action.block_package",
            Self::BlockAll => "action.block_all",
            Self::StopDownloads => "action.stop_downloads",
            Self::Abort => "action.abort",
        }
    }
}

/// Linkgrabber cleanup variants.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    /// Cleanup all removable links.
    All,
    /// Remove disabled links.
    Disabled,
    /// Remove duplicate links.
    Dupes,
    /// Remove offline links.
    Offline,
    /// Remove incomplete archives.
    IncompleteArchives,
}

/// Row move direction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveDelta {
    /// One row up.
    Up,
    /// One row down.
    Down,
    /// To the top of the list/package.
    Top,
    /// To the bottom of the list/package.
    Bottom,
}

/// Every mutation the UI may request from the host.
#[derive(Clone, Debug, PartialEq)]
pub enum UiCommand {
    /// Submit an Add Links job.
    AddLinks(AddLinksRequest),
    /// Import a container file or URL.
    AddContainer {
        /// Container path or URL.
        input: String,
        /// Optional container password.
        password: Option<String>,
    },
    /// Paste plain text as a link job.
    PasteLinks {
        /// Clipboard text.
        text: String,
        /// Deep decrypt toggle (Ctrl+Shift+V).
        deep_decrypt: bool,
    },
    /// Start the download engine.
    StartDownloads,
    /// Pause the download engine.
    PauseDownloads,
    /// Stop downloads (abort active tasks).
    StopDownloads,
    /// Set the stop mark on nodes.
    SetStopMark(Vec<NodeId>),
    /// Force download selected nodes.
    ForceDownload(Vec<NodeId>),
    /// Delete nodes, optionally deleting files or final-selection paths.
    DeleteSelection {
        /// Selected nodes.
        nodes: Vec<NodeId>,
        /// Also delete downloaded files.
        delete_files: bool,
        /// Remove paths even when not in the list.
        final_selection: bool,
    },
    /// Inline rename commit.
    Rename {
        /// Renamed node.
        node: NodeId,
        /// Validated new name.
        name: String,
    },
    /// Set priority on nodes.
    SetPriority {
        /// Target nodes.
        nodes: Vec<NodeId>,
        /// New priority.
        priority: Priority,
    },
    /// Enable or disable nodes.
    SetEnabled {
        /// Target nodes.
        nodes: Vec<NodeId>,
        /// New enabled flag.
        enabled: bool,
    },
    /// Set comment on nodes.
    SetComment {
        /// Target nodes.
        nodes: Vec<NodeId>,
        /// New comment; `None` clears it.
        comment: Option<String>,
    },
    /// Set the download chunk count on nodes.
    SetChunks {
        /// Target nodes.
        nodes: Vec<NodeId>,
        /// Chunks per file.
        chunks: u8,
    },
    /// Set download folder on nodes.
    SetDownloadFolder {
        /// Target nodes.
        nodes: Vec<NodeId>,
        /// New folder.
        folder: String,
    },
    /// Move rows relative to the current order.
    MoveRows {
        /// Moved nodes.
        nodes: Vec<NodeId>,
        /// Move direction.
        delta: MoveDelta,
    },
    /// Confirm crawled links into the download list; `None` confirms all.
    ConfirmLinks(Option<Vec<NodeId>>),
    /// Cleanup linkgrabber entries.
    CleanupLinkgrabber(CleanupMode),
    /// Clear all linkgrabber entries.
    ClearLinkgrabber,
    /// Toggle auto-confirm.
    SetAutoConfirm(bool),
    /// Toggle auto-start.
    SetAutoStart(bool),
    /// Toggle link filter.
    SetLinkFilter(bool),
    /// Write one config value.
    SetConfig {
        /// Config namespace (e.g. `general`).
        namespace: String,
        /// Config key.
        key: String,
        /// Validated JSON value.
        value: Value,
    },
    /// Reset one config value to its default.
    ResetConfig {
        /// Config namespace.
        namespace: String,
        /// Config key.
        key: String,
    },
    /// Submit an answer for a captcha challenge.
    CaptchaAnswer {
        /// Challenge id.
        id: CaptchaId,
        /// Answer payload.
        answer: CaptchaAnswer,
    },
    /// Apply a non-submit captcha action.
    CaptchaAction {
        /// Challenge id.
        id: CaptchaId,
        /// Chosen action.
        action: CaptchaAction,
    },
    /// Answer the file-exists prompt.
    ResolveFileExists {
        /// Selected file-exists policy.
        choice: IfFileExistsAction,
        /// Apply to all files in this job.
        apply_to_all: bool,
    },
    /// Connect MyJD.
    MyJdConnect(MyJdConnectRequest),
    /// Disconnect MyJD.
    MyJdDisconnect,
    /// Trigger a reconnect attempt.
    Reconnect,
    /// Open a folder in the OS file manager.
    OpenDownloadFolder(String),
    /// Trigger an update check (P2; hidden when unavailable).
    CheckForUpdates,
    /// Request a fresh full snapshot from the host.
    RequestSnapshot,
}

/// Host adapter implemented by `rd-host` in wave 5 (and by tests now).
pub trait AppBackend: Send + Sync {
    /// Current immutable snapshot.
    fn snapshot(&self) -> Arc<AppState>;
    /// Send a mutation to the owning service task.
    fn send(&self, command: UiCommand) -> Result<(), ServiceError>;
    /// Subscribe to new snapshots published by the host.
    fn subscribe(&self) -> watch::Receiver<Arc<AppState>>;
}

/// Runtime-side pending batch merging row deltas at <= 4 Hz while keeping
/// structural ops immediate (doc 03 §6.1, doc 19 §4.1).
#[derive(Debug)]
pub struct PendingBatch {
    coalescer: Coalescer,
}

impl PendingBatch {
    /// Creates an empty batch for snapshot `epoch`.
    pub fn new(epoch: u64) -> Self {
        let mut coalescer = Coalescer::new(crate::table::DELTA_MIN_INTERVAL_MS);
        coalescer.set_epoch(epoch);
        Self { coalescer }
    }

    /// Updates the snapshot epoch carried by emitted batches.
    pub fn set_epoch(&mut self, epoch: u64) {
        self.coalescer.set_epoch(epoch);
    }

    /// Queues a structural op for immediate publication.
    pub fn push_structural(&mut self, op: StructuralOp) {
        self.coalescer.push_structural(op);
    }

    /// Queues a row delta merged by link id.
    pub fn push_row_delta(&mut self, id: LinkId, patch: RowPatch, now_ms: i64) {
        self.coalescer.push_row(id, patch, now_ms);
    }

    /// Takes pending structural ops immediately.
    pub fn take_structural(&mut self) -> Option<DeltaBatch> {
        self.coalescer.take_structural()
    }

    /// Takes the merged row batch when due.
    pub fn take_rows(&mut self, now_ms: i64) -> Option<DeltaBatch> {
        self.coalescer.flush_rows(now_ms, false)
    }

    /// Forced row flush (tab hide, shutdown).
    pub fn flush_rows(&mut self, now_ms: i64) -> Option<DeltaBatch> {
        self.coalescer.flush_rows(now_ms, true)
    }

    /// Deadline of the pending row batch.
    pub fn next_deadline_ms(&self) -> Option<i64> {
        self.coalescer.next_deadline_ms()
    }

    /// True when structural ops or row patches are pending.
    pub fn has_pending(&self) -> bool {
        self.coalescer.has_pending_structural() || self.coalescer.has_pending_rows()
    }

    /// Current snapshot epoch.
    pub fn epoch(&self) -> u64 {
        self.coalescer.epoch()
    }
}

/// Runtime-side adapter around an [`AppBackend`].
pub struct UiBridge {
    backend: Arc<dyn AppBackend>,
    receiver: watch::Receiver<Arc<AppState>>,
    last: Arc<AppState>,
    batch: PendingBatch,
}

impl UiBridge {
    /// Creates a bridge and subscribes to backend snapshots.
    pub fn new(backend: Arc<dyn AppBackend>) -> Self {
        let last = backend.snapshot();
        let receiver = backend.subscribe();
        let batch = PendingBatch::new(last.revision);
        Self {
            backend,
            receiver,
            last,
            batch,
        }
    }

    /// Backend handle.
    pub fn backend(&self) -> &Arc<dyn AppBackend> {
        &self.backend
    }

    /// Latest applied snapshot.
    pub fn snapshot(&self) -> Arc<AppState> {
        self.last.clone()
    }

    /// Sends a command without blocking the UI thread semantics (backend decides).
    pub fn send(&self, command: UiCommand) -> Result<(), ServiceError> {
        self.backend.send(command)
    }

    /// Fresh subscription to snapshots.
    pub fn subscribe(&self) -> watch::Receiver<Arc<AppState>> {
        self.backend.subscribe()
    }

    /// Queues a structural op for immediate delivery.
    pub fn push_structural(&mut self, op: StructuralOp) {
        self.batch.push_structural(op);
    }

    /// Queues a row delta for <= 4 Hz delivery.
    pub fn push_row_delta(&mut self, id: LinkId, patch: RowPatch, now_ms: i64) {
        self.batch.push_row_delta(id, patch, now_ms);
    }

    /// Pending structural batch, if any.
    pub fn take_structural(&mut self) -> Option<DeltaBatch> {
        self.batch.take_structural()
    }

    /// Pending coalesced row batch when due.
    pub fn take_rows(&mut self, now_ms: i64) -> Option<DeltaBatch> {
        self.batch.take_rows(now_ms)
    }

    /// Forced row flush.
    pub fn flush_rows(&mut self, now_ms: i64) -> Option<DeltaBatch> {
        self.batch.flush_rows(now_ms)
    }

    /// Deadline when the next row batch becomes due.
    pub fn next_deadline_ms(&self) -> Option<i64> {
        self.batch.next_deadline_ms()
    }

    /// Picks up a newer backend snapshot, if one was published.
    pub fn sync_snapshot(&mut self) -> Option<Arc<AppState>> {
        if self.receiver.has_changed().unwrap_or(false) {
            let next = self.receiver.borrow_and_update().clone();
            self.last = next.clone();
            self.batch.set_epoch(next.revision);
            Some(next)
        } else {
            None
        }
    }

    /// Applies the row patches of `batch` to `projection` without rebuilding it.
    pub fn apply_row_patch(projection: &mut TableProjection, batch: &DeltaBatch) {
        for (id, patch) in &batch.rows {
            projection.apply_row_delta(*id, patch.clone());
        }
    }
}

/// In-memory backend test double with a watch snapshot channel.
pub struct InMemoryBackend {
    state: Mutex<Arc<AppState>>,
    tx: watch::Sender<Arc<AppState>>,
    sent: Mutex<Vec<UiCommand>>,
}

impl InMemoryBackend {
    /// Creates a backend seeded with `state`.
    pub fn new(state: AppState) -> Self {
        let state = Arc::new(state);
        let (tx, _rx) = watch::channel(state.clone());
        Self {
            state: Mutex::new(state),
            tx,
            sent: Mutex::new(Vec::new()),
        }
    }

    /// Commands received via [`AppBackend::send`] in arrival order.
    pub fn sent_commands(&self) -> Vec<UiCommand> {
        self.sent.lock().expect("sent lock").clone()
    }

    /// Replaces the snapshot and notifies subscribers.
    pub fn set_state(&self, state: AppState) {
        let arc = Arc::new(state);
        *self.state.lock().expect("state lock") = arc.clone();
        let _ = self.tx.send(arc);
    }

    /// Mutates the snapshot in place and notifies subscribers.
    pub fn update_state(&self, update: impl FnOnce(&mut AppState)) {
        let next = {
            let mut guard = self.state.lock().expect("state lock");
            let mut copy = (**guard).clone();
            update(&mut copy);
            copy.revision = copy.revision.saturating_add(1);
            let arc = Arc::new(copy);
            *guard = arc.clone();
            arc
        };
        let _ = self.tx.send(next);
    }

    /// Fixture snapshot used only by unit tests.
    #[cfg(test)]
    pub fn fixture() -> Self {
        Self::new(fixture_state())
    }
}

impl AppBackend for InMemoryBackend {
    fn snapshot(&self) -> Arc<AppState> {
        self.state.lock().expect("state lock").clone()
    }

    fn send(&self, command: UiCommand) -> Result<(), ServiceError> {
        self.sent.lock().expect("sent lock").push(command);
        Ok(())
    }

    fn subscribe(&self) -> watch::Receiver<Arc<AppState>> {
        self.tx.subscribe()
    }
}

/// Test fixture state shared by bridge and view-model tests.
#[cfg(test)]
pub(crate) fn fixture_state() -> AppState {
    use rd_core::{
        AccountInfo, Availability, CaptchaChallenge, CaptchaKind, CrawledLink, CrawledPackage,
        CrawledPackageKind, DownloadLink, DownloadPackage, LinkStatus, PackageId, PluginId,
    };
    use std::collections::BTreeMap;

    let now = 1_700_000_000_000i64;
    let mut state = AppState::empty();
    state.revision = 1;
    state.trash_available = true;

    let pkg1 = DownloadPackage::new(PackageId(1), "Holiday Pack", "/downloads", 0, now);
    let pkg2 = DownloadPackage::new(PackageId(2), "Music", "/downloads", 1, now + 10);
    let mut l1 = DownloadLink::new(
        LinkId(10),
        PackageId(1),
        "https://host-a.example/video.mkv",
        PluginId::parse("hoster:directhttp").unwrap(),
        now,
    );
    l1.size = Some(1_000);
    l1.bytes_loaded = 400;
    l1.hoster = "host-a.example".into();
    let mut l2 = DownloadLink::new(
        LinkId(11),
        PackageId(1),
        "https://host-b.example/notes.pdf",
        PluginId::parse("hoster:directhttp").unwrap(),
        now + 1,
    );
    l2.size = Some(500);
    l2.status = LinkStatus::ERROR_CAPTCHA;
    l2.hoster = "host-b.example".into();
    let mut l3 = DownloadLink::new(
        LinkId(12),
        PackageId(1),
        "https://host-a.example/archive.zip",
        PluginId::parse("hoster:directhttp").unwrap(),
        now + 2,
    );
    l3.size = Some(2_000);
    l3.final_state = Some(rd_core::FinalLinkState::Finished);
    l3.status = LinkStatus::FINISHED;
    l3.finished_at = Some(now + 15);
    l3.hoster = "host-a.example".into();
    let mut l4 = DownloadLink::new(
        LinkId(20),
        PackageId(2),
        "https://host-b.example/song.mp3",
        PluginId::parse("hoster:directhttp").unwrap(),
        now + 3,
    );
    l4.size = Some(3_000);
    l4.bytes_loaded = 1_500;
    l4.hoster = "host-b.example".into();
    state.packages = vec![pkg1, pkg2];
    for link in [l1, l2, l3, l4] {
        state.links.insert(link.id, link);
    }

    let lg_pkg = CrawledPackage::new(
        PackageId(100),
        "Crawled Pack",
        CrawledPackageKind::Normal,
        0,
        now,
    );
    let mut cl1 = CrawledLink::new(
        LinkId(300),
        "https://host-a.example/movie.mp4",
        PluginId::parse("hoster:directhttp").unwrap(),
        now,
    );
    cl1.package_id = Some(PackageId(100));
    cl1.size = Some(4_000);
    cl1.availability = Availability::Online;
    let mut cl2 = CrawledLink::new(
        LinkId(301),
        "https://host-b.example/notes.pdf",
        PluginId::parse("hoster:directhttp").unwrap(),
        now + 1,
    );
    cl2.package_id = Some(PackageId(100));
    cl2.availability = Availability::Unchecked;
    cl2.properties
        .insert("exception".into(), serde_json::json!("skip-ads"));
    state.linkgrabber.packages = vec![lg_pkg];
    state.linkgrabber.links.insert(cl1.id, cl1);
    state.linkgrabber.links.insert(cl2.id, cl2);

    let mut captcha = CaptchaChallenge::new(
        rd_core::CaptchaId(7),
        "host-b.example",
        CaptchaKind::Image,
        600_000,
    );
    captcha.site_url = Some("https://host-b.example/notes.pdf".into());
    state.captcha = vec![captcha];

    state.accounts = vec![AccountInfo {
        hoster: "host-a.example".into(),
        valid: true,
        ..AccountInfo::default()
    }];

    let mut config = BTreeMap::new();
    config.insert("general.MaxSimultaneDownloads".into(), serde_json::json!(3));
    config.insert("general.MaxChunksPerFile".into(), serde_json::json!(1));
    config.insert(
        "general.DefaultDownloadFolder".into(),
        serde_json::json!("/downloads"),
    );
    state.config = config;
    state.status.engine = crate::state::EngineState::Running;
    state.status.speed_bps = 2048;
    state.status.auto_confirm = Some(crate::state::AutoConfirmStatus {
        remaining_ms: 5_000,
        label: Some("Crawled Pack".into()),
    });
    state.status.skipped_links = 2;
    state.myjd.state = crate::state::MyJdState::Disconnected;
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::PackageId;

    #[test]
    fn pending_batch_coalesces_rows_and_publishes_structural_immediately() {
        let mut batch = PendingBatch::new(7);
        batch.push_structural(StructuralOp::AddPackage(PackageId(9)));
        batch.push_row_delta(
            LinkId(1),
            RowPatch {
                loaded: Some(10),
                ..RowPatch::default()
            },
            1_000,
        );
        batch.push_row_delta(
            LinkId(1),
            RowPatch {
                loaded: Some(20),
                speed_bps: Some(100),
                ..RowPatch::default()
            },
            1_100,
        );
        let structural = batch.take_structural().expect("structural immediate");
        assert_eq!(structural.epoch, 7);
        assert_eq!(
            structural.structural,
            vec![StructuralOp::AddPackage(PackageId(9))]
        );
        assert!(structural.rows.is_empty());
        assert!(batch.next_deadline_ms().is_some());
        assert!(batch.take_rows(1_249).is_none());
        let rows = batch.take_rows(1_250).expect("rows due at 250ms");
        assert_eq!(rows.rows.len(), 1);
        assert_eq!(rows.rows[0].1.loaded, Some(20));
        assert_eq!(rows.rows[0].1.speed_bps, Some(100));
        assert_eq!(rows.epoch, 7);
        assert!(!batch.has_pending());
        // Forced flush drains pending rows without waiting for the deadline.
        batch.push_row_delta(
            LinkId(2),
            RowPatch {
                loaded: Some(1),
                ..RowPatch::default()
            },
            2_000,
        );
        assert!(batch.flush_rows(2_000).is_some());
    }

    #[test]
    fn bridge_forwards_commands_and_syncs_snapshot() {
        let backend = Arc::new(InMemoryBackend::fixture());
        let mut bridge = UiBridge::new(backend.clone());
        assert_eq!(bridge.snapshot().revision, 1);
        bridge.send(UiCommand::StartDownloads).unwrap();
        assert_eq!(backend.sent_commands(), vec![UiCommand::StartDownloads]);
        assert!(bridge.sync_snapshot().is_none());
        backend.update_state(|state| {
            state.status.engine = crate::state::EngineState::Paused;
        });
        let next = bridge.sync_snapshot().expect("new snapshot");
        assert_eq!(next.revision, 2);
        assert_eq!(next.status.engine, crate::state::EngineState::Paused);
        assert!(bridge.sync_snapshot().is_none());
    }

    #[test]
    fn bridge_applies_row_patch_to_projection() {
        let backend = Arc::new(InMemoryBackend::fixture());
        let mut bridge = UiBridge::new(backend.clone());
        let mut projection = TableProjection::build(Arc::new(
            crate::table::TableSnapshot::from_downloads(&backend.snapshot()),
        ));
        bridge.push_row_delta(
            LinkId(10),
            RowPatch {
                loaded: Some(777),
                ..RowPatch::default()
            },
            0,
        );
        let batch = bridge.take_rows(250).expect("due");
        UiBridge::apply_row_patch(&mut projection, &batch);
        assert_eq!(projection.effective_loaded(LinkId(10)), 777);
    }

    #[test]
    fn fixture_backend_publishes_fixture_snapshot() {
        let backend = InMemoryBackend::fixture();
        let snap = backend.snapshot();
        assert_eq!(snap.packages.len(), 2);
        assert_eq!(snap.links.len(), 4);
        assert_eq!(snap.linkgrabber.len(), 2);
        assert_eq!(snap.captcha.len(), 1);
    }
}
