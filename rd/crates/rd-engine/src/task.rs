//! Single-link download pipeline: plugin resolve, `.part` resume sidecar, byte-range
//! chunking, speed limiter, checksum verification and atomic rename
//! (docs/rust-gpui/06-download-engine.md §5, §6, §9).

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures::StreamExt;
use rd_core::domain::{hls_output_filename, url_file_name};
use rd_core::{
    topics, CandidateResult, Clock, DownloadLink, EventBus, FinalLinkState, HashInfo, HashKind,
    IfFileExistsAction, LinkId, LinkStatus, LinkStatusInfo, PackageId, SharedClock, SkipReason,
};
use rd_http::{BrowserProfile, HttpClient, HttpError, Method, RequestSpec, Response, ResponseBody};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, HostPlugin, PluginContext, PluginError, PluginErrorKind,
};
use rd_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::candidate::{
    classify_final_state, classify_http_error, classify_result, status_for_result, HASH_RETRY_WAIT,
    NETWORK_ISSUES_WAIT,
};
use crate::checksum::{ChecksumError, ChecksumOutcome, Checksummer};
use crate::limiter::SpeedLimiter;
use crate::ranges::RangeSet;

/// Default write buffer cap (`MaxBufferSize` 500 KB).
pub const DEFAULT_BUFFER_BYTES: usize = 500 * 1024;
/// Default `ForcedFreeSpaceOnDisk` 128 MiB.
pub const DEFAULT_FORCED_FREE_SPACE: u64 = 128 * 1024 * 1024;
/// Resume sidecar schema version.
pub const RESUME_SCHEMA_VERSION: u32 = 1;
/// Resume save interval (doc 06 §6.2: at least every 2 s).
pub const DEFAULT_RESUME_SAVE_INTERVAL_MS: i64 = 2000;
/// Progress event coalescing (<= 4 Hz).
pub const DEFAULT_PROGRESS_EMIT_INTERVAL_MS: i64 = 250;

/// Per-task configuration derived from `general.*` keys.
#[derive(Debug, Clone)]
pub struct TaskConfig {
    /// Global `MaxChunksPerFile` clamp 1..=20.
    pub max_chunks: u32,
    /// Write buffer cap in bytes.
    pub buffer_bytes: usize,
    /// Required free space beyond remaining bytes.
    pub forced_free_space: u64,
    pub if_file_exists: IfFileExistsAction,
    /// Apply the server `Last-Modified` timestamp after download.
    pub apply_last_modified: bool,
    /// Resume sidecar save interval in ms.
    pub resume_save_interval_ms: i64,
    /// Progress event coalescing interval in ms.
    pub progress_emit_interval_ms: i64,
}

impl Default for TaskConfig {
    fn default() -> Self {
        Self {
            max_chunks: 1,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
            forced_free_space: DEFAULT_FORCED_FREE_SPACE,
            if_file_exists: IfFileExistsAction::AskForEachFile,
            apply_last_modified: true,
            resume_save_interval_ms: DEFAULT_RESUME_SAVE_INTERVAL_MS,
            progress_emit_interval_ms: DEFAULT_PROGRESS_EMIT_INTERVAL_MS,
        }
    }
}

/// Disk free-space probe for the target folder.
pub trait FreeSpaceProvider: Send + Sync {
    /// Available bytes, or `None` when unknown/unavailable.
    fn available_bytes(&self, folder: &Path) -> Option<u64>;
}

impl<F> FreeSpaceProvider for F
where
    F: Fn(&Path) -> Option<u64> + Send + Sync,
{
    fn available_bytes(&self, folder: &Path) -> Option<u64> {
        (self)(folder)
    }
}

/// Free space via `statvfs` on Unix; unknown elsewhere.
#[derive(Debug, Default)]
pub struct StatvfsFreeSpace;

#[cfg(unix)]
impl FreeSpaceProvider for StatvfsFreeSpace {
    fn available_bytes(&self, folder: &Path) -> Option<u64> {
        use std::ffi::CString;
        let c_path = CString::new(folder.to_string_lossy().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is writable.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return None;
        }
        let block = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        Some((stat.f_bavail as u64).saturating_mul(block))
    }
}

#[cfg(not(unix))]
impl FreeSpaceProvider for StatvfsFreeSpace {
    fn available_bytes(&self, _folder: &Path) -> Option<u64> {
        None
    }
}

/// Free-space provider reporting unknown capacity.
#[derive(Debug, Default)]
pub struct UnknownFreeSpace;

impl FreeSpaceProvider for UnknownFreeSpace {
    fn available_bytes(&self, _folder: &Path) -> Option<u64> {
        None
    }
}

/// User prompt hook for `ASK_FOR_EACH_FILE`.
pub trait ExistsPrompt: Send + Sync {
    /// Resolve an existing-target collision; returning `AskForEachFile` is treated as skip.
    fn resolve(&self, path: &Path, default: IfFileExistsAction) -> IfFileExistsAction;
}

impl<F> ExistsPrompt for F
where
    F: Fn(&Path, IfFileExistsAction) -> IfFileExistsAction + Send + Sync,
{
    fn resolve(&self, path: &Path, default: IfFileExistsAction) -> IfFileExistsAction {
        (self)(path, default)
    }
}

/// Default prompt: dialog cancelled/absent -> skip.
#[derive(Debug, Default)]
pub struct SkipExistsPrompt;

impl ExistsPrompt for SkipExistsPrompt {
    fn resolve(&self, _path: &Path, _default: IfFileExistsAction) -> IfFileExistsAction {
        IfFileExistsAction::SkipFile
    }
}

/// Progress callback payload (also published on `downloads.link.progress`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkProgress {
    pub link_id: LinkId,
    pub package_id: PackageId,
    /// Verified bytes written so far.
    pub bytes_loaded: i64,
    pub bytes_total: Option<i64>,
    /// Current speed estimate (0 when unknown).
    pub speed_bps: u64,
}

/// Shared dependencies for link tasks.
pub struct TaskDeps {
    pub http: Arc<dyn HttpClient>,
    /// Optional store for progress/final persistence.
    pub store: Option<Arc<Store>>,
    pub events: Arc<EventBus>,
    pub clock: SharedClock,
    pub config: TaskConfig,
    pub limiter: SpeedLimiter,
    pub checksummer: Checksummer,
    pub free_space: Arc<dyn FreeSpaceProvider>,
    pub exists_prompt: Arc<dyn ExistsPrompt>,
    /// Base browser profile (cookies/headers).
    pub profile: BrowserProfile,
    /// Scratch directory for plugins.
    pub temp_dir: PathBuf,
    /// Optional progress hook for engine/tests.
    pub progress_hook: Option<Arc<dyn Fn(LinkProgress) + Send + Sync>>,
}

/// Input for one link download.
pub struct TaskInput {
    pub link: DownloadLink,
    pub folder: PathBuf,
    /// Host plugin, when resolved from the registry.
    pub plugin: Option<Arc<dyn HostPlugin>>,
    /// Plugin context, required when `plugin` is present.
    pub plugin_ctx: Option<Arc<PluginContext>>,
    pub account: Option<AccountHandle>,
    /// Store resume ranges hint fallback when the sidecar is missing.
    pub resume_hint: Option<Vec<(u64, u64)>>,
}

/// Result of one link attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutcome {
    /// File finished, verified and renamed.
    Finished {
        final_path: PathBuf,
        /// Terminal link state (`Finished` or `FinishedChecksum(kind)`).
        final_state: FinalLinkState,
        /// Verified hash kind, when matched.
        hash: Option<HashKind>,
        bytes_loaded: u64,
    },
    /// Stopped/aborted; `.part` and sidecar kept for resume.
    Stopped {
        /// Bytes durably marked in `.part`.
        bytes_loaded: u64,
    },
    /// Skipped with a non-terminal skip reason.
    Skipped { reason: SkipReason, message: String },
    /// Failed (terminal when `final_state` is Some, retryable otherwise).
    Failed {
        /// Candidate classification.
        result: CandidateResult,
        /// Terminal state, when terminal.
        final_state: Option<FinalLinkState>,
        /// Retry wait before reselection.
        wait: Option<Duration>,
        message: String,
        bytes_loaded: u64,
    },
}

/// Task result applied to the list by the engine.
#[derive(Debug, Clone)]
pub struct LinkTaskResult {
    pub link: DownloadLink,
    pub outcome: TaskOutcome,
    /// Marked ranges when `.part` is kept for resume; `None` when no partial file remains.
    pub ranges: Option<Vec<(u64, u64)>>,
}

/// Serialized resume metadata (`<final>.part.resume.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResumeSidecar {
    schema_version: u32,
    bytes_total: Option<u64>,
    ranges: Vec<(u64, u64)>,
    chunks: u32,
    resumeable: bool,
    hash_info: Option<HashInfo>,
    part_len: u64,
    last_modified: Option<String>,
}

struct LoadedResume {
    ranges: RangeSet,
    bytes_total: Option<u64>,
    part_len: u64,
    valid: bool,
}

/// Map a skip reason to its `SCREAMING_SNAKE_CASE` wire label.
#[must_use]
pub fn skip_reason_label(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::ConnectionUnavailable => "CONNECTION_UNAVAILABLE",
        SkipReason::TooManyRetries => "TOO_MANY_RETRIES",
        SkipReason::Captcha => "CAPTCHA",
        SkipReason::Manual => "MANUAL",
        SkipReason::DiskFull => "DISK_FULL",
        SkipReason::NoAccount => "NO_ACCOUNT",
        SkipReason::InvalidDestination => "INVALID_DESTINATION",
        SkipReason::InvalidDestinationPermissionIssue => "INVALID_DESTINATION_PERMISSION_ISSUE",
        SkipReason::InvalidDestinationTooLongFilename => "INVALID_DESTINATION_TOO_LONG_FILENAME",
        SkipReason::InvalidDestinationTooLongPath => "INVALID_DESTINATION_TOO_LONG_PATH",
        SkipReason::FileExists => "FILE_EXISTS",
        SkipReason::UpdateRestartRequired => "UPDATE_RESTART_REQUIRED",
        SkipReason::FfmpegMissing => "FFMPEG_MISSING",
        SkipReason::FfprobeMissing => "FFPROBE_MISSING",
        SkipReason::PhantomJsMissing => "PHANTOM_JS_MISSING",
        SkipReason::PluginDefect => "PLUGIN_DEFECT",
        SkipReason::MirrorLoading => "MIRROR_LOADING",
    }
}

pub async fn run_link_task(
    input: TaskInput,
    deps: Arc<TaskDeps>,
    cancel: CancellationToken,
) -> LinkTaskResult {
    let TaskInput {
        mut link,
        folder,
        plugin,
        plugin_ctx,
        account,
        resume_hint,
    } = input;
    let link_id = link.id;
    let limit = if link.speed_limit > 0 {
        link.speed_limit as u64
    } else {
        0
    };
    deps.limiter.register(link_id, limit);
    let (outcome, ranges) = download(
        &mut link,
        &folder,
        plugin,
        plugin_ctx,
        account.as_ref(),
        resume_hint,
        &deps,
        &cancel,
    )
    .await;
    deps.limiter.unregister(link_id);
    apply_outcome(&mut link, &outcome, ranges.as_deref(), &deps);
    emit_final(&deps, &link, &outcome);
    LinkTaskResult {
        link,
        outcome,
        ranges,
    }
}

async fn resolve_spec(
    link: &mut DownloadLink,
    plugin: &Option<Arc<dyn HostPlugin>>,
    plugin_ctx: &Option<Arc<PluginContext>>,
    account: Option<&AccountHandle>,
) -> Result<DownloadableSpec, PluginError> {
    match (plugin, plugin_ctx) {
        (Some(plugin), Some(cx)) => plugin.handle(link, account, cx).await,
        _ if link.plugin_id.as_str() == "hoster:directhttp" => Ok(direct_spec(link)),
        _ => Err(PluginError::defect("plugin unavailable")),
    }
}

fn direct_spec(link: &DownloadLink) -> DownloadableSpec {
    let mut headers = Vec::new();
    if let Some(value) = link
        .properties
        .get("requestHeaders")
        .and_then(|v| v.as_object())
    {
        for (k, v) in value {
            if let Some(v) = v.as_str() {
                headers.push((k.clone(), v.to_string()));
            }
        }
    }
    DownloadableSpec {
        url: link.url.clone(),
        headers,
        filename: link
            .final_filename
            .clone()
            .or_else(|| link.forced_filename.clone())
            .or_else(|| Some(link.name.clone())),
        size: link.size,
        resumeable: link.resumeable.unwrap_or(true),
        max_chunks: 20,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

fn plugin_error_outcome(
    link: &DownloadLink,
    err: &PluginError,
) -> (TaskOutcome, Option<Vec<(u64, u64)>>) {
    let bytes = link.bytes_loaded.max(0) as u64;
    if let PluginErrorKind::Skip(reason) = &err.kind {
        return (
            TaskOutcome::Skipped {
                reason: *reason,
                message: err.message.clone(),
            },
            None,
        );
    }
    if matches!(err.kind, PluginErrorKind::DownloadFailed)
        && err.value == rd_core::VALUE_LOCAL_IO_ERROR
    {
        return (
            TaskOutcome::Skipped {
                reason: SkipReason::InvalidDestination,
                message: err.message.clone(),
            },
            None,
        );
    }
    let (result, wait) = classify_result(err);
    if result == CandidateResult::AccountRequired {
        return (
            TaskOutcome::Skipped {
                reason: SkipReason::NoAccount,
                message: err.message.clone(),
            },
            None,
        );
    }
    let final_state = classify_final_state(&result, None);
    (
        TaskOutcome::Failed {
            result,
            final_state,
            wait,
            message: err.message.clone(),
            bytes_loaded: bytes,
        },
        None,
    )
}

/// Map an I/O error to a task outcome (ENOSPC -> disk full, permission -> destination).
fn io_outcome(_link: &DownloadLink, err: &std::io::Error) -> TaskOutcome {
    if is_no_space(err) {
        return TaskOutcome::Skipped {
            reason: SkipReason::DiskFull,
            message: "disk full".to_string(),
        };
    }
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return TaskOutcome::Skipped {
            reason: SkipReason::InvalidDestinationPermissionIssue,
            message: err.to_string(),
        };
    }
    TaskOutcome::Skipped {
        reason: SkipReason::InvalidDestination,
        message: err.to_string(),
    }
}

pub(crate) fn is_no_space(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ENOSPC)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

#[allow(clippy::too_many_arguments)]
async fn download(
    link: &mut DownloadLink,
    folder: &Path,
    plugin: Option<Arc<dyn HostPlugin>>,
    plugin_ctx: Option<Arc<PluginContext>>,
    account: Option<&AccountHandle>,
    resume_hint: Option<Vec<(u64, u64)>>,
    deps: &TaskDeps,
    cancel: &CancellationToken,
) -> (TaskOutcome, Option<Vec<(u64, u64)>>) {
    let spec = match resolve_spec(link, &plugin, &plugin_ctx, account).await {
        Ok(spec) => spec,
        Err(err) => return plugin_error_outcome(link, &err),
    };
    let hls_url = crate::hls::hls_url(&spec.url);
    let is_hls = hls_url.is_some();
    let dash_url = crate::dash::dash_url(&spec.url);
    let is_dash = dash_url.is_some();
    let is_media_manifest = is_hls || is_dash;
    if let Err(err) = std::fs::create_dir_all(folder) {
        return (io_outcome(link, &err), None);
    }
    let raw_name = spec
        .filename
        .clone()
        .filter(|n| !n.is_empty())
        .or_else(|| link.forced_filename.clone())
        .or_else(|| link.final_filename.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| link.name.clone());
    let filename = sanitize_filename(&raw_name, &link.url);
    let filename = if is_media_manifest {
        // Rename only: HLS/DASH fMP4 is valid MP4; HLS pure MPEG-TS stays TS bytes under .mp4.
        hls_output_filename(&filename)
    } else {
        filename
    };
    if filename.len() > 255 {
        return (
            TaskOutcome::Skipped {
                reason: SkipReason::InvalidDestinationTooLongFilename,
                message: format!("filename too long: {} bytes", filename.len()),
            },
            None,
        );
    }
    let mut final_path = folder.join(&filename);
    if final_path.as_os_str().len() > 4096 {
        return (
            TaskOutcome::Skipped {
                reason: SkipReason::InvalidDestinationTooLongPath,
                message: "destination path too long".to_string(),
            },
            None,
        );
    }
    let mut overwrite = false;
    if final_path.exists() {
        let action = resolve_exists_action(
            &final_path,
            deps.config.if_file_exists,
            &*deps.exists_prompt,
        );
        match action {
            IfFileExistsAction::SkipFile | IfFileExistsAction::AskForEachFile => {
                return (
                    TaskOutcome::Skipped {
                        reason: SkipReason::FileExists,
                        message: format!("file exists: {}", final_path.display()),
                    },
                    None,
                );
            }
            IfFileExistsAction::OverwriteFile => overwrite = true,
            IfFileExistsAction::AutoRename => final_path = auto_rename(&final_path),
        }
    }
    let part_path = append_suffix(&final_path, ".part");
    let sidecar_path = append_suffix(&part_path, ".resume.json");

    let spec_total = spec
        .size
        .filter(|s| *s >= 0)
        .map(|s| s as u64)
        .or_else(|| link.total_bytes().map(|s| s as u64));
    let loaded = load_resume(
        &part_path,
        &sidecar_path,
        spec_total,
        spec.resumeable && !is_media_manifest,
        resume_hint,
    );
    let mut ranges = loaded.ranges;
    let mut total = if is_media_manifest {
        None
    } else {
        spec_total.or(loaded.bytes_total)
    };
    let chunks = clamp_chunks(link.chunks, spec.max_chunks, deps.config.max_chunks);
    let part_len = if loaded.valid { loaded.part_len } else { 0 };

    // Disk reservation before creating/truncating `.part` (doc 06 §5).
    let already = part_len.max(ranges.total_marked());
    let remaining = total.map(|t| t.saturating_sub(already)).unwrap_or(0);
    let reservation = remaining.saturating_add(deps.config.forced_free_space);
    if let Some(available) = deps.free_space.available_bytes(folder) {
        if available < reservation {
            let ranges_opt = if loaded.valid && !ranges.is_empty() {
                Some(ranges.ranges().to_vec())
            } else {
                None
            };
            return (
                TaskOutcome::Skipped {
                    reason: SkipReason::DiskFull,
                    message: format!(
                        "insufficient disk space: need {reservation}, have {available}"
                    ),
                },
                ranges_opt,
            );
        }
    }

    let range_mode = spec.resumeable && total.is_some();
    let part = if loaded.valid && range_mode {
        match PartFile::open(&part_path, false, total) {
            Ok(part) => part,
            Err(err) => return (io_outcome(link, &err), None),
        }
    } else {
        ranges.reset();
        total = if is_media_manifest { None } else { spec_total };
        let sparse = if range_mode { total } else { None };
        match PartFile::open(&part_path, true, sparse) {
            Ok(part) => part,
            Err(err) => return (io_outcome(link, &err), None),
        }
    };

    let now = deps.clock.now_ms();
    deps.events.publish_simple(
        topics::DOWNLOADS_STARTED,
        json!({
            "link_id": link.id.0,
            "package_id": link.package_id.0,
            "name": link.name,
            "host": link.hoster,
            "plugin_id": link.plugin_id.as_str(),
            "folder": folder.to_string_lossy(),
            "bytes_total": total,
            "ts_ms": now,
        }),
    );

    let mut profile = deps.profile.clone();
    profile.decompress = false;
    let hash_info = spec.hash_info.clone().or_else(|| link.hash_info.clone());
    let mut last_emit_ms: Option<i64> = None;
    let mut last_save_ms: Option<i64> = None;
    let mut last_modified: Option<String> = None;
    let transfer_outcome = if let Some(hls_url) = hls_url {
        link.resumeable = Some(false);
        let _ = std::fs::remove_file(&sidecar_path);
        crate::hls::download(crate::hls::HlsJob {
            url: hls_url,
            link_id: link.id,
            package_id: link.package_id,
            spec: &spec,
            part: &part,
            ranges: &mut ranges,
            deps,
            profile: &mut profile,
            cancel,
            last_emit_ms: &mut last_emit_ms,
        })
        .await
    } else if let Some(dash_url) = dash_url {
        link.resumeable = Some(false);
        let _ = std::fs::remove_file(&sidecar_path);
        crate::dash::download(crate::dash::DashJob {
            url: dash_url,
            link_id: link.id,
            package_id: link.package_id,
            spec: &spec,
            part: &part,
            ranges: &mut ranges,
            deps,
            profile: &mut profile,
            cancel,
            last_emit_ms: &mut last_emit_ms,
        })
        .await
    } else {
        let mut transfer = Transfer {
            link_id: link.id,
            package_id: link.package_id,
            spec: &spec,
            part: &part,
            sidecar_path: &sidecar_path,
            ranges: &mut ranges,
            total: &mut total,
            chunks,
            resumeable: spec.resumeable,
            deps,
            profile: &mut profile,
            cancel,
            last_emit_ms: &mut last_emit_ms,
            last_save_ms: &mut last_save_ms,
            last_modified: &mut last_modified,
            hash_info: hash_info.clone(),
        };
        let outcome = transfer.run().await;
        link.resumeable = Some(transfer.resumeable);
        outcome
    };
    match transfer_outcome {
        TransferOutcome::Completed { total: actual } => {
            total = Some(actual);
        }
        TransferOutcome::Stopped => {
            let ranges_opt = if ranges.is_empty() {
                None
            } else {
                Some(ranges.ranges().to_vec())
            };
            return (
                TaskOutcome::Stopped {
                    bytes_loaded: ranges.total_marked(),
                },
                ranges_opt,
            );
        }
        TransferOutcome::DiskFull => {
            let ranges_opt = if ranges.is_empty() {
                None
            } else {
                Some(ranges.ranges().to_vec())
            };
            return (
                TaskOutcome::Skipped {
                    reason: SkipReason::DiskFull,
                    message: "disk full while writing".to_string(),
                },
                ranges_opt,
            );
        }
        TransferOutcome::Incomplete { message } => {
            let ranges_opt = if ranges.is_empty() {
                None
            } else {
                Some(ranges.ranges().to_vec())
            };
            return (
                TaskOutcome::Failed {
                    result: CandidateResult::FailedIncomplete,
                    final_state: None,
                    wait: None,
                    message,
                    bytes_loaded: ranges.total_marked(),
                },
                ranges_opt,
            );
        }
        TransferOutcome::Http {
            result,
            wait,
            message,
        } => {
            let ranges_opt = if ranges.is_empty() {
                None
            } else {
                Some(ranges.ranges().to_vec())
            };
            return (
                TaskOutcome::Failed {
                    result,
                    final_state: None,
                    wait,
                    message,
                    bytes_loaded: ranges.total_marked(),
                },
                ranges_opt,
            );
        }
        TransferOutcome::Io { error } => {
            let ranges_opt = if ranges.is_empty() {
                None
            } else {
                Some(ranges.ranges().to_vec())
            };
            return (io_outcome(link, &error), ranges_opt);
        }
    }
    let actual_total = total.unwrap_or_else(|| ranges.total_marked());
    let final_total = actual_total.max(ranges.total_marked());

    // Sync `.part` before verification/rename.
    if let Err(err) = part.sync().await {
        let ranges_opt = Some(ranges.ranges().to_vec());
        return (io_outcome(link, &err), ranges_opt);
    }

    // Hash verification on `.part` before rename (doc 06 §6.4).
    let mut final_state = FinalLinkState::Finished;
    let mut hash_kind: Option<HashKind> = None;
    if let Some(info) = &hash_info {
        match deps.checksummer.verify_file(&part_path, info).await {
            Ok(ChecksumOutcome::Match(kind)) => {
                final_state = FinalLinkState::FinishedChecksum(kind);
                hash_kind = Some(kind);
            }
            Ok(ChecksumOutcome::Mismatch {
                kind,
                expected,
                actual,
            }) => {
                if info.trustworthy || info.forced {
                    let ranges_opt = Some(ranges.ranges().to_vec());
                    return (
                        TaskOutcome::Failed {
                            result: CandidateResult::Failed,
                            final_state: Some(FinalLinkState::FailedChecksum(kind)),
                            wait: Some(HASH_RETRY_WAIT),
                            message: format!(
                                "checksum mismatch: expected {expected}, got {actual}"
                            ),
                            bytes_loaded: final_total,
                        },
                        ranges_opt,
                    );
                }
                tracing::warn!(
                    link_id = %link.id,
                    ?kind,
                    "untrustworthy checksum mismatch; allowing rename"
                );
            }
            Err(ChecksumError::Unsupported(kind)) => {
                tracing::warn!(?kind, link_id = %link.id, "checksum kind unsupported; skipping verification");
            }
            Err(ChecksumError::Io(err)) => {
                let ranges_opt = Some(ranges.ranges().to_vec());
                return (
                    TaskOutcome::Failed {
                        result: CandidateResult::Failed,
                        final_state: Some(FinalLinkState::Failed),
                        wait: None,
                        message: format!("checksum read failed: {err}"),
                        bytes_loaded: final_total,
                    },
                    ranges_opt,
                );
            }
            Err(ChecksumError::Join(err)) => {
                let ranges_opt = Some(ranges.ranges().to_vec());
                return (
                    TaskOutcome::Failed {
                        result: CandidateResult::Failed,
                        final_state: Some(FinalLinkState::Failed),
                        wait: None,
                        message: format!("checksum task failed: {err}"),
                        bytes_loaded: final_total,
                    },
                    ranges_opt,
                );
            }
        }
    }

    // Apply original Last-Modified timestamp when enabled.
    if deps.config.apply_last_modified {
        if let Some(value) = last_modified.as_deref() {
            if let Ok(time) = httpdate::parse_http_date(value) {
                if let Err(err) = part.set_modified(time).await {
                    tracing::warn!(error = %err, "failed to set last-modified");
                }
            }
        }
    }

    // Atomic same-directory rename `.part` -> final.
    drop(part);
    if overwrite && final_path.exists() {
        if let Err(err) = std::fs::remove_file(&final_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let ranges_opt = Some(ranges.ranges().to_vec());
                let mut outcome = io_outcome(link, &err);
                if let TaskOutcome::Skipped { reason, .. } = &mut outcome {
                    if *reason == SkipReason::DiskFull {
                        *reason = SkipReason::InvalidDestination;
                    }
                }
                return (outcome, ranges_opt);
            }
        }
    }
    if let Err(err) = std::fs::rename(&part_path, &final_path) {
        let ranges_opt = Some(ranges.ranges().to_vec());
        let reason = if err.kind() == std::io::ErrorKind::PermissionDenied {
            SkipReason::InvalidDestinationPermissionIssue
        } else {
            SkipReason::InvalidDestination
        };
        return (
            TaskOutcome::Skipped {
                reason,
                message: format!("rename failed: {err}"),
            },
            ranges_opt,
        );
    }
    let _ = std::fs::remove_file(&sidecar_path);
    (
        TaskOutcome::Finished {
            final_path,
            final_state,
            hash: hash_kind,
            bytes_loaded: final_total,
        },
        None,
    )
}

fn resolve_exists_action(
    path: &Path,
    action: IfFileExistsAction,
    prompt: &dyn ExistsPrompt,
) -> IfFileExistsAction {
    match action {
        IfFileExistsAction::AskForEachFile => match prompt.resolve(path, action) {
            IfFileExistsAction::AskForEachFile => IfFileExistsAction::SkipFile,
            other => other,
        },
        other => other,
    }
}

fn sanitize_filename(raw: &str, url: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let cleaned: String = base.chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        url_file_name(url).unwrap_or_else(|| "file".to_string())
    } else {
        cleaned
    }
}

fn auto_rename(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str());
    for n in 1..=10_000u32 {
        let name = match ext {
            Some(ext) => format!("{stem} ({n}).{ext}"),
            None => format!("{stem} ({n})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn clamp_chunks(link_chunks: u32, spec_max_chunks: u32, global_max: u32) -> u32 {
    let global = global_max.clamp(1, 20);
    let requested = if link_chunks > 0 { link_chunks } else { global };
    let plugin_cap = if spec_max_chunks > 0 {
        spec_max_chunks.min(20)
    } else {
        20
    };
    requested.min(plugin_cap).min(global).max(1)
}

fn load_resume(
    part: &Path,
    sidecar: &Path,
    spec_total: Option<u64>,
    spec_resumeable: bool,
    hint: Option<Vec<(u64, u64)>>,
) -> LoadedResume {
    let part_len = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    if part_len == 0 || !spec_resumeable {
        let _ = std::fs::remove_file(sidecar);
        return LoadedResume {
            ranges: RangeSet::new(),
            bytes_total: spec_total,
            part_len: 0,
            valid: false,
        };
    }
    let from_sidecar = std::fs::read(sidecar)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ResumeSidecar>(&bytes).ok())
        .and_then(|sc| {
            if sc.schema_version != RESUME_SCHEMA_VERSION || !sc.resumeable {
                return None;
            }
            if let (Some(spec), Some(saved)) = (spec_total, sc.bytes_total) {
                if spec != saved {
                    return None;
                }
            }
            let total = spec_total.or(sc.bytes_total);
            let mut ranges = RangeSet::from_ranges(sc.ranges);
            ranges.validate_against(total, part_len);
            if ranges.is_empty() {
                return None;
            }
            Some((ranges, total))
        });
    let chosen = from_sidecar.or_else(|| {
        hint.and_then(|saved| {
            let mut ranges = RangeSet::from_ranges(saved);
            ranges.validate_against(spec_total, part_len);
            if ranges.is_empty() {
                None
            } else {
                Some((ranges, spec_total))
            }
        })
    });
    match chosen {
        Some((ranges, total)) => LoadedResume {
            ranges,
            bytes_total: total.or(spec_total),
            part_len,
            valid: true,
        },
        None => {
            let _ = std::fs::remove_file(sidecar);
            LoadedResume {
                ranges: RangeSet::new(),
                bytes_total: spec_total,
                part_len: 0,
                valid: false,
            }
        }
    }
}

pub(crate) struct PartFile {
    file: Arc<std::fs::File>,
    path: PathBuf,
}

impl PartFile {
    fn open(path: &Path, truncate: bool, sparse_len: Option<u64>) -> std::io::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        let file = opts.open(path)?;
        if truncate {
            file.set_len(0)?;
        }
        if let Some(len) = sparse_len {
            file.set_len(len)?;
        }
        Ok(Self {
            file: Arc::new(file),
            path: path.to_path_buf(),
        })
    }

    pub(crate) async fn write_at(&self, offset: u64, data: Bytes) -> std::io::Result<()> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || write_all_at(&file, offset, &data))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    async fn sync(&self) -> std::io::Result<()> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || file.sync_data())
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    async fn truncate(&self) -> std::io::Result<()> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || file.set_len(0))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    async fn set_modified(&self, time: SystemTime) -> std::io::Result<()> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || file.set_modified(time))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    fn len(&self) -> std::io::Result<u64> {
        std::fs::metadata(&self.path).map(|m| m.len())
    }
}

#[cfg(unix)]
fn write_all_at(file: &std::fs::File, mut offset: u64, mut data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !data.is_empty() {
        let n = file.write_at(data, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short positional write",
            ));
        }
        offset += n as u64;
        data = &data[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_all_at(file: &std::fs::File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.write_all(data)
}

pub(crate) enum TransferOutcome {
    Completed {
        total: u64,
    },
    Stopped,
    DiskFull,
    Incomplete {
        message: String,
    },
    Http {
        result: CandidateResult,
        wait: Option<Duration>,
        message: String,
    },
    Io {
        error: std::io::Error,
    },
}

enum StreamOutcome {
    CompleteEnd {
        end_offset: u64,
    },
    Stopped,
    DiskFull,
    Http {
        result: CandidateResult,
        wait: Option<Duration>,
        message: String,
    },
    Io(std::io::Error),
}

enum PieceOutcome {
    Complete,
    FallbackSequential(Box<Response>),
    RestartSequential,
    Stopped,
    DiskFull,
    Incomplete,
    Http {
        result: CandidateResult,
        wait: Option<Duration>,
        message: String,
    },
    Io(std::io::Error),
}

struct Transfer<'a> {
    link_id: LinkId,
    package_id: PackageId,
    spec: &'a DownloadableSpec,
    part: &'a PartFile,
    sidecar_path: &'a Path,
    ranges: &'a mut RangeSet,
    total: &'a mut Option<u64>,
    chunks: u32,
    resumeable: bool,
    deps: &'a TaskDeps,
    profile: &'a mut BrowserProfile,
    cancel: &'a CancellationToken,
    last_emit_ms: &'a mut Option<i64>,
    last_save_ms: &'a mut Option<i64>,
    last_modified: &'a mut Option<String>,
    hash_info: Option<HashInfo>,
}

impl Transfer<'_> {
    async fn run(&mut self) -> TransferOutcome {
        if self.cancel.is_cancelled() {
            self.save_state().await;
            return TransferOutcome::Stopped;
        }
        if self.resumeable {
            if let Some(total) = *self.total {
                let chunk_size = chunk_size(total, self.chunks);
                let missing = self.ranges.missing_ranges(total);
                let pieces = split_pieces(&missing, chunk_size);
                if pieces.is_empty() {
                    return TransferOutcome::Completed { total };
                }
                for (start, end_excl) in pieces {
                    if self.cancel.is_cancelled() {
                        self.save_state().await;
                        return TransferOutcome::Stopped;
                    }
                    let end_incl = end_excl - 1;
                    match self.fetch_piece(start, end_incl).await {
                        PieceOutcome::Complete => continue,
                        PieceOutcome::FallbackSequential(resp) => {
                            return self.run_sequential_from_response(*resp, true).await;
                        }
                        PieceOutcome::RestartSequential => {
                            return self.run_sequential_from_response_request().await;
                        }
                        PieceOutcome::Stopped => {
                            self.save_state().await;
                            return TransferOutcome::Stopped;
                        }
                        PieceOutcome::DiskFull => {
                            self.save_state().await;
                            return TransferOutcome::DiskFull;
                        }
                        PieceOutcome::Incomplete => {
                            self.save_state().await;
                            return TransferOutcome::Incomplete {
                                message: "incomplete chunk".to_string(),
                            };
                        }
                        PieceOutcome::Http {
                            result,
                            wait,
                            message,
                        } => {
                            self.save_state().await;
                            return TransferOutcome::Http {
                                result,
                                wait,
                                message,
                            };
                        }
                        PieceOutcome::Io(error) => {
                            if is_no_space(&error) {
                                self.save_state().await;
                                return TransferOutcome::DiskFull;
                            }
                            return TransferOutcome::Io { error };
                        }
                    }
                }
                let marked = self.ranges.total_marked();
                if marked < total {
                    self.save_state().await;
                    return TransferOutcome::Incomplete {
                        message: format!("incomplete: {marked}/{total} bytes"),
                    };
                }
                return TransferOutcome::Completed { total };
            }
        }
        self.run_sequential_initial().await
    }

    fn build_request(
        &self,
        method: Method,
        range: Option<(u64, Option<u64>)>,
    ) -> Option<RequestSpec> {
        let url = url::Url::parse(&self.spec.url).ok()?;
        let mut req = match range {
            Some((start, end)) => RequestSpec::new(method, url).range(start, end),
            None => RequestSpec::new(method, url),
        };
        req = req.header("Accept-Encoding", "identity");
        for (k, v) in &self.spec.headers {
            req = req.header(k.clone(), v.clone());
        }
        Some(req)
    }

    async fn fetch_piece(&mut self, start: u64, end_incl: u64) -> PieceOutcome {
        let Some(req) = self.build_request(Method::Get, Some((start, Some(end_incl)))) else {
            return PieceOutcome::Http {
                result: CandidateResult::Failed,
                wait: None,
                message: "invalid download url".to_string(),
            };
        };
        let resp = match self.deps.http.request(self.profile, req).await {
            Ok(resp) => resp,
            Err(err) => return self.http_piece_error(&err),
        };
        match resp.status {
            206 => {
                let Some(cr) = resp.content_range() else {
                    return PieceOutcome::Http {
                        result: CandidateResult::Retry,
                        wait: None,
                        message: "206 response without content-range".to_string(),
                    };
                };
                if cr.start != start {
                    return PieceOutcome::Http {
                        result: CandidateResult::Retry,
                        wait: None,
                        message: format!("content-range start {} != {}", cr.start, start),
                    };
                }
                if let (Some(expected), Some(actual)) = (*self.total, cr.total) {
                    if expected != actual {
                        return PieceOutcome::RestartSequential;
                    }
                }
                if cr.total.is_some() && self.total.is_none() {
                    *self.total = cr.total;
                }
                if self.last_modified.is_none() {
                    *self.last_modified = resp.header("last-modified").map(str::to_string);
                }
                let expected_end = end_incl + 1;
                match self.consume(resp.body, start, Some(expected_end)).await {
                    StreamOutcome::CompleteEnd { end_offset } if end_offset >= expected_end => {
                        PieceOutcome::Complete
                    }
                    StreamOutcome::CompleteEnd { .. } => {
                        self.save_state().await;
                        PieceOutcome::Incomplete
                    }
                    StreamOutcome::Stopped => PieceOutcome::Stopped,
                    StreamOutcome::DiskFull => PieceOutcome::DiskFull,
                    StreamOutcome::Http {
                        result,
                        wait,
                        message,
                    } => PieceOutcome::Http {
                        result,
                        wait,
                        message,
                    },
                    StreamOutcome::Io(error) => PieceOutcome::Io(error),
                }
            }
            200 => {
                // Server ignored Range: restart full sequential download with this body.
                PieceOutcome::FallbackSequential(Box::new(resp))
            }
            other => PieceOutcome::Http {
                result: CandidateResult::Retry,
                wait: Some(NETWORK_ISSUES_WAIT),
                message: format!("unexpected http status {other}"),
            },
        }
    }

    fn http_piece_error(&self, err: &HttpError) -> PieceOutcome {
        if matches!(err, HttpError::Cancelled) {
            return PieceOutcome::Stopped;
        }
        let (result, wait) = classify_http_error(err);
        if result == CandidateResult::Stopped {
            return PieceOutcome::Stopped;
        }
        PieceOutcome::Http {
            result,
            wait,
            message: err.to_string(),
        }
    }

    async fn run_sequential_initial(&mut self) -> TransferOutcome {
        if self.cancel.is_cancelled() {
            self.save_state().await;
            return TransferOutcome::Stopped;
        }
        let Some(req) = self.build_request(Method::Get, None) else {
            return TransferOutcome::Http {
                result: CandidateResult::Failed,
                wait: None,
                message: "invalid download url".to_string(),
            };
        };
        let resp = match self.deps.http.request(self.profile, req).await {
            Ok(resp) => resp,
            Err(err) => return self.transfer_http_error(&err),
        };
        if resp.status != 200 {
            return TransferOutcome::Http {
                result: CandidateResult::Retry,
                wait: Some(NETWORK_ISSUES_WAIT),
                message: format!("unexpected http status {}", resp.status),
            };
        }
        self.run_sequential_from_response(resp, false).await
    }

    async fn run_sequential_from_response_request(&mut self) -> TransferOutcome {
        // Mismatch path: drop range state and fetch the full body sequentially.
        self.ranges.reset();
        if let Err(err) = self.part.truncate().await {
            return if is_no_space(&err) {
                TransferOutcome::DiskFull
            } else {
                TransferOutcome::Io { error: err }
            };
        }
        self.resumeable = false;
        self.run_sequential_initial().await
    }

    async fn run_sequential_from_response(
        &mut self,
        resp: Response,
        reset: bool,
    ) -> TransferOutcome {
        if reset {
            self.ranges.reset();
            if let Err(err) = self.part.truncate().await {
                return if is_no_space(&err) {
                    TransferOutcome::DiskFull
                } else {
                    TransferOutcome::Io { error: err }
                };
            }
            self.resumeable = false;
        }
        if self.last_modified.is_none() {
            *self.last_modified = resp.header("last-modified").map(str::to_string);
        }
        let content_length = resp
            .header("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(cl) = content_length {
            if self.total.is_none() || reset {
                *self.total = Some(cl);
            }
        }
        let expected_end = *self.total;
        match self.consume(resp.body, 0, expected_end).await {
            StreamOutcome::CompleteEnd { end_offset } => match expected_end {
                Some(total) if end_offset < total => {
                    if self.cancel.is_cancelled() {
                        self.save_state().await;
                        return TransferOutcome::Stopped;
                    }
                    self.save_state().await;
                    TransferOutcome::Incomplete {
                        message: format!("incomplete: {end_offset}/{total} bytes"),
                    }
                }
                Some(total) => {
                    if self.cancel.is_cancelled() && end_offset < total {
                        self.save_state().await;
                        return TransferOutcome::Stopped;
                    }
                    *self.total = Some(total);
                    TransferOutcome::Completed { total }
                }
                None => {
                    *self.total = Some(end_offset);
                    TransferOutcome::Completed { total: end_offset }
                }
            },
            StreamOutcome::Stopped => {
                self.save_state().await;
                TransferOutcome::Stopped
            }
            StreamOutcome::DiskFull => {
                self.save_state().await;
                TransferOutcome::DiskFull
            }
            StreamOutcome::Http {
                result,
                wait,
                message,
            } => {
                self.save_state().await;
                TransferOutcome::Http {
                    result,
                    wait,
                    message,
                }
            }
            StreamOutcome::Io(error) => {
                if is_no_space(&error) {
                    self.save_state().await;
                    TransferOutcome::DiskFull
                } else {
                    TransferOutcome::Io { error }
                }
            }
        }
    }

    fn transfer_http_error(&self, err: &HttpError) -> TransferOutcome {
        if matches!(err, HttpError::Cancelled) {
            return TransferOutcome::Stopped;
        }
        let (result, wait) = classify_http_error(err);
        if result == CandidateResult::Stopped {
            return TransferOutcome::Stopped;
        }
        TransferOutcome::Http {
            result,
            wait,
            message: err.to_string(),
        }
    }

    async fn consume(
        &mut self,
        body: ResponseBody,
        write_offset: u64,
        expected_end_excl: Option<u64>,
    ) -> StreamOutcome {
        let mut stream = body.stream();
        let mut offset = write_offset;
        loop {
            if let Some(end) = expected_end_excl {
                if offset >= end {
                    return StreamOutcome::CompleteEnd { end_offset: offset };
                }
            }
            if self.cancel.is_cancelled() {
                return StreamOutcome::Stopped;
            }
            let next = tokio::select! {
                biased;
                item = stream.next() => item,
                _ = self.cancel.cancelled() => return StreamOutcome::Stopped,
            };
            let Some(item) = next else {
                return StreamOutcome::CompleteEnd { end_offset: offset };
            };
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => {
                    let (result, wait) = classify_http_error(&err);
                    if result == CandidateResult::Stopped {
                        return StreamOutcome::Stopped;
                    }
                    return StreamOutcome::Http {
                        result,
                        wait,
                        message: err.to_string(),
                    };
                }
            };
            if chunk.is_empty() {
                continue;
            }
            let mut data = chunk;
            if let Some(end) = expected_end_excl {
                let remaining = end.saturating_sub(offset);
                if remaining == 0 {
                    return StreamOutcome::CompleteEnd { end_offset: offset };
                }
                if data.len() as u64 > remaining {
                    data = data.slice(0..remaining as usize);
                }
            }
            let cap = self.deps.config.buffer_bytes.max(1);
            if self
                .deps
                .limiter
                .acquire(self.link_id, data.len() as u64, self.cancel)
                .await
                .is_err()
            {
                return StreamOutcome::Stopped;
            }
            let mut remaining = data;
            while !remaining.is_empty() {
                if self.cancel.is_cancelled() {
                    return StreamOutcome::Stopped;
                }
                let take = remaining.len().min(cap);
                let piece = remaining.split_to(take);
                let len = piece.len() as u64;
                if let Err(err) = self.part.write_at(offset, piece).await {
                    return if is_no_space(&err) {
                        StreamOutcome::DiskFull
                    } else {
                        StreamOutcome::Io(err)
                    };
                }
                // Marked only after the bytes are in the `.part` file (doc 06 §6.2).
                self.ranges.mark(offset, len);
                offset += len;
            }
            let now = self.deps.clock.now_ms();
            self.maybe_emit_progress(now);
            self.maybe_save(now).await;
        }
    }

    fn maybe_emit_progress(&mut self, now_ms: i64) {
        let interval = self.deps.config.progress_emit_interval_ms.max(1);
        let should = self
            .last_emit_ms
            .is_none_or(|last| now_ms - last >= interval);
        if !should {
            return;
        }
        *self.last_emit_ms = Some(now_ms);
        let bytes = self.ranges.total_marked() as i64;
        let total = self.total.map(|t| t as i64);
        self.deps.events.publish_simple(
            topics::DOWNLOADS_PROGRESS,
            json!({
                "link_id": self.link_id.0,
                "package_id": self.package_id.0,
                "bytes_loaded": bytes,
                "bytes_total": total,
                "speed_bps": 0,
                "ts_ms": now_ms,
            }),
        );
        if let Some(hook) = &self.deps.progress_hook {
            hook(LinkProgress {
                link_id: self.link_id,
                package_id: self.package_id,
                bytes_loaded: bytes,
                bytes_total: total,
                speed_bps: 0,
            });
        }
    }

    async fn maybe_save(&mut self, now_ms: i64) {
        let interval = self.deps.config.resume_save_interval_ms.max(1);
        let should = self
            .last_save_ms
            .is_none_or(|last| now_ms - last >= interval);
        if !should {
            return;
        }
        *self.last_save_ms = Some(now_ms);
        self.save_state().await;
    }

    async fn save_state(&mut self) {
        // Unsynced ranges must not be recorded as durable.
        let synced = match self.part.sync().await {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(error = %err, "failed to sync part file; skipping resume ranges");
                false
            }
        };
        let part_len = self.part.len().unwrap_or(0);
        let sidecar = ResumeSidecar {
            schema_version: RESUME_SCHEMA_VERSION,
            bytes_total: *self.total,
            ranges: if synced {
                self.ranges.ranges().to_vec()
            } else {
                Vec::new()
            },
            chunks: self.chunks,
            resumeable: self.resumeable,
            hash_info: self.hash_info.clone(),
            part_len,
            last_modified: self.last_modified.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&sidecar) {
            if let Err(err) = rd_store::atomic_write_default(self.sidecar_path, &bytes) {
                tracing::warn!(error = %err, "failed to write resume sidecar");
            }
        }
        if let Some(store) = &self.deps.store {
            let bytes_loaded = self.ranges.total_marked() as i64;
            let ranges_opt = if synced && !self.ranges.is_empty() {
                Some(self.ranges.ranges().to_vec())
            } else {
                None
            };
            if let Err(err) = store.update_link_progress(
                self.link_id,
                bytes_loaded,
                LinkStatus::empty(),
                ranges_opt.as_deref(),
            ) {
                tracing::warn!(error = %err, "failed to persist progress");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use crate::checksum::compute_bytes_hash;
    use crate::test_support::{pattern_bytes, FixtureServer};
    use rd_core::testkit::{FixedClock, TempHome};
    use rd_core::{Availability, EventBus, PluginId, SeqIdGen};
    use rd_http::HttpEngine;
    use rd_plugin_api::{MemoryPluginConfigStore, PluginEnvironment, PluginFeatures};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn base_config(max_chunks: u32) -> TaskConfig {
        TaskConfig {
            max_chunks,
            ..TaskConfig::default()
        }
    }

    fn task_deps(
        home: &TempHome,
        events: Arc<EventBus>,
        clock: SharedClock,
        config: TaskConfig,
    ) -> (Arc<Store>, TaskDeps) {
        let paths = rd_config::AppPaths::from_home(home.root());
        let store = Arc::new(Store::open(&paths).unwrap());
        let pkg = rd_core::DownloadPackage::new(
            PackageId(1),
            "pkg",
            home.path("dl").to_string_lossy().into_owned(),
            0,
            0,
        );
        store.upsert_package(&pkg).expect("seed package row");
        let deps = TaskDeps {
            http: Arc::new(HttpEngine::reqwest()),
            store: Some(store.clone()),
            events,
            clock,
            config,
            limiter: SpeedLimiter::new(0),
            checksummer: Checksummer::new(1),
            free_space: Arc::new(|_: &Path| Some(u64::MAX)),
            exists_prompt: Arc::new(SkipExistsPrompt),
            profile: BrowserProfile::new(),
            temp_dir: home.path("tmp"),
            progress_hook: None,
        };
        (store, deps)
    }

    fn direct_link(url: &str, size: u64) -> DownloadLink {
        let mut link = DownloadLink::new(
            LinkId(1),
            PackageId(1),
            url.to_string(),
            PluginId::hoster("directhttp"),
            1000,
        );
        link.name = "file.bin".to_string();
        link.hoster = "127.0.0.1".to_string();
        link.size = Some(size as i64);
        link
    }

    fn direct_input(link: DownloadLink, folder: PathBuf) -> TaskInput {
        TaskInput {
            link,
            folder,
            plugin: None,
            plugin_ctx: None,
            account: None,
            resume_hint: None,
        }
    }

    fn sha256_info(data: &[u8], trustworthy: bool) -> HashInfo {
        HashInfo {
            kind: HashKind::Sha256,
            hex: compute_bytes_hash(data, HashKind::Sha256).unwrap(),
            trustworthy,
            forced: false,
        }
    }

    #[tokio::test]
    async fn five_mb_chunks_two_download_verifies_hash_and_size() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(5 * 1024 * 1024);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(256);
        let clock = FixedClock::shared(10_000);
        let (store, deps) = task_deps(&home, events, clock, base_config(2));
        let deps = Arc::new(deps);
        let mut link = direct_link(&server.url("file.bin"), data.len() as u64);
        link.hash_info = Some(sha256_info(&data, true));
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                final_state,
                hash,
                bytes_loaded,
            } => {
                assert_eq!(
                    *final_state,
                    FinalLinkState::FinishedChecksum(HashKind::Sha256)
                );
                assert_eq!(*hash, Some(HashKind::Sha256));
                assert_eq!(*bytes_loaded, data.len() as u64);
                assert_eq!(final_path, &folder.join("file.bin"));
            }
            other => panic!("expected finished, got {other:?}"),
        }
        assert!(result.ranges.is_none());
        assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), data);
        assert!(!folder.join("file.bin.part").exists());
        assert!(!folder.join("file.bin.part.resume.json").exists());
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "chunks=2 must issue two range requests");
        assert!(requests
            .iter()
            .all(|r| r.method == "GET" && r.path == "/file.bin"));
        assert_eq!(requests[0].range_start(), Some(0));
        let chunk = (data.len() as u64).div_ceil(2);
        assert_eq!(requests[1].range_start(), Some(chunk));
        assert_eq!(result.link.status, LinkStatus::FINISHED);
        assert_eq!(
            result.link.final_state,
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        assert!(result.link.finished_at.is_some());
        assert_eq!(result.link.verified_size, Some(data.len() as i64));
        let stored = store.get_link(result.link.id).unwrap().unwrap();
        assert_eq!(
            stored.final_state,
            Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        );
        assert_eq!(stored.bytes_loaded, data.len() as i64);
    }

    #[tokio::test]
    async fn cancel_mid_run_keeps_part_and_resume_continues_from_loaded_offset() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(1024 * 1024);
        let server =
            FixtureServer::with_throttle(data.clone(), false, 16 * 1024, Duration::from_millis(1));
        let events = EventBus::new(512);
        let clock = FixedClock::shared(20_000);
        let folder = home.path("dl");
        let cancel = CancellationToken::new();
        let loaded_seen = Arc::new(AtomicU64::new(0));
        let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(2)).1;
        deps.progress_hook = Some({
            let cancel = cancel.clone();
            let clock = clock.clone();
            let loaded_seen = loaded_seen.clone();
            Arc::new(move |progress: LinkProgress| {
                let n = loaded_seen.load(Ordering::SeqCst);
                if n == 0 && progress.bytes_loaded > 0 {
                    loaded_seen.store(progress.bytes_loaded as u64, Ordering::SeqCst);
                    clock.advance_ms(300);
                    cancel.cancel();
                }
            })
        });
        let deps = Arc::new(deps);
        let mut link = direct_link(&server.url("file.bin"), data.len() as u64);
        link.hash_info = Some(sha256_info(&data, true));
        let store = deps.store.clone().unwrap();
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps.clone(),
            cancel.clone(),
        )
        .await;
        let stopped_bytes = match &result.outcome {
            TaskOutcome::Stopped { bytes_loaded } => *bytes_loaded,
            other => panic!("expected stopped, got {other:?}"),
        };
        assert!(stopped_bytes > 0 && stopped_bytes < data.len() as u64);
        let ranges = result.ranges.clone().expect("partial ranges kept");
        assert_eq!(
            ranges.iter().map(|(s, e)| e - s).sum::<u64>(),
            stopped_bytes
        );
        assert!(folder.join("file.bin.part").exists());
        assert!(folder.join("file.bin.part.resume.json").exists());
        assert!(!folder.join("file.bin").exists());
        assert_eq!(result.link.bytes_loaded, stopped_bytes as i64);
        assert!(result.link.final_state.is_none());
        assert_eq!(
            store.get_link_resume_ranges(result.link.id).unwrap(),
            Some(ranges.clone())
        );
        let first_requests = server.requests();
        assert_eq!(first_requests.len(), 1);
        assert_eq!(first_requests[0].range_start(), Some(0));
        server.clear_requests();
        let bytes_before = server.bytes_sent();

        // Restart with fresh deps and the persisted link state + range hint.
        let stored_link = store.get_link(result.link.id).unwrap().unwrap();
        let resume_hint = store.get_link_resume_ranges(result.link.id).unwrap();
        let mut deps2 = task_deps(&home, events.clone(), clock.clone(), base_config(2)).1;
        deps2.store = Some(store.clone());
        let deps2 = Arc::new(deps2);
        let mut input = direct_input(stored_link, folder.clone());
        input.resume_hint = resume_hint;
        let result2 = run_link_task(input, deps2, CancellationToken::new()).await;
        match &result2.outcome {
            TaskOutcome::Finished {
                final_state,
                bytes_loaded,
                ..
            } => {
                assert_eq!(
                    *final_state,
                    FinalLinkState::FinishedChecksum(HashKind::Sha256)
                );
                assert_eq!(*bytes_loaded, data.len() as u64);
            }
            other => panic!("expected resumed finished, got {other:?}"),
        }
        assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), data);
        let second_requests = server.requests();
        assert!(!second_requests.is_empty());
        assert_eq!(
            second_requests[0].range_start(),
            Some(stopped_bytes),
            "resume must start at loaded offset"
        );
        let remaining = data.len() as u64 - stopped_bytes;
        let chunk = (data.len() as u64).div_ceil(2);
        let phase2 = server.bytes_sent() - bytes_before;
        assert_eq!(phase2, remaining, "no previously written bytes replayed");
        assert!(remaining <= chunk || phase2 <= remaining + chunk);
    }

    #[tokio::test]
    async fn checksum_mismatch_fails_without_rename_and_keeps_part() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(64 * 1024);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(30_000);
        let (store, deps) = task_deps(&home, events, clock, base_config(1));
        let deps = Arc::new(deps);
        let mut link = direct_link(&server.url("file.bin"), data.len() as u64);
        link.hash_info = Some(HashInfo {
            kind: HashKind::Sha256,
            hex: "00".repeat(32),
            trustworthy: true,
            forced: false,
        });
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Failed {
                result,
                final_state,
                wait,
                ..
            } => {
                assert_eq!(*result, CandidateResult::Failed);
                assert_eq!(
                    *final_state,
                    Some(FinalLinkState::FailedChecksum(HashKind::Sha256))
                );
                assert_eq!(*wait, Some(HASH_RETRY_WAIT));
            }
            other => panic!("expected failed checksum, got {other:?}"),
        }
        assert!(!folder.join("file.bin").exists(), "no rename on mismatch");
        assert_eq!(
            std::fs::metadata(folder.join("file.bin.part"))
                .unwrap()
                .len(),
            data.len() as u64
        );
        assert_eq!(
            result.link.final_state,
            Some(FinalLinkState::FailedChecksum(HashKind::Sha256))
        );
        assert_eq!(result.link.bytes_loaded, data.len() as i64);
        let stored = store.get_link(result.link.id).unwrap().unwrap();
        assert_eq!(
            stored.final_state,
            Some(FinalLinkState::FailedChecksum(HashKind::Sha256))
        );
    }

    #[tokio::test]
    async fn disk_full_provider_skips_without_request_or_part_and_maps_reason() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(16 * 1024);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(128);
        let mut sub = events.subscribe();
        let clock = FixedClock::shared(40_000);
        let mut deps = task_deps(&home, events, clock, base_config(1)).1;
        deps.free_space = Arc::new(|_: &Path| Some(10));
        let deps = Arc::new(deps);
        let link = direct_link(&server.url("file.bin"), data.len() as u64);
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Skipped { reason, .. } => assert_eq!(*reason, SkipReason::DiskFull),
            other => panic!("expected disk full skip, got {other:?}"),
        }
        assert!(result.ranges.is_none());
        assert!(!folder.join("file.bin.part").exists());
        assert!(!folder.join("file.bin").exists());
        assert!(server.requests().is_empty(), "no request when disk full");
        assert_eq!(result.link.skip_reason, Some(SkipReason::DiskFull));
        assert_eq!(result.link.status, LinkStatus::empty());
        let mut skip_event = None;
        while let Ok(ev) = sub.try_recv() {
            if ev.topic == topics::DOWNLOADS_SKIPPED {
                skip_event = Some(ev);
            }
        }
        let ev = skip_event.expect("skipped event");
        assert_eq!(ev.payload["skip_reason"], "DISK_FULL");
        assert_eq!(skip_reason_label(SkipReason::DiskFull), "DISK_FULL");
        assert_eq!(
            skip_reason_label(SkipReason::InvalidDestinationPermissionIssue),
            "INVALID_DESTINATION_PERMISSION_ISSUE"
        );
    }

    #[tokio::test]
    async fn file_exists_policies_skip_overwrite_autorename_and_ask() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(4096);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(64);
        let clock = FixedClock::shared(50_000);

        // SKIP_FILE
        {
            let folder = home.path("skip");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("file.bin"), b"old").unwrap();
            let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(1)).1;
            deps.config.if_file_exists = IfFileExistsAction::SkipFile;
            let result = run_link_task(
                direct_input(
                    direct_link(&server.url("file.bin"), data.len() as u64),
                    folder.clone(),
                ),
                Arc::new(deps),
                CancellationToken::new(),
            )
            .await;
            assert!(matches!(
                result.outcome,
                TaskOutcome::Skipped {
                    reason: SkipReason::FileExists,
                    ..
                }
            ));
            assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), b"old");
        }
        // ASK_FOR_EACH_FILE default prompt -> skip
        {
            let folder = home.path("ask-default");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("file.bin"), b"old").unwrap();
            let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(1)).1;
            deps.config.if_file_exists = IfFileExistsAction::AskForEachFile;
            let result = run_link_task(
                direct_input(
                    direct_link(&server.url("file.bin"), data.len() as u64),
                    folder.clone(),
                ),
                Arc::new(deps),
                CancellationToken::new(),
            )
            .await;
            assert!(matches!(
                result.outcome,
                TaskOutcome::Skipped {
                    reason: SkipReason::FileExists,
                    ..
                }
            ));
        }
        // OVERWRITE_FILE
        {
            let folder = home.path("overwrite");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("file.bin"), b"old").unwrap();
            let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(1)).1;
            deps.config.if_file_exists = IfFileExistsAction::OverwriteFile;
            let result = run_link_task(
                direct_input(
                    direct_link(&server.url("file.bin"), data.len() as u64),
                    folder.clone(),
                ),
                Arc::new(deps),
                CancellationToken::new(),
            )
            .await;
            assert!(matches!(result.outcome, TaskOutcome::Finished { .. }));
            assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), data);
        }
        // AUTO_RENAME -> "file (1).bin"
        {
            let folder = home.path("rename");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("file.bin"), b"old").unwrap();
            let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(1)).1;
            deps.config.if_file_exists = IfFileExistsAction::AutoRename;
            let result = run_link_task(
                direct_input(
                    direct_link(&server.url("file.bin"), data.len() as u64),
                    folder.clone(),
                ),
                Arc::new(deps),
                CancellationToken::new(),
            )
            .await;
            match &result.outcome {
                TaskOutcome::Finished { final_path, .. } => {
                    assert_eq!(final_path.file_name().unwrap(), "file (1).bin");
                }
                other => panic!("expected finished rename, got {other:?}"),
            }
            assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), b"old");
            assert_eq!(std::fs::read(folder.join("file (1).bin")).unwrap(), data);
        }
        // ASK_FOR_EACH_FILE with prompt returning overwrite
        {
            let folder = home.path("ask-overwrite");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("file.bin"), b"old").unwrap();
            let mut deps = task_deps(&home, events.clone(), clock.clone(), base_config(1)).1;
            deps.config.if_file_exists = IfFileExistsAction::AskForEachFile;
            deps.exists_prompt =
                Arc::new(|_: &Path, _: IfFileExistsAction| IfFileExistsAction::OverwriteFile);
            let result = run_link_task(
                direct_input(
                    direct_link(&server.url("file.bin"), data.len() as u64),
                    folder.clone(),
                ),
                Arc::new(deps),
                CancellationToken::new(),
            )
            .await;
            assert!(matches!(result.outcome, TaskOutcome::Finished { .. }));
            assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), data);
        }
    }

    #[tokio::test]
    async fn range_ignore_falls_back_to_sequential_and_clears_resumeable() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(128 * 1024);
        let server = FixtureServer::start(data.clone(), true);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(60_000);
        // resumeable source but server ignores Range -> 200 fallback
        let deps = Arc::new(task_deps(&home, events.clone(), clock.clone(), base_config(2)).1);
        let mut link = direct_link(&server.url("file.bin"), data.len() as u64);
        link.resumeable = Some(true);
        link.chunks = 2;
        let folder = home.path("fallback");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(result.outcome, TaskOutcome::Finished { .. }));
        assert_eq!(std::fs::read(folder.join("file.bin")).unwrap(), data);
        assert_eq!(result.link.resumeable, Some(false));
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "fallback consumes the 200 body");
        assert_eq!(
            requests[0].range_start(),
            Some(0),
            "initial attempt sent Range"
        );
        // resumeable=false source -> no Range header at all
        server.clear_requests();
        let mut link2 = direct_link(&server.url("file.bin"), data.len() as u64);
        link2.resumeable = Some(false);
        let folder2 = home.path("norange");
        let mut deps2 = task_deps(&home, events.clone(), clock.clone(), base_config(2)).1;
        deps2.config.if_file_exists = IfFileExistsAction::OverwriteFile;
        let result2 = run_link_task(
            direct_input(link2, folder2.clone()),
            Arc::new(deps2),
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(result2.outcome, TaskOutcome::Finished { .. }));
        assert_eq!(std::fs::read(folder2.join("file.bin")).unwrap(), data);
        let requests2 = server.requests();
        assert_eq!(requests2.len(), 1);
        assert_eq!(
            requests2[0].range, None,
            "no Range header for non-resumeable"
        );
        assert_eq!(result2.link.resumeable, Some(false));
    }

    struct TestPlugin {
        id: PluginId,
        spec: DownloadableSpec,
        error: Option<PluginError>,
    }

    #[async_trait::async_trait]
    impl HostPlugin for TestPlugin {
        fn id(&self) -> &PluginId {
            &self.id
        }
        fn features(&self) -> PluginFeatures {
            PluginFeatures::GENERIC
        }
        async fn check_link(
            &self,
            _link: &mut DownloadLink,
            _account: Option<&AccountHandle>,
            _cx: &PluginContext,
        ) -> Result<Availability, PluginError> {
            Ok(Availability::Online)
        }
        async fn handle_free(
            &self,
            _link: &mut DownloadLink,
            _cx: &PluginContext,
        ) -> Result<DownloadableSpec, PluginError> {
            match &self.error {
                Some(err) => Err(err.clone()),
                None => Ok(self.spec.clone()),
            }
        }
        async fn handle_premium(
            &self,
            link: &mut DownloadLink,
            _account: &AccountHandle,
            cx: &PluginContext,
        ) -> Result<DownloadableSpec, PluginError> {
            self.handle_free(link, cx).await
        }
    }

    fn plugin_ctx(plugin_id: &PluginId, clock: SharedClock, temp_dir: PathBuf) -> PluginContext {
        PluginContext::new(
            plugin_id.clone(),
            PluginEnvironment::Download,
            Arc::new(HttpEngine::reqwest()),
            Arc::new(MemoryPluginConfigStore::new()),
            clock,
            temp_dir,
        )
    }

    #[tokio::test]
    async fn plugin_handle_spec_downloads_and_errors_classify() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(32 * 1024);
        let server = FixtureServer::start(data.clone(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(70_000);
        let deps = Arc::new(task_deps(&home, events, clock.clone(), base_config(1)).1);
        let id = PluginId::hoster("testplugin");
        let mut spec = DownloadableSpec::new(server.url("file.bin"));
        spec.filename = Some("plugin.bin".to_string());
        spec.size = Some(data.len() as i64);
        spec.resumeable = false;
        spec.max_chunks = 1;
        spec.hash_info = Some(sha256_info(&data, true));
        let plugin: Arc<dyn HostPlugin> = Arc::new(TestPlugin {
            id: id.clone(),
            spec: spec.clone(),
            error: None,
        });
        let cx = Arc::new(plugin_ctx(&id, clock.clone(), home.path("tmp")));
        let mut link = DownloadLink::new(
            LinkId(7),
            PackageId(1),
            server.url("file.bin"),
            id.clone(),
            10,
        );
        link.size = Some(data.len() as i64);
        let folder = home.path("dl");
        let input = TaskInput {
            link,
            folder: folder.clone(),
            plugin: Some(plugin),
            plugin_ctx: Some(cx),
            account: None,
            resume_hint: None,
        };
        let result = run_link_task(input, deps.clone(), CancellationToken::new()).await;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                final_state,
                ..
            } => {
                assert_eq!(final_path, &folder.join("plugin.bin"));
                assert_eq!(
                    *final_state,
                    FinalLinkState::FinishedChecksum(HashKind::Sha256)
                );
            }
            other => panic!("expected plugin download finished, got {other:?}"),
        }
        assert_eq!(result.link.final_filename.as_deref(), Some("plugin.bin"));

        // temp unavailable plugin error -> retryable FileUnavailable 30 min
        let plugin_err: Arc<dyn HostPlugin> = Arc::new(TestPlugin {
            id: id.clone(),
            spec: spec.clone(),
            error: Some(PluginError::temp_unavailable("later")),
        });
        let cx2 = Arc::new(plugin_ctx(&id, clock.clone(), home.path("tmp")));
        let link2 = DownloadLink::new(LinkId(8), PackageId(1), server.url("x.bin"), id.clone(), 10);
        let folder2 = home.path("err");
        let result2 = run_link_task(
            TaskInput {
                link: link2,
                folder: folder2.clone(),
                plugin: Some(plugin_err),
                plugin_ctx: Some(cx2),
                account: None,
                resume_hint: None,
            },
            deps.clone(),
            CancellationToken::new(),
        )
        .await;
        match &result2.outcome {
            TaskOutcome::Failed {
                result,
                final_state,
                wait,
                ..
            } => {
                assert_eq!(*result, CandidateResult::FileUnavailable);
                assert_eq!(*final_state, None);
                assert_eq!(*wait, Some(TEMPO_UNAVAILABLE_WAIT_30));
            }
            other => panic!("expected temp unavailable failed, got {other:?}"),
        }
        assert!(!folder2.join("x.bin").exists());

        // plugin defect -> terminal PluginDefect with no auto retry
        let plugin_defect: Arc<dyn HostPlugin> = Arc::new(TestPlugin {
            id: id.clone(),
            spec,
            error: Some(PluginError::defect("boom")),
        });
        let cx3 = Arc::new(plugin_ctx(&id, clock, home.path("tmp")));
        let link3 = DownloadLink::new(LinkId(9), PackageId(1), server.url("y.bin"), id, 10);
        let result3 = run_link_task(
            TaskInput {
                link: link3,
                folder: home.path("defect"),
                plugin: Some(plugin_defect),
                plugin_ctx: Some(cx3),
                account: None,
                resume_hint: None,
            },
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result3.outcome {
            TaskOutcome::Failed {
                result,
                final_state,
                wait,
                ..
            } => {
                assert_eq!(*result, CandidateResult::PluginDefect);
                assert_eq!(*final_state, Some(FinalLinkState::PluginDefect));
                assert_eq!(*wait, None);
            }
            other => panic!("expected plugin defect, got {other:?}"),
        }
        assert_eq!(result3.link.final_state, Some(FinalLinkState::PluginDefect));
        let _ = SeqIdGen::seeded(1);
    }

    #[tokio::test]
    async fn hls_master_selects_highest_bandwidth_and_concatenates_segments_in_order() {
        let home = TempHome::new().unwrap();
        let seg_one = b"SEG-ONE".to_vec();
        let seg_two = b"SEG-TWO".to_vec();
        let seg1 = FixtureServer::start(seg_one.clone(), false);
        let seg2 = FixtureServer::start(seg_two.clone(), false);
        let hi_playlist = format!(
            "#EXTM3U\n#EXTINF:1.0,\n{}\n#EXTINF:1.0,\n{}\n#EXT-X-ENDLIST\n",
            seg1.url("seg1.js"),
            seg2.url("seg2.js")
        );
        let hi = FixtureServer::start(hi_playlist.into_bytes(), false);
        let lo_seg = FixtureServer::start(b"LOW".to_vec(), false);
        let lo_playlist = format!(
            "#EXTM3U\n#EXTINF:1.0,\n{}\n#EXT-X-ENDLIST\n",
            lo_seg.url("low.js")
        );
        let lo = FixtureServer::start(lo_playlist.into_bytes(), false);
        let master_text = format!(
            "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100000\n{}\n#EXT-X-STREAM-INF:BANDWIDTH=3000000\n{}\n",
            lo.url("low.m3u8"),
            hi.url("high.m3u8")
        );
        let master = FixtureServer::start(master_text.into_bytes(), false);
        let events = EventBus::new(256);
        let mut rx = events.subscribe();
        let clock = FixedClock::shared(80_000);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&master.url("master.m3u8"), 0);
        link.name = "video.ts".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                bytes_loaded,
                ..
            } => {
                assert_eq!(final_path, &folder.join("video.mp4"));
                assert_eq!(*bytes_loaded, 14);
            }
            other => panic!("expected finished HLS download, got {other:?}"),
        }
        let mut expected = seg_one;
        expected.extend_from_slice(&seg_two);
        assert_eq!(std::fs::read(folder.join("video.mp4")).unwrap(), expected);
        assert!(!folder.join("video.mp4.part").exists());
        assert!(!folder.join("video.ts").exists());
        assert_eq!(hi.requests().len(), 1);
        assert!(
            lo.requests().is_empty(),
            "lower bandwidth variant must not be fetched"
        );
        assert!(lo_seg.requests().is_empty());
        assert_eq!(result.link.resumeable, Some(false));
        let mut final_progress = None;
        while let Ok(ev) = rx.try_recv() {
            if ev.topic == topics::DOWNLOADS_PROGRESS {
                final_progress = Some(ev);
            }
        }
        let ev = final_progress.expect("progress event");
        assert_eq!(ev.payload["bytes_loaded"], 14);
        assert_eq!(ev.payload["bytes_total"], 14);
    }

    #[tokio::test]
    async fn hls_ext_x_map_init_segment_is_prepended_from_m3u8_virtual_spec_url() {
        let home = TempHome::new().unwrap();
        let init_data = b"INIT".to_vec();
        let seg_data = b"FRAME".to_vec();
        let init = FixtureServer::start(init_data.clone(), false);
        let seg = FixtureServer::start(seg_data.clone(), false);
        let variant_text = format!(
            "#EXTM3U\n#EXT-X-MAP:URI=\"{}\"\n#EXTINF:1.0,\n{}\n#EXT-X-ENDLIST\n",
            init.url("init.mp4"),
            seg.url("seg1.m4s")
        );
        let variant = FixtureServer::start(variant_text.into_bytes(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(81_000);
        let deps = Arc::new(task_deps(&home, events, clock.clone(), base_config(1)).1);
        let id = PluginId::hoster("testplugin");
        let mut spec = DownloadableSpec::new(format!("m3u8://{}", variant.url("variant.m3u8")));
        spec.filename = Some("video.ts".to_string());
        spec.resumeable = false;
        let plugin: Arc<dyn HostPlugin> = Arc::new(TestPlugin {
            id: id.clone(),
            spec,
            error: None,
        });
        let cx = Arc::new(plugin_ctx(&id, clock, home.path("tmp")));
        let link = DownloadLink::new(
            LinkId(11),
            PackageId(1),
            "https://vidara.test/v/abc".to_string(),
            id,
            10,
        );
        let folder = home.path("dl");
        let result = run_link_task(
            TaskInput {
                link,
                folder: folder.clone(),
                plugin: Some(plugin),
                plugin_ctx: Some(cx),
                account: None,
                resume_hint: None,
            },
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                bytes_loaded,
                ..
            } => {
                assert_eq!(final_path, &folder.join("video.mp4"));
                assert_eq!(*bytes_loaded, 9);
            }
            other => panic!("expected finished HLS init download, got {other:?}"),
        }
        let mut expected = init_data;
        expected.extend_from_slice(&seg_data);
        assert_eq!(std::fs::read(folder.join("video.mp4")).unwrap(), expected);
        assert_eq!(init.requests().len(), 1);
        assert_eq!(seg.requests().len(), 1);
    }

    #[tokio::test]
    async fn hls_encrypted_playlist_fails_with_clear_message_and_no_final_file() {
        let home = TempHome::new().unwrap();
        let playlist = FixtureServer::start(
            b"#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\n#EXTINF:1.0,\nseg.ts\n#EXT-X-ENDLIST\n"
                .to_vec(),
            false,
        );
        let events = EventBus::new(128);
        let clock = FixedClock::shared(82_000);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&playlist.url("encrypted.m3u8"), 0);
        link.name = "video.ts".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Failed { message, .. } => {
                assert!(
                    message.to_ascii_lowercase().contains("encrypted"),
                    "clear failure message: {message}"
                );
                assert!(message.contains("AES-128"), "method in message: {message}");
            }
            other => panic!("expected failed encrypted HLS, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert_eq!(playlist.requests().len(), 1);
    }

    #[tokio::test]
    async fn hls_non_2xx_segment_fails_with_status_and_no_final_file() {
        let home = TempHome::new().unwrap();
        let segment = FixtureServer::status(404);
        let playlist_text = format!(
            "#EXTM3U\n#EXTINF:1.0,\n{}\n#EXT-X-ENDLIST\n",
            segment.url("missing.ts")
        );
        let playlist = FixtureServer::start(playlist_text.into_bytes(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(83_000);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&playlist.url("master.m3u8"), 0);
        link.name = "video.ts".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Failed {
                result: candidate,
                message,
                ..
            } => {
                assert_eq!(*candidate, CandidateResult::OfflineTrusted);
                assert!(message.contains("404"), "status in message: {message}");
            }
            other => panic!("expected failed non-2xx segment, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert_eq!(segment.requests().len(), 1);
    }

    #[tokio::test]
    async fn hls_cancel_mid_segment_stops_and_keeps_part_without_final_file() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(512 * 1024);
        let segment =
            FixtureServer::with_throttle(data.clone(), false, 16 * 1024, Duration::from_millis(1));
        let playlist_text = format!(
            "#EXTM3U\n#EXTINF:1.0,\n{}\n#EXT-X-ENDLIST\n",
            segment.url("seg.ts")
        );
        let playlist = FixtureServer::start(playlist_text.into_bytes(), false);
        let events = EventBus::new(512);
        let clock = FixedClock::shared(84_000);
        let cancel = CancellationToken::new();
        let mut deps = task_deps(&home, events, clock, base_config(1)).1;
        deps.progress_hook = Some({
            let cancel = cancel.clone();
            Arc::new(move |progress: LinkProgress| {
                if progress.bytes_loaded > 0 {
                    cancel.cancel();
                }
            })
        });
        let deps = Arc::new(deps);
        let mut link = direct_link(&playlist.url("cancel.m3u8"), 0);
        link.name = "video.ts".to_string();
        let folder = home.path("dl");
        let result = run_link_task(direct_input(link, folder.clone()), deps, cancel).await;
        match &result.outcome {
            TaskOutcome::Stopped { bytes_loaded } => {
                assert!(*bytes_loaded > 0 && *bytes_loaded < data.len() as u64);
            }
            other => panic!("expected stopped HLS download, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert!(folder.join("video.mp4.part").exists());
    }

    #[tokio::test]
    async fn dash_segment_template_selects_highest_bandwidth_and_concatenates_init_then_segments() {
        let home = TempHome::new().unwrap();
        let init_data = b"DASH-INIT".to_vec();
        let seg_data = b"DASH-SEG".to_vec();
        let init_server = FixtureServer::start(init_data.clone(), false);
        let seg_server = FixtureServer::start(seg_data.clone(), false);
        let low_server = FixtureServer::start(b"LOW".to_vec(), false);
        let mpd_text = format!(
            r#"<MPD type="static" mediaPresentationDuration="PT4S">
  <Period>
    <AdaptationSet>
      <Representation id="low" bandwidth="500000">
        <SegmentTemplate duration="2000" timescale="1000" startNumber="3" media="{}"/>
      </Representation>
      <Representation id="high" bandwidth="2000000">
        <SegmentTemplate duration="2000" timescale="1000" startNumber="3" initialization="{}" media="{}"/>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#,
            low_server.url("low-$Number$.m4s"),
            init_server.url("init-$RepresentationID$-$Bandwidth$.mp4"),
            seg_server.url("seg-$Number%03d$.m4s"),
        );
        let manifest = FixtureServer::start(mpd_text.into_bytes(), false);
        let events = EventBus::new(256);
        let mut rx = events.subscribe();
        let clock = FixedClock::shared(85_000);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&manifest.url("manifest.mpd"), 0);
        link.name = "video.mp4".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        let final_len = (init_data.len() + seg_data.len() * 2) as u64;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                bytes_loaded,
                ..
            } => {
                assert_eq!(final_path, &folder.join("video.mp4"));
                assert_eq!(*bytes_loaded, final_len);
            }
            other => panic!("expected finished DASH download, got {other:?}"),
        }
        let mut expected = init_data;
        expected.extend_from_slice(&seg_data);
        expected.extend_from_slice(&seg_data);
        assert_eq!(std::fs::read(folder.join("video.mp4")).unwrap(), expected);
        assert!(!folder.join("video.mp4.part").exists());
        assert_eq!(result.link.resumeable, Some(false));
        assert_eq!(init_server.requests().len(), 1);
        assert_eq!(init_server.requests()[0].path, "/init-high-2000000.mp4");
        let seg_requests = seg_server.requests();
        assert_eq!(seg_requests.len(), 2);
        assert!(
            seg_requests[0].path.ends_with("seg-003.m4s"),
            "first segment path: {:?}",
            seg_requests[0].path
        );
        assert!(
            seg_requests[1].path.ends_with("seg-004.m4s"),
            "second segment path: {:?}",
            seg_requests[1].path
        );
        assert!(
            low_server.requests().is_empty(),
            "lower bandwidth representation must not be fetched"
        );
        let mut final_progress = None;
        while let Ok(ev) = rx.try_recv() {
            if ev.topic == topics::DOWNLOADS_PROGRESS {
                final_progress = Some(ev);
            }
        }
        let ev = final_progress.expect("progress event");
        assert_eq!(ev.payload["bytes_loaded"], final_len);
        assert_eq!(ev.payload["bytes_total"], final_len);
    }

    #[tokio::test]
    async fn dash_segment_list_concatenates_initialization_and_segments_from_dash_virtual_spec() {
        let home = TempHome::new().unwrap();
        let init_data = b"LIST-INIT".to_vec();
        let seg1_data = b"LIST-SEG1".to_vec();
        let seg2_data = b"LIST-SEG2".to_vec();
        let init = FixtureServer::start(init_data.clone(), false);
        let seg1 = FixtureServer::start(seg1_data.clone(), false);
        let seg2 = FixtureServer::start(seg2_data.clone(), false);
        let mpd_text = format!(
            r#"<MPD type="static" mediaPresentationDuration="PT2S">
  <Period>
    <AdaptationSet>
      <Representation id="v" bandwidth="1000">
        <SegmentList>
          <Initialization sourceURL="{}"/>
          <SegmentURL media="{}"/>
          <SegmentURL media="{}"/>
        </SegmentList>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#,
            init.url("init.mp4"),
            seg1.url("seg1.m4s"),
            seg2.url("seg2.m4s"),
        );
        let manifest = FixtureServer::start(mpd_text.into_bytes(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(86_000);
        let deps = Arc::new(task_deps(&home, events, clock.clone(), base_config(1)).1);
        let id = PluginId::hoster("testplugin");
        let mut spec = DownloadableSpec::new(format!("dash://{}", manifest.url("manifest.mpd")));
        spec.filename = Some("video".to_string());
        spec.resumeable = false;
        let plugin: Arc<dyn HostPlugin> = Arc::new(TestPlugin {
            id: id.clone(),
            spec,
            error: None,
        });
        let cx = Arc::new(plugin_ctx(&id, clock, home.path("tmp")));
        let mut link = DownloadLink::new(
            LinkId(12),
            PackageId(1),
            "https://vidara.test/v/abc".to_string(),
            id,
            10,
        );
        link.name = "video".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            TaskInput {
                link,
                folder: folder.clone(),
                plugin: Some(plugin),
                plugin_ctx: Some(cx),
                account: None,
                resume_hint: None,
            },
            deps,
            CancellationToken::new(),
        )
        .await;
        let final_len = (init_data.len() + seg1_data.len() + seg2_data.len()) as u64;
        match &result.outcome {
            TaskOutcome::Finished {
                final_path,
                bytes_loaded,
                ..
            } => {
                assert_eq!(final_path, &folder.join("video.mp4"));
                assert_eq!(*bytes_loaded, final_len);
            }
            other => panic!("expected finished DASH list download, got {other:?}"),
        }
        let mut expected = init_data;
        expected.extend_from_slice(&seg1_data);
        expected.extend_from_slice(&seg2_data);
        assert_eq!(std::fs::read(folder.join("video.mp4")).unwrap(), expected);
        assert_eq!(manifest.requests().len(), 1);
        assert_eq!(init.requests().len(), 1);
        assert_eq!(seg1.requests().len(), 1);
        assert_eq!(seg2.requests().len(), 1);
    }

    #[tokio::test]
    async fn dash_dynamic_manifest_fails_with_clear_message_and_no_final_file() {
        let home = TempHome::new().unwrap();
        let mpd_text = r#"<MPD type="dynamic" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentList><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet></Period></MPD>"#;
        let manifest = FixtureServer::start(mpd_text.as_bytes().to_vec(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(87_000);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&manifest.url("manifest.mpd"), 0);
        link.name = "video.mp4".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Failed { message, .. } => {
                assert!(
                    message.contains("dynamic"),
                    "clear failure message: {message}"
                );
            }
            other => panic!("expected failed dynamic DASH, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert_eq!(manifest.requests().len(), 1);
    }

    #[tokio::test]
    async fn dash_segment_base_only_fails_with_clear_message_and_no_final_file() {
        let home = TempHome::new().unwrap();
        let mpd_text = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentBase indexRange="0-100"/></Representation></AdaptationSet></Period></MPD>"#;
        let manifest = FixtureServer::start(mpd_text.as_bytes().to_vec(), false);
        let events = EventBus::new(128);
        let clock = FixedClock::shared(87_500);
        let deps = Arc::new(task_deps(&home, events, clock, base_config(1)).1);
        let mut link = direct_link(&manifest.url("manifest.mpd"), 0);
        link.name = "video.mp4".to_string();
        let folder = home.path("dl");
        let result = run_link_task(
            direct_input(link, folder.clone()),
            deps,
            CancellationToken::new(),
        )
        .await;
        match &result.outcome {
            TaskOutcome::Failed { message, .. } => {
                assert!(
                    message.contains("SegmentBase"),
                    "clear failure message: {message}"
                );
            }
            other => panic!("expected failed SegmentBase DASH, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert_eq!(manifest.requests().len(), 1);
    }

    #[tokio::test]
    async fn dash_cancel_mid_segment_stops_and_keeps_part_without_final_file() {
        let home = TempHome::new().unwrap();
        let data = pattern_bytes(512 * 1024);
        let segment =
            FixtureServer::with_throttle(data.clone(), false, 16 * 1024, Duration::from_millis(1));
        let mpd_text = format!(
            r#"<MPD type="static" mediaPresentationDuration="PT2S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentList><SegmentURL media="{}"/></SegmentList></Representation></AdaptationSet></Period></MPD>"#,
            segment.url("seg.m4s")
        );
        let manifest = FixtureServer::start(mpd_text.into_bytes(), false);
        let events = EventBus::new(512);
        let clock = FixedClock::shared(88_000);
        let cancel = CancellationToken::new();
        let mut deps = task_deps(&home, events, clock, base_config(1)).1;
        deps.progress_hook = Some({
            let cancel = cancel.clone();
            Arc::new(move |progress: LinkProgress| {
                if progress.bytes_loaded > 0 {
                    cancel.cancel();
                }
            })
        });
        let deps = Arc::new(deps);
        let mut link = direct_link(&manifest.url("cancel.mpd"), 0);
        link.name = "video.mp4".to_string();
        let folder = home.path("dl");
        let result = run_link_task(direct_input(link, folder.clone()), deps, cancel).await;
        match &result.outcome {
            TaskOutcome::Stopped { bytes_loaded } => {
                assert!(*bytes_loaded > 0 && *bytes_loaded < data.len() as u64);
            }
            other => panic!("expected stopped DASH download, got {other:?}"),
        }
        assert!(!folder.join("video.mp4").exists());
        assert!(folder.join("video.mp4.part").exists());
    }

    const TEMPO_UNAVAILABLE_WAIT_30: Duration = Duration::from_secs(30 * 60);
}

fn chunk_size(total: u64, chunks: u32) -> u64 {
    let chunks = u64::from(chunks.max(1));
    total.div_ceil(chunks).max(1)
}

fn split_pieces(missing: &[(u64, u64)], chunk_size: u64) -> Vec<(u64, u64)> {
    let mut pieces = Vec::new();
    for &(start, end) in missing {
        let mut pos = start;
        while pos < end {
            let boundary = ((pos / chunk_size) + 1).saturating_mul(chunk_size).min(end);
            pieces.push((pos, boundary));
            pos = boundary;
        }
    }
    pieces
}

fn apply_outcome(
    link: &mut DownloadLink,
    outcome: &TaskOutcome,
    ranges: Option<&[(u64, u64)]>,
    deps: &TaskDeps,
) {
    let now = deps.clock.now_ms();
    match outcome {
        TaskOutcome::Finished {
            final_path,
            final_state,
            bytes_loaded,
            ..
        } => {
            link.final_state = Some(*final_state);
            link.status = LinkStatus::FINISHED;
            link.finished_at = Some(now);
            link.verified_size = Some(*bytes_loaded as i64);
            link.bytes_loaded = *bytes_loaded as i64;
            link.skip_reason = None;
            link.conditional_skip = None;
            link.status_info = LinkStatusInfo::default();
            if let Some(name) = final_path.file_name().and_then(|n| n.to_str()) {
                link.final_filename = Some(name.to_string());
            }
        }
        TaskOutcome::Stopped { bytes_loaded } => {
            link.bytes_loaded = *bytes_loaded as i64;
            link.status = LinkStatus::empty();
            link.status_info.error_message = None;
            link.conditional_skip = None;
        }
        TaskOutcome::Skipped { reason, message } => {
            link.skip_reason = Some(*reason);
            link.conditional_skip = None;
            link.status = LinkStatus::empty();
            link.status_info = LinkStatusInfo {
                value: 0,
                retry_count: link.status_info.retry_count,
                status_text: Some(skip_reason_label(*reason).to_string()),
                error_message: Some(message.clone()),
            };
        }
        TaskOutcome::Failed {
            result,
            final_state,
            message,
            bytes_loaded,
            ..
        } => {
            link.bytes_loaded = *bytes_loaded as i64;
            link.status = status_for_result(*result);
            link.status_info = LinkStatusInfo {
                value: 0,
                retry_count: link.status_info.retry_count,
                status_text: None,
                error_message: Some(message.clone()),
            };
            match final_state {
                Some(state) => {
                    link.final_state = Some(*state);
                    link.finished_at = Some(now);
                    link.skip_reason = None;
                    link.conditional_skip = None;
                }
                None => {
                    link.skip_reason = None;
                    link.conditional_skip = None;
                }
            }
        }
    }
    link.modified = now;
    if let Some(store) = &deps.store {
        if let Err(err) = store.upsert_link(link) {
            tracing::warn!(error = %err, "failed to persist link state");
        }
        if let Err(err) =
            store.update_link_progress(link.id, link.bytes_loaded, link.status, ranges)
        {
            tracing::warn!(error = %err, "failed to persist link progress");
        }
    }
}

fn emit_final(deps: &TaskDeps, link: &DownloadLink, outcome: &TaskOutcome) {
    let ts_ms = deps.clock.now_ms();
    match outcome {
        TaskOutcome::Finished {
            final_path,
            final_state,
            hash,
            bytes_loaded,
        } => {
            deps.events.publish_simple(
                topics::DOWNLOADS_FINISHED,
                json!({
                    "link_id": link.id.0,
                    "package_id": link.package_id.0,
                    "final_path": final_path.to_string_lossy(),
                    "final_state": final_state.as_storage_str(),
                    "hash": hash.map(HashKind::as_str),
                    "hash_info": link.hash_info,
                    "archive_hint": serde_json::Value::Null,
                    "bytes_loaded": bytes_loaded,
                    "ts_ms": ts_ms,
                }),
            );
        }
        TaskOutcome::Stopped { .. } => {}
        TaskOutcome::Skipped { reason, message } => {
            deps.events.publish_simple(
                topics::DOWNLOADS_SKIPPED,
                json!({
                    "link_id": link.id.0,
                    "package_id": link.package_id.0,
                    "skip_reason": skip_reason_label(*reason),
                    "message": message,
                    "ts_ms": ts_ms,
                }),
            );
        }
        TaskOutcome::Failed {
            result,
            final_state,
            wait,
            message,
            bytes_loaded,
        } => {
            if final_state.is_none() {
                if let Some(wait) = wait {
                    deps.events.publish_simple(
                        topics::DOWNLOADS_RETRY_WAIT,
                        json!({
                            "link_id": link.id.0,
                            "package_id": link.package_id.0,
                            "result": result,
                            "wait_ms": wait.as_millis() as u64,
                            "ts_ms": ts_ms,
                        }),
                    );
                }
            }
            deps.events.publish_simple(
                topics::DOWNLOADS_FAILED,
                json!({
                    "link_id": link.id.0,
                    "package_id": link.package_id.0,
                    "result": result,
                    "status_bits": link.status.bits(),
                    "final_state": final_state.map(|s| s.as_storage_str()),
                    "message": message,
                    "bytes_loaded": bytes_loaded,
                    "ts_ms": ts_ms,
                }),
            );
        }
    }
}
