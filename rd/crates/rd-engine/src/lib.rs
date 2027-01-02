//! Download engine: list ownership, watchdog scheduler, candidate classification,
//! byte-range resume, speed limiting, checksum verification and single-link pipeline
//! (docs/rust-gpui/06-download-engine.md).

pub mod candidate;
pub mod checksum;
pub mod dash;
pub mod hls;
pub mod limiter;
pub mod list;
pub mod mirror;
pub mod ranges;
pub mod service;
pub mod task;
pub mod watchdog;

#[cfg(test)]
mod test_support;

pub use candidate::{
    classify_final_state, classify_http_error, classify_result, is_offline_http_error,
    status_for_result, BlockingOutcome, CandidateHistory, HistoryEntry, CONNECTION_LOSS_WAIT,
    HASH_RETRY_WAIT, HOSTER_UNAVAILABLE_WAIT, IP_BLOCKED_WAIT, NETWORK_ISSUES_WAIT,
    RETRY_ESCALATION_THRESHOLD, TEMP_UNAVAILABLE_WAIT,
};
pub use checksum::{compute_bytes_hash, verify_file, ChecksumError, ChecksumOutcome, Checksummer};
pub use limiter::{LimiterCancelled, SpeedLimiter, SpeedSnapshot};
pub use list::{
    AddLinks, AddLinksResult, DownloadListHandle, DownloadListService, LinkProvider, ListDeps,
    ListPersistence, ListSnapshot, NewLink, NewPackage, RangeUpdate, StorePersistence,
    STRUCTURAL_FLUSH_DELAY,
};
pub use mirror::{apply_mirror_finalization, find_mirror, is_mirror, MirrorConfig};
pub use ranges::{RangeError, RangeSet};
pub use service::{DownloadEngine, EngineDeps, EngineHandle, EngineJoin};
pub use task::{
    run_link_task, skip_reason_label, ExistsPrompt, FreeSpaceProvider, LinkProgress,
    LinkTaskResult, SkipExistsPrompt, StatvfsFreeSpace, TaskConfig, TaskDeps, TaskInput,
    TaskOutcome, UnknownFreeSpace, DEFAULT_BUFFER_BYTES, DEFAULT_FORCED_FREE_SPACE,
    DEFAULT_PROGRESS_EMIT_INTERVAL_MS, DEFAULT_RESUME_SAVE_INTERVAL_MS, RESUME_SCHEMA_VERSION,
};
pub use watchdog::{
    ActiveSummary, DomainDecision, DomainGate, DownloadWatchdog, NoDomainGate, SignalSink,
    WatchdogConfig, WatchdogDeps, WatchdogHandle, WatchdogSignal, WatchdogSnapshot, WatchdogState,
};
