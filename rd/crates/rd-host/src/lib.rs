//! Host composition root for RDownloader: shared CLI grammar, single-instance
//! guard, service assembly and graceful shutdown (docs/rust-gpui/03 §6.3 §6.8,
//! 17 §7, 21 §3 task 9).
//!
//! Both binaries (`rdownloader` and `rd-daemon`) share this crate so the runtime
//! graph and CLI semantics stay identical.

pub mod account_checker;
pub mod api;
pub mod builder;
pub mod cli;
pub mod instance;
pub mod trash;

pub use builder::{
    config_summary, crate_versions, resolve_home, snapshot_link_count, DownloadCleanup, GateState,
    Gates, GrabberCleanup, Host, HostError, HostHandle, HostSnapshot, RuntimeBuilder,
    ShutdownReport,
};
pub use cli::{
    apply_config, is_container_path, parse_daemon_from, parse_for, parse_from, Cli, CliAction,
    CliCommand, CliError, ConfigAssignment, EXIT_CONFIG, EXIT_OK, EXIT_USAGE,
};
pub use instance::{
    clear_stale_ipc, read_ipc, try_forward, ForwardCallback, ForwardResult, InstanceError,
    InstanceGuard, IpcInfo, FORWARD_TIMEOUT, IPC_FILE, LOCK_FILE,
};
