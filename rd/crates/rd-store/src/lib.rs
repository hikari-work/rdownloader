//! SQLite state store for RDownloader: schema migrations, crash recovery,
//! snapshots, typed repositories, atomic file writes, and one-way legacy
//! JDownloader import.

pub mod atomic;
pub mod error;
pub mod import;
pub mod repos;
pub mod schema;
pub mod store;

pub use atomic::{atomic_write, atomic_write_default};
pub use error::StoreError;
pub use import::jdownloader::{
    import_dir, ImportCounts, ImportIssue, ImportReport, IssueCode, Severity,
};
pub use repos::accounts::AccountRecord;
pub use repos::captcha_stats::{CaptchaOutcome, CaptchaStat};
pub use repos::links::{normalize_ranges, DownloadHistoryRow, LinkRecord};
pub use store::{RecoveryReport, Store};
