//! Store error type.

use rd_security::SecurityError;

/// Errors returned by the state store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failure.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Config error (home directory resolution/creation).
    #[error("config: {0}")]
    Config(#[from] rd_config::ConfigError),
    /// Secret sealing/opening failure.
    #[error("security: {0}")]
    Security(#[from] SecurityError),
    /// The database was written by a newer binary.
    #[error("unsupported schema version {found}: supported up to {supported}")]
    UnsupportedSchema {
        /// Version found in the file.
        found: i64,
        /// Highest version this build knows.
        supported: i64,
    },
    /// Stored row could not be decoded.
    #[error("invalid data: {0}")]
    InvalidData(String),
}
