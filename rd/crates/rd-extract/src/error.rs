//! Extraction error type.

use crate::SafePathError;

/// Failure while detecting or extracting an archive.
#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    #[error("unsupported archive format: {0}")]
    UnsupportedFormat(String),
    #[error("archive magic does not match extension: expected {expected}, found {found}")]
    FormatMismatch {
        expected: &'static str,
        found: &'static str,
    },
    #[error("unsafe archive entry: {0}")]
    UnsafeEntry(String),
    #[error("archive limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("archive password required")]
    PasswordRequired,
    #[error("wrong archive password")]
    WrongPassword,
    #[error("crc mismatch")]
    Crc,
    #[error("not enough disk space")]
    NotEnoughSpace,
    #[error("file not found: {0}")]
    NotFound(String),
    #[error("invalid extraction job: {0}")]
    InvalidJob(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zip error: {0}")]
    Zip(String),
}

impl From<zip::result::ZipError> for ExtractError {
    fn from(value: zip::result::ZipError) -> Self {
        match value {
            zip::result::ZipError::Io(e) => Self::Io(e),
            zip::result::ZipError::UnsupportedArchive(msg)
                if msg.to_ascii_lowercase().contains("password") =>
            {
                Self::PasswordRequired
            }
            zip::result::ZipError::FileNotFound => Self::NotFound("zip entry".to_string()),
            other => Self::Zip(other.to_string()),
        }
    }
}

impl From<SafePathError> for ExtractError {
    fn from(value: SafePathError) -> Self {
        match value {
            SafePathError::TooLong | SafePathError::SegmentTooLong => {
                Self::LimitExceeded("max_path_len")
            }
            other => Self::UnsafeEntry(other.to_string()),
        }
    }
}
