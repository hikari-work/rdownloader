use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("service busy (mailbox full)")]
    Backpressure,
    #[error("service shutting down")]
    Shutdown,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("config error: {0}")]
    Config(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("plugin error: {0}")]
    Plugin(String),
    #[error("cancelled")]
    Cancelled,
    #[error("internal error: {0}")]
    Internal(String),
}

impl ServiceError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "NOT_FOUND",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::Backpressure => "BUSY",
            Self::Shutdown => "SHUTDOWN",
            Self::Storage(_) => "STORAGE",
            Self::Config(_) => "CONFIG",
            Self::Http(_) => "HTTP",
            Self::Plugin(_) => "PLUGIN",
            Self::Cancelled => "CANCELLED",
            Self::Internal(_) => "INTERNAL",
        }
    }
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path too long")]
    TooLong,
    #[error("path segment too long")]
    SegmentTooLong,
    #[error("permission denied")]
    PermissionDenied,
    #[error("invalid name: {0}")]
    InvalidName(String),
}

impl From<PathError> for crate::status::SkipReason {
    fn from(e: PathError) -> Self {
        match e {
            PathError::TooLong => Self::InvalidDestinationTooLongPath,
            PathError::SegmentTooLong => Self::InvalidDestinationTooLongFilename,
            PathError::PermissionDenied => Self::InvalidDestinationPermissionIssue,
            PathError::InvalidName(_) => Self::InvalidDestination,
        }
    }
}

/// Serializable error payload for API/MyJD responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
}

impl From<&ServiceError> for ErrorPayload {
    fn from(e: &ServiceError) -> Self {
        Self {
            code: e.code().to_string(),
            message: e.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_errors_map_to_skip_reasons() {
        use crate::status::SkipReason;
        assert_eq!(
            SkipReason::from(PathError::TooLong),
            SkipReason::InvalidDestinationTooLongPath
        );
        assert_eq!(
            SkipReason::from(PathError::SegmentTooLong),
            SkipReason::InvalidDestinationTooLongFilename
        );
        assert_eq!(
            SkipReason::from(PathError::PermissionDenied),
            SkipReason::InvalidDestinationPermissionIssue
        );
        assert_eq!(
            SkipReason::from(PathError::InvalidName("x".into())),
            SkipReason::InvalidDestination
        );
    }

    #[test]
    fn service_errors_have_stable_codes() {
        assert_eq!(ServiceError::Backpressure.code(), "BUSY");
        let p = ErrorPayload::from(&ServiceError::NotFound("link 1".into()));
        assert_eq!(p.code, "NOT_FOUND");
    }
}
