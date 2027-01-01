//! Error and validation types for configuration.

use std::fmt;

use thiserror::Error;

/// Top-level configuration error.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Value rejected by a key validator or failed type coercion.
    #[error("invalid value for {key}: {reason}")]
    Invalid {
        /// `Namespace.Key` (or field name) that was rejected.
        key: String,
        /// Human-readable rejection reason.
        reason: String,
    },
    /// Filesystem failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Namespace is unknown or malformed.
    #[error("unknown namespace: {0}")]
    Namespace(String),
    /// Key is not registered; unknown keys are never created by API writes.
    #[error("unknown config key: {0}")]
    UnknownKey(String),
    /// JSON parse/serialize failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Value validation failure; carries optional bounds for spinner clamping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    message: String,
    min: Option<i64>,
    max: Option<i64>,
}

impl ValidationError {
    /// Free-form validation failure.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            min: None,
            max: None,
        }
    }

    /// Inclusive range failure.
    #[must_use]
    pub fn bounds(min: i64, max: i64) -> Self {
        Self {
            message: format!("must be between {min} and {max}"),
            min: Some(min),
            max: Some(max),
        }
    }

    /// Lower-bound failure.
    #[must_use]
    pub fn minimum(min: i64) -> Self {
        Self {
            message: format!("must be at least {min}"),
            min: Some(min),
            max: None,
        }
    }

    /// Minimum bound, when the failure came from a numeric range.
    #[must_use]
    pub fn min_bound(&self) -> Option<i64> {
        self.min
    }

    /// Maximum bound, when the failure came from a numeric range.
    #[must_use]
    pub fn max_bound(&self) -> Option<i64> {
        self.max
    }

    /// Human-readable reason.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ValidationError {}
