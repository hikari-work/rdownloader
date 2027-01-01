//! Error types for the local RemoteAPI, MyJD protocol, and CNL2 surface.

use std::fmt;

/// RemoteAPI rejection: carries the HTTP status plus a stable error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// HTTP status code.
    pub status: u16,
    /// Stable machine-readable error code.
    pub code: String,
    /// Human-readable message; never contains secrets.
    pub message: String,
}

impl ApiError {
    /// Builds an error with an explicit status, code, and message.
    #[must_use]
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    /// 400 bad request.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "BAD_REQUEST", message)
    }

    /// 401 authentication required.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, "AUTH_REQUIRED", message)
    }

    /// 403 insufficient scope or rejected origin.
    #[must_use]
    pub fn forbidden(code: &str, message: impl Into<String>) -> Self {
        Self::new(403, code, message)
    }

    /// 404 unknown namespace or method.
    #[must_use]
    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(404, code, message)
    }

    /// 501 not implemented for this build.
    #[must_use]
    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(501, "NOT_IMPLEMENTED", message)
    }

    /// 500 backend failure.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "BACKEND_ERROR", message)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

/// Failure to bind or run an API listener.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The listener is disabled by configuration.
    #[error("listener disabled by configuration")]
    Disabled,
    /// Socket bind or accept failure.
    #[error("listener io error: {0}")]
    Io(#[from] std::io::Error),
    /// Listener configuration is invalid.
    #[error("invalid listener config: {0}")]
    Config(String),
}

/// MyJD server/device protocol error kinds, preserving wire status and enum name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MyJdError {
    /// HTTP status plus the wire enum string for the error source.
    #[error("{origin:?} {kind} ({status})")]
    Protocol {
        /// Which side reported the error.
        origin: MyJdErrorSource,
        /// Wire enum name, e.g. `TOKEN_INVALID`.
        kind: String,
        /// HTTP status associated with the enum.
        status: u16,
    },

    /// A wire status byte outside the known `DeviceConnectionStatus` set.
    #[error("unknown device connection status byte {0}")]
    UnknownStatus(u8),

    /// Malformed `t_<token>_<deviceid>/namespace/method` request line.
    #[error("invalid device request line: {0}")]
    InvalidRequestLine(String),

    /// Malformed JSON, base64, or ciphertext payload.
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
}

impl MyJdError {
    /// HTTP status preserved from the protocol error.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::Protocol { status, .. } => *status,
            Self::UnknownStatus(_) => 400,
            Self::InvalidRequestLine(_) | Self::InvalidPayload(_) => 400,
        }
    }
}

/// Source of a MyJD error envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MyJdErrorSource {
    /// Relay/server error.
    MyJd,
    /// Device error.
    Device,
    /// Unknown origin.
    Unknown,
}

/// Server error enum names with their HTTP status codes (doc 15 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerErrorType {
    /// Maintenance window.
    Maintenance,
    /// Server overloaded.
    Overload,
    /// Rate limited.
    TooManyRequests,
    /// Email not confirmed.
    ErrorEmailNotConfirmed,
    /// Client outdated.
    Outdated,
    /// Session token invalid.
    TokenInvalid,
    /// Device offline.
    Offline,
    /// Unspecified failure.
    Unknown,
    /// Malformed request.
    BadRequest,
    /// Authentication failed.
    AuthFailed,
    /// Invalid email.
    EmailInvalid,
    /// Captcha challenge failed.
    ChallengeFailed,
    /// Method forbidden.
    MethodForbidden,
    /// Email forbidden.
    EmailForbidden,
    /// Email quota reached.
    EmailQuota,
    /// Email blocked.
    EmailBlocked,
    /// Generic failure.
    Failed,
    /// Storage not found.
    StorageNotFound,
    /// Storage limit reached.
    StorageLimitReached,
    /// Storage already exists.
    StorageAlreadyExists,
    /// Storage key invalid.
    StorageInvalidKey,
    /// Storage key not found.
    StorageKeyNotFound,
    /// Storage id invalid.
    StorageInvalidStorageId,
}

impl ServerErrorType {
    /// Wire enum name.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Maintenance => "MAINTENANCE",
            Self::Overload => "OVERLOAD",
            Self::TooManyRequests => "TOO_MANY_REQUESTS",
            Self::ErrorEmailNotConfirmed => "ERROR_EMAIL_NOT_CONFIRMED",
            Self::Outdated => "OUTDATED",
            Self::TokenInvalid => "TOKEN_INVALID",
            Self::Offline => "OFFLINE",
            Self::Unknown => "UNKNOWN",
            Self::BadRequest => "BAD_REQUEST",
            Self::AuthFailed => "AUTH_FAILED",
            Self::EmailInvalid => "EMAIL_INVALID",
            Self::ChallengeFailed => "CHALLENGE_FAILED",
            Self::MethodForbidden => "METHOD_FORBIDDEN",
            Self::EmailForbidden => "EMAIL_FORBIDDEN",
            Self::EmailQuota => "EMAIL_QUOTA",
            Self::EmailBlocked => "EMAIL_BLOCKED",
            Self::Failed => "FAILED",
            Self::StorageNotFound => "STORAGE_NOT_FOUND",
            Self::StorageLimitReached => "STORAGE_LIMIT_REACHED",
            Self::StorageAlreadyExists => "STORAGE_ALREADY_EXISTS",
            Self::StorageInvalidKey => "STORAGE_INVALID_KEY",
            Self::StorageKeyNotFound => "STORAGE_KEY_NOT_FOUND",
            Self::StorageInvalidStorageId => "STORAGE_INVALID_STORAGEID",
        }
    }

    /// HTTP status paired with the enum.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Maintenance | Self::Overload => 503,
            Self::TooManyRequests => 429,
            Self::ErrorEmailNotConfirmed => 401,
            Self::Outdated | Self::TokenInvalid | Self::AuthFailed => 403,
            Self::Offline => 504,
            Self::BadRequest => 400,
            Self::Unknown => 500,
            _ => 400,
        }
    }

    /// Converts into the protocol error type.
    #[must_use]
    pub fn into_error(self) -> MyJdError {
        MyJdError::Protocol {
            origin: MyJdErrorSource::MyJd,
            kind: self.wire_name().to_owned(),
            status: self.http_status(),
        }
    }
}

/// Device error enum names with their HTTP status codes (doc 15 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceErrorType {
    /// Session token invalid.
    TokenInvalid,
    /// Command not found.
    ApiCommandNotFound,
    /// Authentication failed.
    AuthFailed,
    /// File not found.
    FileNotFound,
    /// Internal error.
    InternalServerError,
    /// Interface not found.
    ApiInterfaceNotFound,
    /// Invalid parameters.
    BadParameters,
}

impl DeviceErrorType {
    /// Wire enum name.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::TokenInvalid => "TOKEN_INVALID",
            Self::ApiCommandNotFound => "API_COMMAND_NOT_FOUND",
            Self::AuthFailed => "AUTH_FAILED",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::InternalServerError => "INTERNAL_SERVER_ERROR",
            Self::ApiInterfaceNotFound => "API_INTERFACE_NOT_FOUND",
            Self::BadParameters => "BAD_PARAMETERS",
        }
    }

    /// HTTP status paired with the enum.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::TokenInvalid | Self::AuthFailed => 403,
            Self::ApiCommandNotFound | Self::FileNotFound | Self::ApiInterfaceNotFound => 404,
            Self::InternalServerError => 500,
            Self::BadParameters => 400,
        }
    }

    /// Converts into the protocol error type.
    #[must_use]
    pub fn into_error(self) -> MyJdError {
        MyJdError::Protocol {
            origin: MyJdErrorSource::Device,
            kind: self.wire_name().to_owned(),
            status: self.http_status(),
        }
    }
}
