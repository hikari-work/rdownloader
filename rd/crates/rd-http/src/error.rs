//! Error taxonomy for `rd-http` (docs/rust-gpui/12-networking-http.md §13).

use std::fmt;
use std::io;

use url::Url;

use crate::block::BlockLevel;
use crate::proxy::ProxyKind;

/// Cancellation signal returned by waiters such as rate limiters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// Coarse network failure classes (offline classification).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkKind {
    Refused,
    Reset,
    Dns,
    NoRoute,
    NoGateway,
    InterfaceDown,
    Timeout,
    Other(String),
}

impl fmt::Display for NetworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused => f.write_str("connection refused"),
            Self::Reset => f.write_str("connection reset"),
            Self::Dns => f.write_str("dns failure"),
            Self::NoRoute => f.write_str("no route to host"),
            Self::NoGateway => f.write_str("no gateway"),
            Self::InterfaceDown => f.write_str("network interface down"),
            Self::Timeout => f.write_str("network timeout"),
            Self::Other(m) => write!(f, "{m}"),
        }
    }
}

/// Phase in which a timeout fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeoutPhase {
    Connect,
    Read,
    Request,
}

impl fmt::Display for TimeoutPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connect",
            Self::Read => "read",
            Self::Request => "request",
        })
    }
}

/// TLS failure classes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsError {
    Handshake(String),
    Certificate(String),
    HostnameMismatch,
    Protocol(String),
    Other(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(m) => write!(f, "tls handshake failed: {m}"),
            Self::Certificate(m) => write!(f, "tls certificate rejected: {m}"),
            Self::HostnameMismatch => f.write_str("tls hostname mismatch"),
            Self::Protocol(m) => write!(f, "tls protocol error: {m}"),
            Self::Other(m) => write!(f, "tls error: {m}"),
        }
    }
}

/// Authentication failure classes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthError {
    /// No credential matched the server challenge.
    MissingCredentials { scheme: Option<String> },
    /// Server rejected credentials even after the single retry.
    Unauthorized { status: u16, scheme: Option<String> },
    /// Server requested an auth scheme we do not implement.
    UnsupportedScheme(String),
    /// Challenge retry needs a body that cannot be replayed.
    RetryUnsupported,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials { scheme } => match scheme {
                Some(s) => write!(f, "no credentials for {s} challenge"),
                None => f.write_str("no credentials for auth challenge"),
            },
            Self::Unauthorized { status, scheme } => match scheme {
                Some(s) => write!(f, "unauthorized ({status}) for {s}"),
                None => write!(f, "unauthorized ({status})"),
            },
            Self::UnsupportedScheme(s) => write!(f, "unsupported auth scheme {s}"),
            Self::RetryUnsupported => f.write_str("auth retry requires a replayable body"),
        }
    }
}

/// Unified HTTP error. All variants are `Send + Sync` and user-facing messages are lowercase.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HttpError {
    #[error("connect failed: {message}")]
    Connect { message: String },
    #[error("timeout during {phase}")]
    Timeout { phase: TimeoutPhase },
    #[error("network error: {0}")]
    Network(NetworkKind),
    #[error("dns error: {0}")]
    Dns(String),
    #[error("tls error: {0}")]
    Tls(TlsError),
    #[error("proxy error: {0}")]
    Proxy(ProxyKind),
    #[error("auth error: {0}")]
    Auth(AuthError),
    #[error("blocked by {detector} ({level}) at {url} with status {status}")]
    Blocked {
        level: BlockLevel,
        detector: String,
        status: u16,
        url: Url,
    },
    #[error("http status {status} for {url}")]
    HttpStatus { status: u16, url: Url },
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("incomplete body: expected {expected} bytes, got {got}")]
    IncompleteBody { expected: u64, got: u64 },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("cancelled")]
    Cancelled,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl HttpError {
    /// HTTP status attached to this failure, when one exists.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Blocked { status, .. } | Self::HttpStatus { status, .. } => Some(*status),
            Self::Auth(AuthError::Unauthorized { status, .. }) => Some(*status),
            _ => None,
        }
    }

    /// True when the failure suggests the machine has no usable network.
    pub fn is_offline(&self) -> bool {
        match self {
            Self::Network(k) => matches!(
                k,
                NetworkKind::NoRoute
                    | NetworkKind::NoGateway
                    | NetworkKind::InterfaceDown
                    | NetworkKind::Dns
            ),
            Self::Dns(_) => true,
            _ => false,
        }
    }

    /// Default retry classification used by the download engine.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Network(_) | Self::Dns(_) | Self::Connect { .. } => true,
            Self::Proxy(_) => true,
            Self::IncompleteBody { .. } => true,
            Self::Io(_) => true,
            Self::Blocked { level, .. } => *level == BlockLevel::Ip,
            Self::HttpStatus { status, .. } => *status == 429 || *status >= 500,
            Self::Tls(_)
            | Self::Auth(_)
            | Self::TooManyRedirects
            | Self::Protocol(_)
            | Self::Decode(_)
            | Self::Cancelled => false,
        }
    }

    /// True when a block detector fired.
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    /// True when a proxy was involved in the failure.
    pub fn is_proxy_failure(&self) -> bool {
        matches!(self, Self::Proxy(_))
    }
}

impl From<Cancelled> for HttpError {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

/// Serializable proxy kind placeholder re-used by error payloads.
impl From<ProxyKind> for HttpError {
    fn from(kind: ProxyKind) -> Self {
        Self::Proxy(kind)
    }
}

/// Wire-friendly error code for API and UI reports.
impl From<&HttpError> for rd_core::ErrorPayload {
    fn from(err: &HttpError) -> Self {
        let code = match err {
            HttpError::Cancelled => "CANCELLED",
            HttpError::Timeout { .. } => "TIMEOUT",
            HttpError::Network(_)
            | HttpError::Dns(_)
            | HttpError::Connect { .. }
            | HttpError::Io(_) => "NETWORK",
            HttpError::Tls(_) => "TLS",
            HttpError::Proxy(_) => "PROXY",
            HttpError::Auth(_) => "AUTH",
            HttpError::Blocked { .. } => "BLOCKED",
            HttpError::HttpStatus { .. } => "HTTP_STATUS",
            HttpError::TooManyRedirects => "TOO_MANY_REDIRECTS",
            HttpError::IncompleteBody { .. } => "INCOMPLETE_BODY",
            HttpError::Protocol(_) => "PROTOCOL",
            HttpError::Decode(_) => "DECODE",
        };
        Self {
            code: code.to_string(),
            message: err.to_string(),
        }
    }
}
