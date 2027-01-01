//! Update error type (doc 17 §8).

/// Failure while parsing, validating, verifying or fetching an update.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("invalid update manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid version: {0}")]
    InvalidVersion(String),
    #[error("invalid update channel: {0}")]
    InvalidChannel(String),
    #[error("invalid sha256 digest: {0}")]
    InvalidSha256(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid artifact url: {0}")]
    InvalidArtifactUrl(String),
    #[error("update manifest has no artifacts")]
    EmptyArtifacts,
    #[error("duplicate artifact url: {0}")]
    DuplicateArtifactUrl(String),
    #[error("update is unsigned")]
    UnsignedUpdate,
    #[error("signature verification is unavailable")]
    SignatureVerificationUnavailable,
    #[error("updates are disabled")]
    Disabled,
}
