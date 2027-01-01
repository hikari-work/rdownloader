//! Error types for `rd-security`.

use thiserror::Error;

/// Failures from secret handling, key derivation, and AEAD envelopes.
#[derive(Debug, Error)]
pub enum SecurityError {
    /// Filesystem failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Envelope is malformed, truncated, or has an unknown version/prefix.
    #[error("invalid envelope")]
    InvalidEnvelope,
    /// AEAD authentication failed (tampering, wrong key, or wrong AAD).
    #[error("authentication failed")]
    Auth,
    /// KDF parameters are below the security policy floor.
    #[error("kdf parameters below security floor")]
    WeakParameters,
    /// Key material is absent and no fallback is permitted.
    #[error("key unavailable: {0}")]
    KeyUnavailable(String),
    /// Key file could not be parsed or violates format rules.
    #[error("invalid key file: {0}")]
    InvalidKeyFile(String),
    /// Passphrase did not match the key file verifier.
    #[error("invalid passphrase")]
    InvalidPassphrase,
    /// Operating-system CSPRNG failure.
    #[error("random source unavailable: {0}")]
    Rng(String),
    /// Named secret does not exist.
    #[error("secret not found: {0}")]
    NotFound(String),
    /// Passphrase is empty or otherwise unusable.
    #[error("invalid passphrase input: {0}")]
    InvalidPassphraseInput(String),
}
