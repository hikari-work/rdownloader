//! Security primitives for RDownloader: zeroizing secret types, Argon2id key
//! derivation, XChaCha20-Poly1305 `rdsec1:` envelopes, secret stores, log
//! redaction, and constant-time comparison.
//!
//! Key material never appears in `Debug`/`Display` output and is never
//! serialized in plaintext. Missing key files never fall back to plaintext.

pub mod aead;
pub mod error;
pub mod keystore;
pub mod redact;
pub mod secret;
pub mod store;

pub use aead::{constant_time_eq, MasterKey, PREFIX as ENVELOPE_PREFIX};
pub use error::SecurityError;
pub use keystore::{KdfParams, KeyStore};
pub use redact::redact;
pub use secret::{SecretBytes, SecretString};
pub use store::{FileSecretStore, MemorySecretStore, SecretStore};
