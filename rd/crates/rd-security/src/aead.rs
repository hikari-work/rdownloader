//! XChaCha20-Poly1305 AEAD envelope `rdsec1:<base64>`.

use base64::Engine as _;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use zeroize::{Zeroize, Zeroizing};

use crate::error::SecurityError;

/// Envelope prefix written on disk and over the wire.
pub const PREFIX: &str = "rdsec1:";
const ENVELOPE_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Fills `buf` from the OS CSPRNG.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), SecurityError> {
    OsRng
        .try_fill_bytes(buf)
        .map_err(|e| SecurityError::Rng(e.to_string()))
}

/// 32-byte master key. Zeroized on drop; `Debug` redacts.
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Generates a random master key from the OS CSPRNG.
    pub fn generate() -> Result<Self, SecurityError> {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wraps raw key bytes (e.g. read from an OS keyring).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Seals `plaintext` with `aad` into `rdsec1:<base64>`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<String, SecurityError> {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&self.0));
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| SecurityError::Auth)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        nonce.zeroize();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&out);
        out.zeroize();
        Ok(format!("{PREFIX}{encoded}"))
    }

    /// Opens an `rdsec1:<base64>` envelope. Wrong AAD, wrong key, or a tampered
    /// byte all fail with [`SecurityError::Auth`].
    pub fn open(&self, envelope: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecurityError> {
        let raw = crate::keystore::decode_envelope_b64(envelope)?;
        if raw.len() < 1 + NONCE_LEN + TAG_LEN {
            return Err(SecurityError::InvalidEnvelope);
        }
        if raw[0] != ENVELOPE_VERSION {
            return Err(SecurityError::InvalidEnvelope);
        }
        let nonce = &raw[1..1 + NONCE_LEN];
        let ciphertext = &raw[1 + NONCE_LEN..];
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&self.0));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| SecurityError::Auth)?;
        Ok(Zeroizing::new(plaintext))
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([redacted])")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Constant-time byte-slice comparison for token checks.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}
