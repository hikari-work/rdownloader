//! Argon2id key derivation with policy-floor enforcement and key file I/O.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::aead::{MasterKey, PREFIX};
use crate::error::SecurityError;

pub(crate) static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Argon2id parameter set. `m_kib` is memory in KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism lanes.
    pub p: u32,
}

impl KdfParams {
    /// Policy floor: m=64 MiB, t=3, p=1 (security spec §4.1).
    pub const FLOOR: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// Default parameters equal the policy floor.
    pub const DEFAULT: Self = Self::FLOOR;

    /// Rejects parameters below the policy floor or outside Argon2 limits.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.m_kib < Self::FLOOR.m_kib || self.t < Self::FLOOR.t || self.p < Self::FLOOR.p {
            return Err(SecurityError::WeakParameters);
        }
        Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|_| SecurityError::WeakParameters)?;
        Ok(())
    }

    /// Derives a 32-byte key from a passphrase and salt.
    pub fn derive(&self, passphrase: &str, salt: &[u8]) -> Result<MasterKey, SecurityError> {
        if passphrase.is_empty() {
            return Err(SecurityError::InvalidPassphraseInput(
                "passphrase must not be empty".to_owned(),
            ));
        }
        self.validate()?;
        if salt.len() < 8 {
            return Err(SecurityError::InvalidKeyFile(
                "kdf salt must be at least 8 bytes".to_owned(),
            ));
        }
        let params = Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|_| SecurityError::WeakParameters)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon
            .hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|_| SecurityError::WeakParameters)?;
        Ok(MasterKey::from_bytes(out))
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const KEY_FILE_VERSION: u32 = 1;
const KEY_CHECK_AAD: &[u8] = b"rdsec1:key-check";
const KEY_CHECK_PLAINTEXT: &[u8] = b"rdsec1-key-check";

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    kdf: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    check: String,
}

/// File-backed master key store at `<home>/key.kdf`.
///
/// Opening never creates or falls back: a missing key file yields
/// [`SecurityError::KeyUnavailable`]. Use [`KeyStore::open_or_create`] when the
/// caller explicitly wants to provision a new install key.
pub struct KeyStore {
    master: MasterKey,
    path: Option<PathBuf>,
}

impl KeyStore {
    /// File name under the app home.
    pub const KEY_FILE_NAME: &'static str = "key.kdf";

    /// Returns `<home>/key.kdf`.
    #[must_use]
    pub fn key_file_path(home: &Path) -> PathBuf {
        home.join(Self::KEY_FILE_NAME)
    }

    /// Opens an existing key file. Never creates one and never degrades to
    /// plaintext.
    pub fn load(home: &Path, passphrase: &str) -> Result<Self, SecurityError> {
        let path = Self::key_file_path(home);
        if !path.exists() {
            return Err(SecurityError::KeyUnavailable(format!(
                "missing key file {}",
                path.display()
            )));
        }
        let bytes = fs::read(&path)?;
        let file: KeyFile = serde_json::from_slice(&bytes)
            .map_err(|e| SecurityError::InvalidKeyFile(e.to_string()))?;
        if file.version != KEY_FILE_VERSION || file.kdf != "argon2id" {
            return Err(SecurityError::InvalidKeyFile(format!(
                "unsupported version {} / kdf {}",
                file.version, file.kdf
            )));
        }
        let params = KdfParams {
            m_kib: file.m_kib,
            t: file.t,
            p: file.p,
        };
        params.validate()?;
        let salt = hex::decode(&file.salt)
            .map_err(|_| SecurityError::InvalidKeyFile("salt is not hex".to_owned()))?;
        let master = params.derive(passphrase, &salt)?;
        let probe = master
            .open(&file.check, KEY_CHECK_AAD)
            .map_err(|_| SecurityError::InvalidPassphrase)?;
        if probe.as_slice() != KEY_CHECK_PLAINTEXT {
            return Err(SecurityError::InvalidPassphrase);
        }
        Ok(Self {
            master,
            path: Some(path),
        })
    }

    /// Opens `<home>/key.kdf` when present, otherwise provisions it with a
    /// fresh random salt. Explicit provisioning; never a silent fallback.
    pub fn open_or_create(home: &Path, passphrase: &str) -> Result<Self, SecurityError> {
        let path = Self::key_file_path(home);
        if path.exists() {
            return Self::load(home, passphrase);
        }
        if passphrase.is_empty() {
            return Err(SecurityError::InvalidPassphraseInput(
                "passphrase must not be empty".to_owned(),
            ));
        }
        let params = KdfParams::DEFAULT;
        let mut salt = [0u8; 16];
        crate::aead::fill_random(&mut salt)?;
        let master = params.derive(passphrase, &salt)?;
        let check = master.seal(KEY_CHECK_PLAINTEXT, KEY_CHECK_AAD)?;
        let file = KeyFile {
            version: KEY_FILE_VERSION,
            kdf: "argon2id".to_owned(),
            m_kib: params.m_kib,
            t: params.t,
            p: params.p,
            salt: hex::encode(salt),
            check,
        };
        salt.zeroize();
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| SecurityError::InvalidKeyFile(e.to_string()))?;
        if let Some(parent) = path.parent() {
            create_home_dir(parent)?;
        }
        atomic_write_secret(&path, &bytes)?;
        Ok(Self {
            master,
            path: Some(path),
        })
    }

    /// Wraps a caller-supplied 32-byte key (OS keyring path, tests).
    #[must_use]
    pub fn from_master_key(master: MasterKey) -> Self {
        Self { master, path: None }
    }

    /// Generates an ephemeral random master key not backed by a file. Callers
    /// must persist or wrap it themselves; nothing falls back to plaintext.
    pub fn generate_ephemeral() -> Result<Self, SecurityError> {
        Ok(Self {
            master: MasterKey::generate()?,
            path: None,
        })
    }

    /// Path of the backing key file, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Master key backing this store.
    #[must_use]
    pub fn master_key(&self) -> &MasterKey {
        &self.master
    }

    /// Seals plaintext into an `rdsec1:<base64>` envelope bound to `aad`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<String, SecurityError> {
        self.master.seal(plaintext, aad)
    }

    /// Opens an `rdsec1:<base64>` envelope; fails on tamper or AAD mismatch.
    pub fn open(
        &self,
        envelope: &str,
        aad: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, SecurityError> {
        self.master.open(envelope, aad)
    }
}

/// Creates a directory and tightens permissions to 0700 on Unix.
pub(crate) fn create_home_dir(dir: &Path) -> Result<(), SecurityError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomic tmp+fsync+rename write with mode 0600.
pub(crate) fn atomic_write_secret(path: &Path, bytes: &[u8]) -> Result<(), SecurityError> {
    let parent = path
        .parent()
        .ok_or_else(|| SecurityError::Io(std::io::Error::other("path has no parent")))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret"),
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result.map_err(SecurityError::Io)
}

/// Decodes the base64 payload segment of an `rdsec1:` envelope.
pub(crate) fn decode_envelope_b64(envelope: &str) -> Result<Vec<u8>, SecurityError> {
    let body = envelope
        .strip_prefix(PREFIX)
        .ok_or(SecurityError::InvalidEnvelope)?;
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| SecurityError::InvalidEnvelope)
}
