//! Secret store implementations: encrypted file-backed and in-memory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use crate::error::SecurityError;
use crate::keystore::{atomic_write_secret, KeyStore};
use crate::secret::SecretBytes;

/// Named secret storage. Values are opaque byte blobs; callers convert to
/// text where needed.
pub trait SecretStore: Send + Sync {
    /// Stores or replaces a secret.
    fn set(&self, id: &str, value: &SecretBytes) -> Result<(), SecurityError>;
    /// Reads a secret, or `None` when absent.
    fn get(&self, id: &str) -> Result<Option<SecretBytes>, SecurityError>;
    /// Removes a secret; returns whether it existed.
    fn remove(&self, id: &str) -> Result<bool, SecurityError>;
    /// Lists stored secret ids.
    fn list(&self) -> Result<Vec<String>, SecurityError>;
}

const SECRET_FILE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct SecretFile {
    version: u32,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

fn secret_aad(id: &str) -> Vec<u8> {
    format!("rdsec1:secret:{id}").into_bytes()
}

/// File-backed secret store at `<home>/secrets.json`, each value sealed with
/// the install key and bound to its id via AAD.
pub struct FileSecretStore {
    path: PathBuf,
    key: KeyStore,
    envelope_by_id: Mutex<BTreeMap<String, String>>,
}

impl FileSecretStore {
    /// File name under the app home.
    pub const FILE_NAME: &'static str = "secrets.json";

    /// Opens (or initializes empty) the store at `<home>/secrets.json` using
    /// the given key material.
    pub fn open(home: &Path, key: KeyStore) -> Result<Self, SecurityError> {
        let path = home.join(Self::FILE_NAME);
        let envelope_by_id = if path.exists() {
            let bytes = fs::read(&path)?;
            let file: SecretFile = serde_json::from_slice(&bytes)
                .map_err(|e| SecurityError::InvalidKeyFile(format!("secrets file: {e}")))?;
            if file.version != SECRET_FILE_VERSION {
                return Err(SecurityError::InvalidKeyFile(format!(
                    "unsupported secrets file version {}",
                    file.version
                )));
            }
            file.secrets
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            key,
            envelope_by_id: Mutex::new(envelope_by_id),
        })
    }

    /// Path of the backing file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&self, map: &BTreeMap<String, String>) -> Result<(), SecurityError> {
        #[derive(Serialize)]
        struct SecretFileRef<'a> {
            version: u32,
            secrets: &'a BTreeMap<String, String>,
        }
        let file = SecretFileRef {
            version: SECRET_FILE_VERSION,
            secrets: map,
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| SecurityError::InvalidKeyFile(e.to_string()))?;
        atomic_write_secret(&self.path, &bytes)
    }
}

impl SecretStore for FileSecretStore {
    fn set(&self, id: &str, value: &SecretBytes) -> Result<(), SecurityError> {
        if id.is_empty() {
            return Err(SecurityError::InvalidKeyFile(
                "secret id must not be empty".to_owned(),
            ));
        }
        let envelope = self.key.seal(value.expose_secret(), &secret_aad(id))?;
        let mut map = self
            .envelope_by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous = map.insert(id.to_owned(), envelope);
        if let Err(err) = self.persist(&map) {
            match previous {
                Some(old) => {
                    map.insert(id.to_owned(), old);
                }
                None => {
                    map.remove(id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<SecretBytes>, SecurityError> {
        let envelope = {
            let map = self
                .envelope_by_id
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.get(id).cloned()
        };
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        let plaintext = self.key.open(&envelope, &secret_aad(id))?;
        Ok(Some(SecretBytes::from_slice(&plaintext)))
    }

    fn remove(&self, id: &str) -> Result<bool, SecurityError> {
        let mut map = self
            .envelope_by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(previous) = map.remove(id) else {
            return Ok(false);
        };
        if let Err(err) = self.persist(&map) {
            map.insert(id.to_owned(), previous);
            return Err(err);
        }
        Ok(true)
    }

    fn list(&self) -> Result<Vec<String>, SecurityError> {
        let map = self
            .envelope_by_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(map.keys().cloned().collect())
    }
}

/// In-memory secret store for tests and ephemeral sessions.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, SecretBytes>>,
}

impl MemorySecretStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn set(&self, id: &str, value: &SecretBytes) -> Result<(), SecurityError> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.insert(
            id.to_owned(),
            SecretBytes::from_slice(value.expose_secret()),
        );
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<SecretBytes>, SecurityError> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(entries
            .get(id)
            .map(|v| SecretBytes::from_slice(v.expose_secret())))
    }

    fn remove(&self, id: &str) -> Result<bool, SecurityError> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(entries.remove(id).is_some())
    }

    fn list(&self) -> Result<Vec<String>, SecurityError> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(entries.keys().cloned().collect())
    }
}
