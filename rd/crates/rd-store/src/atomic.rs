//! Atomic file writes: same-directory temp file, fsync, rename.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::StoreError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to `path` atomically with mode `0600` on Unix.
///
/// The temp file lives in the target directory so the rename cannot cross
/// filesystems; the directory entry is fsynced after the rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_write_impl(path, bytes, true)
}

/// Writes `bytes` to `path` atomically using default file permissions.
///
/// Same durability as [`atomic_write`], without forcing `0600`; intended for
/// non-secret artifacts written by other crates.
pub fn atomic_write_default(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_write_impl(path, bytes, false)
}

fn atomic_write_impl(path: &Path, bytes: &[u8], private: bool) -> Result<(), StoreError> {
    let parent = path.parent().ok_or_else(|| {
        StoreError::InvalidData(format!("path has no parent: {}", path.display()))
    })?;
    fs::create_dir_all(parent)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        drop(file);
        fs::rename(&tmp, path)?;
        if let Ok(dir) = File::open(parent) {
            if let Err(err) = dir.sync_all() {
                tracing::warn!(error = %err, path = %parent.display(), "directory fsync failed");
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(StoreError::Io)
}
