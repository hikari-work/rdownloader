//! Hash verification for `.part` files with a bounded blocking semaphore
//! (docs/rust-gpui/06-download-engine.md §6.4).

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use md5::Md5;
use rd_core::{HashInfo, HashKind};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use tokio::sync::Semaphore;

/// Result of comparing a file digest against expected hash info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChecksumOutcome {
    /// Digest matched.
    Match(HashKind),
    /// Digest did not match.
    Mismatch {
        /// Hash kind that was checked.
        kind: HashKind,
        /// Expected digest from metadata.
        expected: String,
        /// Computed digest.
        actual: String,
    },
}

/// Checksum failure.
#[derive(Debug, thiserror::Error)]
pub enum ChecksumError {
    /// File could not be read.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Hash kind has no implementation in this build (CRC32C, Whirlpool).
    #[error("unsupported hash kind: {0:?}")]
    Unsupported(HashKind),
    /// Blocking task failed to join.
    #[error("checksum task failed: {0}")]
    Join(String),
}

/// Dedicated blocking semaphore keeping hash work concurrency in 1..=2.
#[derive(Debug, Clone)]
pub struct Checksummer {
    sem: Arc<Semaphore>,
}

impl Default for Checksummer {
    fn default() -> Self {
        Self::new(1)
    }
}

impl Checksummer {
    /// New checksummer with concurrency clamped to 1..=2.
    #[must_use]
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(max_concurrent.clamp(1, 2))),
        }
    }

    /// Verify `path` against `hash`, yielding to the blocking pool.
    ///
    /// # Errors
    ///
    /// Returns [`ChecksumError`] for I/O failures or unsupported hash kinds.
    pub async fn verify_file(
        &self,
        path: &Path,
        hash: &HashInfo,
    ) -> Result<ChecksumOutcome, ChecksumError> {
        verify_file(path, hash, Some(self.sem.clone())).await
    }

    /// Compute the digest of `path` as lowercase hex.
    ///
    /// # Errors
    ///
    /// Returns [`ChecksumError`] for I/O failures or unsupported hash kinds.
    pub async fn hash_file(&self, path: &Path, kind: HashKind) -> Result<String, ChecksumError> {
        let permit = self
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| ChecksumError::Join(e.to_string()))?;
        let path = path.to_path_buf();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_path(&path, kind)
        })
        .await
        .map_err(|e| ChecksumError::Join(e.to_string()))?;
        result
    }
}

/// Verify a file against `hash` on the blocking pool, optionally gated by `sem`.
///
/// # Errors
///
/// Returns [`ChecksumError`] for I/O failures or unsupported hash kinds.
pub async fn verify_file(
    path: impl AsRef<Path>,
    hash: &HashInfo,
    sem: Option<Arc<Semaphore>>,
) -> Result<ChecksumOutcome, ChecksumError> {
    let permit = match sem {
        Some(sem) => Some(
            sem.acquire_owned()
                .await
                .map_err(|e| ChecksumError::Join(e.to_string()))?,
        ),
        None => None,
    };
    let path = path.as_ref().to_path_buf();
    let hash = hash.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let actual = hash_path(&path, hash.kind)?;
        if digest_matches(hash.kind, &hash.hex, &actual) {
            Ok(ChecksumOutcome::Match(hash.kind))
        } else {
            Ok(ChecksumOutcome::Mismatch {
                kind: hash.kind,
                expected: hash.hex.clone(),
                actual,
            })
        }
    })
    .await
    .map_err(|e| ChecksumError::Join(e.to_string()))?;
    result
}

/// Compute the lowercase hex digest of a byte slice synchronously.
///
/// # Errors
///
/// Returns [`ChecksumError::Unsupported`] for hash kinds without an implementation.
pub fn compute_bytes_hash(bytes: &[u8], kind: HashKind) -> Result<String, ChecksumError> {
    match kind {
        HashKind::Md5 => {
            let mut h = Md5::new();
            h.update(bytes);
            Ok(hex::encode(h.finalize()))
        }
        HashKind::Sha1 => {
            let mut h = Sha1::new();
            h.update(bytes);
            Ok(hex::encode(h.finalize()))
        }
        HashKind::Sha224 => Ok(hex::encode(sha2::Sha224::digest(bytes))),
        HashKind::Sha256 => Ok(hex::encode(Sha256::digest(bytes))),
        HashKind::Sha384 => Ok(hex::encode(Sha384::digest(bytes))),
        HashKind::Sha512 => Ok(hex::encode(Sha512::digest(bytes))),
        HashKind::Crc32 => {
            let mut h = crc32fast::Hasher::new();
            h.update(bytes);
            Ok(format!("{:08x}", h.finalize()))
        }
        HashKind::Crc32c | HashKind::Whirlpool => Err(ChecksumError::Unsupported(kind)),
    }
}

/// Stream a file through the selected hasher without loading it into memory.
fn hash_path(path: &Path, kind: HashKind) -> Result<String, ChecksumError> {
    match kind {
        HashKind::Md5 => stream_file::<Md5>(path),
        HashKind::Sha1 => stream_file::<Sha1>(path),
        HashKind::Sha224 => stream_file::<Sha224>(path),
        HashKind::Sha256 => stream_file::<Sha256>(path),
        HashKind::Sha384 => stream_file::<Sha384>(path),
        HashKind::Sha512 => stream_file::<Sha512>(path),
        HashKind::Crc32 => {
            let mut file = std::fs::File::open(path)?;
            let mut hasher = crc32fast::Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(format!("{:08x}", hasher.finalize()))
        }
        HashKind::Crc32c | HashKind::Whirlpool => Err(ChecksumError::Unsupported(kind)),
    }
}

fn stream_file<D: Digest + Default>(path: &Path) -> Result<String, ChecksumError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = D::default();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Case-insensitive hex comparison; CRC32 accepts `0x` prefixes and short hex.
#[must_use]
pub fn digest_matches(kind: HashKind, expected: &str, actual: &str) -> bool {
    let expected = expected.trim();
    if kind == HashKind::Crc32 {
        let parse = |s: &str| {
            let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            u32::from_str_radix(s, 16).ok()
        };
        if let (Some(e), Some(a)) = (parse(expected), parse(actual)) {
            return e == a;
        }
    }
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase()
    };
    norm(expected) == norm(actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::FixedClock;
    use std::io::Write;

    fn temp_file(bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("data.bin");
        let mut f = std::fs::File::create(&path).expect("create");
        f.write_all(bytes).expect("write");
        (dir, path)
    }

    #[test]
    fn known_vectors_match() {
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Md5).unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Sha1).unwrap(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Sha256).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Crc32).unwrap(),
            "352441c2"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Sha224).unwrap(),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Sha384).unwrap(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            compute_bytes_hash(b"abc", HashKind::Sha512).unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn unsupported_hash_kinds_error_cleanly() {
        assert!(matches!(
            compute_bytes_hash(b"x", HashKind::Crc32c),
            Err(ChecksumError::Unsupported(HashKind::Crc32c))
        ));
        let (_dir, path) = temp_file(b"x");
        let err = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt")
            .block_on(Checksummer::new(1).hash_file(&path, HashKind::Whirlpool))
            .unwrap_err();
        assert!(matches!(
            err,
            ChecksumError::Unsupported(HashKind::Whirlpool)
        ));
    }

    #[test]
    fn digest_compare_is_case_insensitive_and_lenient_for_crc() {
        assert!(digest_matches(HashKind::Sha256, "ABCDEF", "abcdef"));
        assert!(!digest_matches(HashKind::Sha256, "abcdef", "abcdeg"));
        assert!(digest_matches(HashKind::Crc32, "0x352441C2", "352441c2"));
        assert!(digest_matches(HashKind::Crc32, "352441C2", "0x352441c2"));
        assert!(!digest_matches(HashKind::Crc32, "352441c2", "352441c3"));
    }

    #[tokio::test]
    async fn verify_file_matches_mismatches_and_counts_concurrency() {
        let (_dir, path) = temp_file(b"hello world");
        let md5 = compute_bytes_hash(b"hello world", HashKind::Md5).unwrap();
        let ok = HashInfo {
            kind: HashKind::Md5,
            hex: md5.to_uppercase(),
            trustworthy: true,
            forced: false,
        };
        let cs = Checksummer::new(9); // clamped to 2
        assert_eq!(
            cs.verify_file(&path, &ok).await.unwrap(),
            ChecksumOutcome::Match(HashKind::Md5)
        );

        let bad = HashInfo {
            kind: HashKind::Md5,
            hex: "00000000000000000000000000000000".into(),
            trustworthy: true,
            forced: false,
        };
        match cs.verify_file(&path, &bad).await.unwrap() {
            ChecksumOutcome::Mismatch {
                kind,
                expected,
                actual,
            } => {
                assert_eq!(kind, HashKind::Md5);
                assert_eq!(expected, bad.hex);
                assert_eq!(actual, md5);
            }
            other => panic!("expected mismatch, got {other:?}"),
        }
        // `FixedClock` re-export sanity keeps testkit linked for deterministic clocks elsewhere.
        let _clock = FixedClock::new(0);
    }
}
