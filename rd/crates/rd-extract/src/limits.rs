//! Extraction safety limits (doc 18 §8, SEC-32).

/// Bounds enforced while extracting an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    /// Maximum number of entries in one archive.
    pub max_entries: usize,
    /// Maximum total uncompressed bytes written across all entries.
    pub max_total_uncompressed_bytes: u64,
    /// Maximum uncompressed/compressed ratio for a single entry (100:1 default).
    pub max_compression_ratio: u64,
    /// Maximum entry path length in bytes.
    pub max_path_len: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_total_uncompressed_bytes: 4 * 1024 * 1024 * 1024,
            max_compression_ratio: 100,
            max_path_len: 1024,
        }
    }
}
