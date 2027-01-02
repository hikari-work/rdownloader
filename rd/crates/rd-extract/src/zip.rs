//! ZIP extraction with path safety and quota limits (doc 14 §5.5, doc 18 §8, SEC-30..SEC-35).

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::{safe_join, ExtractError, ExtractLimits};

/// Outcome of one extraction run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractReport {
    /// Files written inside the destination, in archive order.
    pub extracted: Vec<PathBuf>,
    /// Entries skipped by policy (reserved for blacklist filters).
    pub skipped: Vec<PathBuf>,
    /// Total uncompressed bytes written.
    pub bytes_written: u64,
}

struct EntryPlan {
    name: String,
    target: PathBuf,
    is_dir: bool,
    unix_mode: Option<u32>,
}

/// Extract `archive_path` into `dest`, enforcing [`ExtractLimits`] and rejecting unsafe entries.
///
/// Entries are validated before anything is written, so a zip-slip or symlink entry fails the
/// whole archive without creating output. Partial files are removed when extraction fails
/// mid-way. UNIX modes have setuid/setgid/world-writable bits stripped (SEC-35).
pub fn extract_zip(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractLimits,
) -> Result<ExtractReport, ExtractError> {
    let file = File::open(archive_path)
        .map_err(|e| ExtractError::NotFound(format!("{}: {e}", archive_path.display())))?;
    let mut archive = zip::ZipArchive::new(file)?;
    fs::create_dir_all(dest)?;

    let count = archive.len();
    if count > limits.max_entries {
        return Err(ExtractError::LimitExceeded("max_entries"));
    }

    // Pass 1: validate every entry before writing anything.
    let mut plans = Vec::with_capacity(count);
    let mut total_uncompressed: u64 = 0;
    for i in 0..count {
        let entry = archive.by_index_raw(i)?;
        let name = entry.name().to_string();
        if name.len() > limits.max_path_len {
            return Err(ExtractError::LimitExceeded("max_path_len"));
        }
        let target = safe_join(dest, &name)?;
        let unix_mode = entry.unix_mode();
        let is_dir = entry.is_dir();
        if let Some(mode) = unix_mode {
            let kind = mode & 0o170000;
            if kind == 0o120000 {
                return Err(ExtractError::UnsafeEntry(format!("symlink entry {name}")));
            }
            if kind != 0 && kind != 0o100000 && kind != 0o040000 {
                return Err(ExtractError::UnsafeEntry(format!(
                    "special file entry {name}"
                )));
            }
        }
        if !is_dir {
            let size = entry.size();
            let compressed = entry.compressed_size();
            total_uncompressed = total_uncompressed
                .checked_add(size)
                .ok_or(ExtractError::LimitExceeded("max_total_uncompressed_bytes"))?;
            if total_uncompressed > limits.max_total_uncompressed_bytes {
                return Err(ExtractError::LimitExceeded("max_total_uncompressed_bytes"));
            }
            if size > 0
                && (compressed == 0
                    || size > compressed.saturating_mul(limits.max_compression_ratio))
            {
                return Err(ExtractError::LimitExceeded("max_compression_ratio"));
            }
        }
        plans.push(EntryPlan {
            name,
            target,
            is_dir,
            unix_mode,
        });
    }

    // Pass 2: stream entries to disk with a hard byte cap and cleanup on error.
    let mut report = ExtractReport::default();
    for (i, plan) in plans.into_iter().enumerate() {
        let result = extract_entry(&mut archive, i, &plan, dest, limits, &mut report);
        if let Err(err) = result {
            for path in &report.extracted {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
    }
    Ok(report)
}

fn extract_entry(
    archive: &mut zip::ZipArchive<File>,
    index: usize,
    plan: &EntryPlan,
    dest: &Path,
    limits: &ExtractLimits,
    report: &mut ExtractReport,
) -> Result<(), ExtractError> {
    // Re-check in case the destination changed between passes (a symlink created mid-run).
    let checked = safe_join(dest, &plan.name).map_err(ExtractError::from)?;
    if checked != plan.target {
        return Err(ExtractError::UnsafeEntry(plan.name.clone()));
    }
    let entry = archive.by_index(index)?;
    if plan.is_dir {
        fs::create_dir_all(&plan.target)?;
        return Ok(());
    }
    if let Some(parent) = plan.target.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = File::create(&plan.target)?;
    let copy_result = (|| -> Result<(), ExtractError> {
        let remaining = limits.max_total_uncompressed_bytes - report.bytes_written;
        let copied = io::copy(&mut entry.take(remaining.saturating_add(1)), &mut out)?;
        if copied > remaining {
            return Err(ExtractError::LimitExceeded("max_total_uncompressed_bytes"));
        }
        report.bytes_written += copied;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = plan.unix_mode.unwrap_or(0o644) & 0o755;
            fs::set_permissions(&plan.target, fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    if let Err(err) = copy_result {
        let _ = fs::remove_file(&plan.target);
        return Err(err);
    }
    report.extracted.push(plan.target.clone());
    Ok(())
}
