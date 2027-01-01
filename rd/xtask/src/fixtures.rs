//! Fixture tree check for `xtask fixtures-verify`.
//!
//! Fixtures under `tests/fixtures` include intentionally malformed inputs, so this check
//! verifies presence and readability only and reports counts instead of parsing content.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Errors that abort fixture verification.
#[derive(Debug, Error)]
pub enum FixtureError {
    /// Fixtures path exists but is not a directory.
    #[error("fixtures path is not a directory: {0}")]
    NotDir(PathBuf),
    /// Directory or file read failure.
    #[error("failed reading {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Summary of the checked fixture tree.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FixtureReport {
    /// False when `tests/fixtures` does not exist.
    pub present: bool,
    /// Number of regular files counted.
    pub files: usize,
    /// Total size in bytes.
    pub bytes: u64,
    /// File count per top-level fixture category.
    pub categories: BTreeMap<String, usize>,
}

/// Checks the fixture tree under `root`; absent directory is reported as `present == false`.
pub fn verify_fixtures(root: &Path) -> Result<FixtureReport, FixtureError> {
    if !root.exists() {
        return Ok(FixtureReport::default());
    }
    if !root.is_dir() {
        return Err(FixtureError::NotDir(root.to_path_buf()));
    }
    let mut report = FixtureReport {
        present: true,
        ..FixtureReport::default()
    };
    walk(root, root, &mut report)?;
    Ok(report)
}

fn walk(root: &Path, dir: &Path, report: &mut FixtureReport) -> Result<(), FixtureError> {
    let entries = fs::read_dir(dir).map_err(|source| FixtureError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| FixtureError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| FixtureError::Read {
            path: entry.path(),
            source,
        })?;
        children.push((entry.path(), file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, file_type) in children {
        if file_type.is_dir() {
            walk(root, &path, report)?;
        } else if file_type.is_file() {
            File::open(&path).map_err(|source| FixtureError::Read {
                path: path.clone(),
                source,
            })?;
            let metadata = fs::metadata(&path).map_err(|source| FixtureError::Read {
                path: path.clone(),
                source,
            })?;
            report.files += 1;
            report.bytes += metadata.len();
            let category = category_for(root, &path);
            *report.categories.entry(category).or_insert(0) += 1;
        }
    }
    Ok(())
}

fn category_for(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut components = rel.components();
    let first = components.next();
    match (first, components.next()) {
        (Some(component), Some(_)) => component.as_os_str().to_string_lossy().into_owned(),
        _ => "(root)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_directory_is_reported_not_present() {
        let dir = tempfile::tempdir().unwrap();
        let report = verify_fixtures(&dir.path().join("tests/fixtures")).unwrap();
        assert!(!report.present);
        assert_eq!(report.files, 0);
    }

    #[test]
    fn counts_files_bytes_and_categories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tests/fixtures");
        fs::create_dir_all(root.join("http/example")).unwrap();
        fs::create_dir_all(root.join("golden")).unwrap();
        fs::write(root.join("http/example/broken.json"), b"{ broken").unwrap();
        fs::write(root.join("golden/cases.json"), b"[]").unwrap();
        fs::write(root.join("root-file.txt"), b"abc").unwrap();

        let report = verify_fixtures(&root).unwrap();
        assert!(report.present);
        assert_eq!(report.files, 3);
        assert_eq!(report.bytes, 8 + 2 + 3);
        assert_eq!(report.categories.get("http"), Some(&1));
        assert_eq!(report.categories.get("golden"), Some(&1));
        assert_eq!(report.categories.get("(root)"), Some(&1));
    }

    #[test]
    fn file_path_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fixtures");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            verify_fixtures(&file),
            Err(FixtureError::NotDir(_))
        ));
    }
}
