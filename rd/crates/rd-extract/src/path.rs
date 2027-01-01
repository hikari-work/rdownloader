//! Destination path sanitization for archive entries (doc 14 §5.7, doc 18 §8, SEC-30).

use std::fs;
use std::path::{Path, PathBuf};

/// Why an entry path was rejected.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum SafePathError {
    #[error("empty entry path")]
    Empty,
    #[error("control character in entry path")]
    ControlChar,
    #[error("absolute or drive-qualified entry path")]
    Absolute,
    #[error("path traversal component in entry path")]
    Traversal,
    #[error("reserved device name in entry path")]
    ReservedName,
    #[error("symlink in entry path")]
    Symlink,
    #[error("path too long")]
    TooLong,
    #[error("path segment too long")]
    SegmentTooLong,
    #[error("cannot inspect entry path: {0}")]
    Io(String),
}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Join `entry` under `dest`, rejecting traversal, absolute paths, drive letters, NUL/control
/// chars, reserved device names, and existing symlinks along the resolved path.
///
/// Every path returned stays inside `dest` and contains no `..` or `.` components.
pub fn safe_join(dest: &Path, entry: &str) -> Result<PathBuf, SafePathError> {
    if entry.is_empty() {
        return Err(SafePathError::Empty);
    }
    if entry.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(SafePathError::ControlChar);
    }
    if entry.starts_with('/') || entry.starts_with('\\') {
        return Err(SafePathError::Absolute);
    }
    let bytes = entry.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(SafePathError::Absolute);
    }
    if entry.len() > 4096 {
        return Err(SafePathError::TooLong);
    }

    let mut rel = PathBuf::new();
    for segment in entry.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(SafePathError::Traversal);
        }
        if segment.len() > 255 {
            return Err(SafePathError::SegmentTooLong);
        }
        if is_reserved_device_name(segment) {
            return Err(SafePathError::ReservedName);
        }
        rel.push(segment);
    }
    if rel.as_os_str().is_empty() {
        return Err(SafePathError::Empty);
    }

    // Reject any existing symlink between dest and the entry target (zip-slip / symlink escape).
    let mut current = dest.to_path_buf();
    for component in rel.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(SafePathError::Symlink),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(SafePathError::Io(e.to_string())),
        }
    }

    Ok(dest.join(rel))
}

fn is_reserved_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches([' ', '.']);
    WINDOWS_RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(stem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_plain_relative_entry() {
        let dest = Path::new("/tmp/out");
        assert_eq!(
            safe_join(dest, "dir/file.txt").expect("safe"),
            dest.join("dir/file.txt")
        );
        assert_eq!(
            safe_join(dest, "a\\b.txt").expect("safe"),
            dest.join("a/b.txt")
        );
        assert_eq!(
            safe_join(dest, "./a/./b.txt").expect("safe"),
            dest.join("a/b.txt")
        );
    }

    #[test]
    fn rejects_unsafe_entries() {
        let dest = Path::new("/tmp/out");
        for bad in [
            "",
            "/etc/passwd",
            "\\windows\\system32",
            "C:\\evil.txt",
            "c:evil.txt",
            "..",
            "../evil.txt",
            "a/../../evil.txt",
            "a\0b",
            "a\nb",
            "CON",
            "nul.txt",
            "dir/COM1.log",
            "\\\\server\\share\\x",
        ] {
            assert!(safe_join(dest, bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn rejects_existing_symlink_component() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("dest");
        fs::create_dir_all(&dest).expect("mkdir");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/tmp", dest.join("link")).expect("symlink");
        #[cfg(unix)]
        assert_eq!(
            safe_join(&dest, "link/evil.txt"),
            Err(SafePathError::Symlink)
        );
    }
}
