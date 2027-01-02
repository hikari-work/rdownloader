//! Freedesktop.org Trash support for finished download files (Linux only).
//!
//! Non-Linux platforms report trash as unavailable so the UI disables file deletion.

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    /// True when a trash root can be resolved from the environment.
    #[must_use]
    pub fn available() -> bool {
        trash_root().is_some()
    }

    fn trash_root() -> Option<PathBuf> {
        if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
            let data = PathBuf::from(data);
            if data.is_absolute() {
                return Some(data.join("Trash"));
            }
        }
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join(".local/share/Trash"))
    }

    /// Move a regular file into the user trash; `Ok(false)` when nothing to trash.
    pub fn trash_file(path: &Path) -> io::Result<bool> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        if !meta.is_file() {
            return Ok(false);
        }
        let Some(root) = trash_root() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no trash directory available",
            ));
        };
        trash_file_in(path, &root)
    }

    fn trash_file_in(path: &Path, trash_root: &Path) -> io::Result<bool> {
        let Some(name) = path.file_name() else {
            return Ok(false);
        };
        let files_dir = trash_root.join("files");
        let info_dir = trash_root.join("info");
        fs::create_dir_all(&files_dir)?;
        fs::create_dir_all(&info_dir)?;

        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let encoded_path = percent_encode(absolute.as_os_str().as_bytes());
        let deletion_date = deletion_date_utc();

        let mut candidate = name.to_os_string();
        let mut counter: u64 = 0;
        let (dest, info_path) = loop {
            let mut info_name = candidate.clone();
            info_name.push(".trashinfo");
            let dest = files_dir.join(&candidate);
            let info_path = info_dir.join(&info_name);
            if !dest.exists() && !info_path.exists() {
                break (dest, info_path);
            }
            counter += 1;
            candidate = name.to_os_string();
            candidate.push(format!(".{counter}"));
        };

        let info = format!("[Trash Info]\nPath={encoded_path}\nDeletionDate={deletion_date}\n");
        fs::write(&info_path, info)?;

        match fs::rename(path, &dest) {
            Ok(()) => Ok(true),
            Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
                if let Err(err) = fs::copy(path, &dest).and_then(|_| fs::remove_file(path)) {
                    let _ = fs::remove_file(&dest);
                    let _ = fs::remove_file(&info_path);
                    return Err(err);
                }
                Ok(true)
            }
            Err(err) => {
                let _ = fs::remove_file(&info_path);
                Err(err)
            }
        }
    }

    /// Percent-encode an absolute path per the freedesktop trash spec.
    fn percent_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len());
        for &b in bytes {
            let unreserved =
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/');
            if unreserved {
                out.push(b as char);
            } else {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
        out
    }

    fn deletion_date_utc() -> String {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    /// Days since Unix epoch to `(year, month, day)` (Howard Hinnant's algorithm).
    fn civil_from_days(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        (if month <= 2 { y + 1 } else { y }, month, day)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn trashes_regular_file_and_writes_info() {
            let tmp = tempfile::tempdir().unwrap();
            let trash_root = tmp.path().join("Trash");
            let src = tmp.path().join("report.pdf");
            fs::write(&src, b"payload").unwrap();

            assert!(trash_file_in(&src, &trash_root).unwrap());
            assert!(!src.exists());
            assert_eq!(
                fs::read(trash_root.join("files/report.pdf")).unwrap(),
                b"payload"
            );
            let info = fs::read_to_string(trash_root.join("info/report.pdf.trashinfo")).unwrap();
            assert!(info.starts_with("[Trash Info]\n"));
            assert!(info.contains("\nPath=/"));
            let expected_suffix = "report.pdf";
            assert!(info.contains(expected_suffix));
            assert!(info.contains("\nDeletionDate="));
        }

        #[test]
        fn duplicate_name_gets_numeric_suffix() {
            let tmp = tempfile::tempdir().unwrap();
            let trash_root = tmp.path().join("Trash");
            let src = tmp.path().join("dup.bin");
            fs::write(&src, b"one").unwrap();
            assert!(trash_file_in(&src, &trash_root).unwrap());
            fs::write(&src, b"two").unwrap();
            assert!(trash_file_in(&src, &trash_root).unwrap());
            assert_eq!(fs::read(trash_root.join("files/dup.bin")).unwrap(), b"one");
            assert_eq!(
                fs::read(trash_root.join("files/dup.bin.1")).unwrap(),
                b"two"
            );
            assert!(trash_root.join("info/dup.bin.1.trashinfo").exists());
        }

        #[test]
        fn missing_path_returns_false() {
            let tmp = tempfile::tempdir().unwrap();
            let missing = tmp.path().join("nope.bin");
            assert!(!trash_file(&missing).unwrap());
        }

        #[test]
        fn percent_encode_keeps_unreserved_and_slash() {
            assert_eq!(percent_encode(b"/tmp/a b~c.bin"), "/tmp/a%20b~c.bin");
            assert_eq!(percent_encode(b"/tmp/\xc3\xa9"), "/tmp/%C3%A9");
        }

        #[test]
        fn civil_date_conversion() {
            assert_eq!(civil_from_days(0), (1970, 1, 1));
            assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::path::Path;

    /// Trash is only implemented for Linux freedesktop environments.
    #[must_use]
    pub fn available() -> bool {
        false
    }

    /// Unsupported on non-Linux platforms.
    pub fn trash_file(_path: &Path) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "trash is only supported on Linux",
        ))
    }
}

pub use imp::{available, trash_file};
