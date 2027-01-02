//! Post-download archive extraction: detection, safe path handling, ZIP engine, password search,
//! extraction queue and status mapping (doc 14 §5).

mod detect;
mod error;
mod limits;
mod password;
mod path;
mod queue;
mod status;
mod tar;
mod zip;

pub use detect::{
    archive_type_for_name, detect_archive, detect_by_magic, detect_kind, detect_split_type,
    ArchiveKind, ArchiveType, Detected, SplitType,
};
pub use error::ExtractError;
pub use limits::ExtractLimits;
pub use password::{archive_base_name, password_candidates, remember_password, PasswordSources};
pub use path::{safe_join, SafePathError};
pub use queue::{topics as extraction_topics, EnqueueOutcome, ExtractJob, ExtractService};
pub use status::{
    status_from_exit_code, EXIT_CRC, EXIT_CREATE_ERROR, EXIT_FATAL, EXIT_INCOMPLETE,
    EXIT_OUTPUT_EXISTS, EXIT_SUCCESS, EXIT_USER_BREAK, EXIT_WARNING, EXIT_WRITE_ERROR,
};
pub use tar::{extract_gzip, extract_tar, extract_tgz};
pub use zip::{extract_zip, ExtractReport};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use ::zip::write::SimpleFileOptions;
    use ::zip::{CompressionMethod, ZipWriter};
    use sha2::{Digest, Sha256};

    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn write_zip(
        path: &std::path::Path,
        entries: &[(&str, &[u8], CompressionMethod, Option<u32>)],
    ) {
        let file = fs::File::create(path).expect("create zip");
        let mut writer = ZipWriter::new(file);
        for (name, data, method, unix_mode) in entries {
            let mut options = SimpleFileOptions::default().compression_method(*method);
            if let Some(mode) = unix_mode {
                options = options.unix_permissions(*mode);
            }
            writer.start_file(*name, options).expect("start file");
            writer.write_all(data).expect("write entry");
        }
        writer.finish().expect("finish zip");
    }

    #[test]
    fn small_zip_extracts_with_hashes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("sample.zip");
        let a = b"hello extraction\n";
        let b = b"second file\n";
        write_zip(
            &archive,
            &[
                (
                    "docs/readme.txt",
                    a,
                    CompressionMethod::Deflated,
                    Some(0o644),
                ),
                ("nested/data.bin", b, CompressionMethod::Stored, Some(0o644)),
            ],
        );
        let dest = dir.path().join("out");
        let report = extract_zip(&archive, &dest, &ExtractLimits::default()).expect("extract");
        assert_eq!(report.extracted.len(), 2);
        assert_eq!(report.bytes_written, (a.len() + b.len()) as u64);
        assert_eq!(
            sha256_hex(&fs::read(dest.join("docs/readme.txt")).expect("read")),
            sha256_hex(a)
        );
        assert_eq!(
            sha256_hex(&fs::read(dest.join("nested/data.bin")).expect("read")),
            sha256_hex(b)
        );
        assert_eq!(
            sha256_hex(&fs::read(dest.join("docs/readme.txt")).expect("read")),
            "972298307f49e4c4b6069087bac85f4487447ad85bbb0168bb1f9a9d9ff887d8"
        );
        assert_eq!(
            sha256_hex(&fs::read(dest.join("nested/data.bin")).expect("read")),
            "f957b19529906961933c5c30f8713c500a9bb5d9d0695c40d48c97a26a3594ec"
        );
    }

    #[test]
    fn zip_slip_archive_is_rejected_without_writing_outside_dest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("slip.zip");
        write_zip(
            &archive,
            &[
                ("ok.txt", b"fine", CompressionMethod::Stored, Some(0o644)),
                (
                    "../../evil.txt",
                    b"pwned",
                    CompressionMethod::Stored,
                    Some(0o644),
                ),
            ],
        );
        let dest = dir.path().join("deep/out");
        let err = extract_zip(&archive, &dest, &ExtractLimits::default()).expect_err("must reject");
        assert!(matches!(err, ExtractError::UnsafeEntry(_)), "{err}");
        assert!(!dir.path().join("evil.txt").exists());
        assert!(!dir.path().join("deep/evil.txt").exists());
        assert!(
            !dest.join("ok.txt").exists(),
            "preflight must reject before writing"
        );

        let abs_archive = dir.path().join("abs.zip");
        write_zip(
            &abs_archive,
            &[("/etc/evil", b"x", CompressionMethod::Stored, Some(0o644))],
        );
        let err =
            extract_zip(&abs_archive, &dest, &ExtractLimits::default()).expect_err("absolute");
        assert!(matches!(err, ExtractError::UnsafeEntry(_)), "{err}");
        assert!(!dest.exists() || fs::read_dir(&dest).expect("read dir").next().is_none());
    }

    #[test]
    fn zip_symlink_entry_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("link.zip");
        {
            let file = fs::File::create(&archive).expect("create zip");
            let mut writer = ZipWriter::new(file);
            writer
                .add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
                .expect("symlink entry");
            writer.finish().expect("finish zip");
        }
        let dest = dir.path().join("out");
        let err = extract_zip(&archive, &dest, &ExtractLimits::default()).expect_err("symlink");
        assert!(matches!(err, ExtractError::UnsafeEntry(_)), "{err}");
        assert!(!dest.join("link").exists());
    }

    #[test]
    fn compression_ratio_bomb_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("bomb.zip");
        let zeros = vec![0u8; 1024 * 1024];
        write_zip(
            &archive,
            &[(
                "zeros.bin",
                &zeros,
                CompressionMethod::Deflated,
                Some(0o644),
            )],
        );
        let dest = dir.path().join("out");
        let err = extract_zip(&archive, &dest, &ExtractLimits::default()).expect_err("ratio limit");
        assert!(
            matches!(err, ExtractError::LimitExceeded("max_compression_ratio")),
            "{err}"
        );
        assert!(!dest.exists() || fs::read_dir(&dest).expect("read dir").next().is_none());

        let low_ratio = ExtractLimits {
            max_compression_ratio: 1_000_000,
            ..Default::default()
        };
        let report = extract_zip(&archive, &dest, &low_ratio).expect("ratio relaxed");
        assert_eq!(report.bytes_written, zeros.len() as u64);
    }

    #[test]
    fn entry_count_and_total_size_limits_are_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("many.zip");
        write_zip(
            &archive,
            &[
                ("a.txt", b"aaaa", CompressionMethod::Stored, Some(0o644)),
                ("b.txt", b"bbbb", CompressionMethod::Stored, Some(0o644)),
                ("c.txt", b"cccc", CompressionMethod::Stored, Some(0o644)),
            ],
        );
        let dest = dir.path().join("out");
        let too_many = ExtractLimits {
            max_entries: 2,
            ..Default::default()
        };
        let err = extract_zip(&archive, &dest, &too_many).expect_err("entry limit");
        assert!(
            matches!(err, ExtractError::LimitExceeded("max_entries")),
            "{err}"
        );

        let too_big = ExtractLimits {
            max_total_uncompressed_bytes: 8,
            ..Default::default()
        };
        let err = extract_zip(&archive, &dest, &too_big).expect_err("size limit");
        assert!(
            matches!(
                err,
                ExtractError::LimitExceeded("max_total_uncompressed_bytes")
            ),
            "{err}"
        );
        assert!(!dest.exists() || fs::read_dir(&dest).expect("read dir").next().is_none());
    }

    #[test]
    fn split_detection_covers_common_sets() {
        assert_eq!(
            detect_archive("backup.001", b"whatever")
                .expect("split")
                .kind,
            ArchiveKind::Split(SplitType::HjSplit)
        );
        assert_eq!(
            detect_archive("archive.part1.rar", b"Rar!\x1a\x07\x00")
                .expect("rar multi")
                .kind,
            ArchiveKind::Archive(ArchiveType::RarMulti)
        );
        assert_eq!(
            detect_archive("archive.part2.rar", b"Rar!\x1a\x07\x00")
                .expect("rar multi")
                .kind,
            ArchiveKind::Archive(ArchiveType::RarMulti)
        );
    }

    #[test]
    fn detection_rejects_extension_magic_mismatch_and_magic_only() {
        assert!(matches!(
            detect_archive("archive.zip", b"Rar!\x1a\x07\x00"),
            Err(ExtractError::FormatMismatch { .. })
        ));
        assert_eq!(
            detect_archive("blob.dat", b"PK\x03\x04")
                .expect("magic")
                .kind,
            ArchiveKind::Archive(ArchiveType::ZipSingle)
        );
    }
}
