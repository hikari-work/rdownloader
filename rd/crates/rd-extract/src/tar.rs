//! TAR, tgz, and gzip extraction with path safety and quota limits (doc 14 §5.5).

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;

use crate::{safe_join, ExtractError, ExtractLimits, ExtractReport};

const BLOCK: usize = 512;
const MAX_PAX_KEY: usize = 256;

struct EntryPlan {
    name: String,
    target: PathBuf,
    is_dir: bool,
    size: u64,
    unix_mode: Option<u32>,
}

struct TarEntry {
    name: String,
    is_dir: bool,
    size: u64,
    unix_mode: Option<u32>,
}

/// Extract a plain tar archive into `dest`, enforcing [`ExtractLimits`].
pub fn extract_tar(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractLimits,
) -> Result<ExtractReport, ExtractError> {
    let open = || {
        File::open(archive_path)
            .map_err(|e| ExtractError::NotFound(format!("{}: {e}", archive_path.display())))
    };
    extract_tar_streams(open, dest, limits, None)
}

/// Extract a gzip-compressed tar archive (`.tgz` / `.tar.gz`) into `dest`.
pub fn extract_tgz(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractLimits,
) -> Result<ExtractReport, ExtractError> {
    let compressed_len = fs::metadata(archive_path)
        .map_err(|e| ExtractError::NotFound(format!("{}: {e}", archive_path.display())))?
        .len();
    let open = || {
        let file = File::open(archive_path)
            .map_err(|e| ExtractError::NotFound(format!("{}: {e}", archive_path.display())))?;
        Ok(GzDecoder::new(file))
    };
    extract_tar_streams(open, dest, limits, Some(compressed_len))
}

/// Extract a single gzip-compressed file into `dest`, named after the archive without `.gz`.
pub fn extract_gzip(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractLimits,
) -> Result<ExtractReport, ExtractError> {
    let file = File::open(archive_path)
        .map_err(|e| ExtractError::NotFound(format!("{}: {e}", archive_path.display())))?;
    let archive_name = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ExtractError::InvalidJob(format!(
                "gzip archive name is not UTF-8: {}",
                archive_path.display()
            ))
        })?;
    let bytes = archive_name.as_bytes();
    let name = if bytes.len() >= 3 && bytes[bytes.len() - 3..].eq_ignore_ascii_case(b".gz") {
        &archive_name[..archive_name.len() - 3]
    } else {
        archive_name
    };
    if name.is_empty() {
        return Err(ExtractError::UnsafeEntry(
            "empty gzip output name".to_string(),
        ));
    }
    if name.len() > limits.max_path_len {
        return Err(ExtractError::LimitExceeded("max_path_len"));
    }
    fs::create_dir_all(dest)?;
    let target = safe_join(dest, name)?;
    if target == archive_path {
        return Err(ExtractError::UnsafeEntry(
            "gzip output overwrites archive".to_string(),
        ));
    }
    if target.exists() {
        if let (Ok(archive), Ok(output)) =
            (fs::canonicalize(archive_path), fs::canonicalize(&target))
        {
            if archive == output {
                return Err(ExtractError::UnsafeEntry(
                    "gzip output overwrites archive".to_string(),
                ));
            }
        }
    }
    if limits.max_entries == 0 {
        return Err(ExtractError::LimitExceeded("max_entries"));
    }

    let compressed_len = file.metadata()?.len();
    let max_total = limits.max_total_uncompressed_bytes;
    let ratio_cap = compressed_len.saturating_mul(limits.max_compression_ratio);
    let cap = max_total.min(ratio_cap);
    let decoder = GzDecoder::new(file);
    let mut out = File::create(&target)?;
    let copy_result = (|| -> Result<u64, ExtractError> {
        let copied = io::copy(&mut decoder.take(cap.saturating_add(1)), &mut out)?;
        if copied > max_total {
            return Err(ExtractError::LimitExceeded("max_total_uncompressed_bytes"));
        }
        if copied > ratio_cap {
            return Err(ExtractError::LimitExceeded("max_compression_ratio"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644))?;
        }
        Ok(copied)
    })();
    match copy_result {
        Ok(copied) => Ok(ExtractReport {
            extracted: vec![target],
            skipped: Vec::new(),
            bytes_written: copied,
        }),
        Err(err) => {
            let _ = fs::remove_file(&target);
            Err(err)
        }
    }
}

fn extract_tar_streams<R: Read, F: FnMut() -> Result<R, ExtractError>>(
    mut open: F,
    dest: &Path,
    limits: &ExtractLimits,
    compressed_len: Option<u64>,
) -> Result<ExtractReport, ExtractError> {
    fs::create_dir_all(dest)?;

    // Pass 1: validate every entry and drain payloads without writing anything.
    let mut plans = Vec::new();
    let mut total_uncompressed: u64 = 0;
    {
        let mut reader = open()?;
        while let Some(entry) = next_entry(&mut reader, limits)? {
            if plans.len() >= limits.max_entries {
                return Err(ExtractError::LimitExceeded("max_entries"));
            }
            let target = safe_join(dest, &entry.name)?;
            if !entry.is_dir {
                total_uncompressed = total_uncompressed
                    .checked_add(entry.size)
                    .ok_or(ExtractError::LimitExceeded("max_total_uncompressed_bytes"))?;
                if total_uncompressed > limits.max_total_uncompressed_bytes {
                    return Err(ExtractError::LimitExceeded("max_total_uncompressed_bytes"));
                }
            }
            drain_payload(&mut reader, entry.size)?;
            plans.push(EntryPlan {
                name: entry.name,
                target,
                is_dir: entry.is_dir,
                size: entry.size,
                unix_mode: entry.unix_mode,
            });
        }
    }

    if let Some(compressed_len) = compressed_len {
        if total_uncompressed > 0
            && total_uncompressed > compressed_len.saturating_mul(limits.max_compression_ratio)
        {
            return Err(ExtractError::LimitExceeded("max_compression_ratio"));
        }
    }

    // Pass 2: stream entries to disk with cleanup on error.
    let mut report = ExtractReport::default();
    let mut reader = open()?;
    for plan in plans {
        let result = extract_tar_entry(&mut reader, &plan, dest, limits, &mut report);
        if let Err(err) = result {
            for path in &report.extracted {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
    }
    Ok(report)
}

fn extract_tar_entry<R: Read>(
    reader: &mut R,
    plan: &EntryPlan,
    dest: &Path,
    limits: &ExtractLimits,
    report: &mut ExtractReport,
) -> Result<(), ExtractError> {
    // Re-check in case the destination changed between passes.
    let checked = safe_join(dest, &plan.name)?;
    if checked != plan.target {
        return Err(ExtractError::UnsafeEntry(plan.name.clone()));
    }
    let entry = next_entry(reader, limits)?.ok_or_else(|| {
        ExtractError::UnsupportedFormat("tar archive changed between passes".to_string())
    })?;
    if entry.name != plan.name || entry.is_dir != plan.is_dir || entry.size != plan.size {
        return Err(ExtractError::UnsupportedFormat(
            "tar archive changed between passes".to_string(),
        ));
    }
    if plan.is_dir {
        drain_payload(reader, plan.size)?;
        fs::create_dir_all(&plan.target)?;
        return Ok(());
    }
    if let Some(parent) = plan.target.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = File::create(&plan.target)?;
    let copy_result = (|| -> Result<(), ExtractError> {
        let remaining = limits.max_total_uncompressed_bytes - report.bytes_written;
        let copied = {
            let mut limited = reader
                .by_ref()
                .take(plan.size)
                .take(remaining.saturating_add(1));
            io::copy(&mut limited, &mut out)?
        };
        if copied > remaining {
            return Err(ExtractError::LimitExceeded("max_total_uncompressed_bytes"));
        }
        if copied != plan.size {
            return Err(invalid_tar("truncated payload"));
        }
        skip_bytes(reader, padding(plan.size))?;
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

fn next_entry<R: Read>(
    reader: &mut R,
    limits: &ExtractLimits,
) -> Result<Option<TarEntry>, ExtractError> {
    let mut pending_longname: Option<String> = None;
    let mut pending_pax_path: Option<String> = None;
    loop {
        let mut block = [0u8; BLOCK];
        if !read_block(reader, &mut block)? {
            return Ok(None);
        }
        if block.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        verify_checksum(&block)?;
        let mode = parse_octal(&block[100..108], "mode")?.map(|m| m as u32);
        let size = parse_octal(&block[124..136], "size")?.unwrap_or(0);
        let typeflag = block[156];
        match typeflag {
            b'L' => {
                if size > limits.max_path_len as u64 + 1 {
                    return Err(ExtractError::LimitExceeded("max_path_len"));
                }
                let mut payload = vec![0u8; size as usize];
                read_exact_bytes(reader, &mut payload, "longname payload")?;
                skip_bytes(reader, padding(size))?;
                let end = payload
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(payload.len());
                let name = String::from_utf8(payload[..end].to_vec()).map_err(|_| {
                    ExtractError::UnsafeEntry("non-UTF-8 tar entry name".to_string())
                })?;
                if name.len() > limits.max_path_len {
                    return Err(ExtractError::LimitExceeded("max_path_len"));
                }
                pending_longname = Some(name);
            }
            b'x' => {
                parse_pax(reader, size, limits, &mut pending_pax_path)?;
                skip_bytes(reader, padding(size))?;
            }
            b'0' | 0 | b'5' => {
                let is_dir = typeflag == b'5';
                let raw_name = field_string(&block[0..100], "entry name")?;
                let prefix = if block[257..263].starts_with(b"ustar") {
                    field_string(&block[345..500], "entry prefix")?
                } else {
                    String::new()
                };
                let name = if let Some(pax) = pending_pax_path.take() {
                    pax
                } else if let Some(long) = pending_longname.take() {
                    long
                } else if !prefix.is_empty() {
                    format!("{prefix}/{raw_name}")
                } else {
                    raw_name
                };
                if name.len() > limits.max_path_len {
                    return Err(ExtractError::LimitExceeded("max_path_len"));
                }
                return Ok(Some(TarEntry {
                    name,
                    is_dir,
                    size,
                    unix_mode: mode,
                }));
            }
            other => {
                let label = if other.is_ascii_graphic() {
                    format!("'{}'", other as char)
                } else {
                    format!("0x{other:02x}")
                };
                return Err(ExtractError::UnsafeEntry(format!(
                    "unsupported tar entry type {label}"
                )));
            }
        }
    }
}

fn parse_pax<R: Read>(
    reader: &mut R,
    size: u64,
    limits: &ExtractLimits,
    path: &mut Option<String>,
) -> Result<(), ExtractError> {
    let mut remaining = size;
    while remaining > 0 {
        let record_remaining = remaining;
        let mut consumed: u64 = 0;
        let mut digits: u64 = 0;
        let mut record_len: u64 = 0;
        loop {
            if remaining == 0 {
                return Err(invalid_tar("truncated pax record length"));
            }
            let b = read_one(reader, "pax record length")?;
            remaining -= 1;
            consumed += 1;
            if b == b' ' {
                break;
            }
            if !b.is_ascii_digit() {
                return Err(invalid_tar("non-decimal pax record length"));
            }
            digits += 1;
            if digits > 19 {
                return Err(invalid_tar("pax record length overflow"));
            }
            record_len = record_len
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u64))
                .ok_or_else(|| invalid_tar("pax record length overflow"))?;
        }
        if record_len < consumed + 3 || record_len > record_remaining {
            return Err(invalid_tar("malformed pax record length"));
        }
        let mut key = Vec::new();
        loop {
            if consumed >= record_len {
                return Err(invalid_tar("malformed pax record"));
            }
            let b = read_one(reader, "pax record key")?;
            remaining -= 1;
            consumed += 1;
            if b == b'=' {
                break;
            }
            if b == b'\n' || b == 0 || key.len() >= MAX_PAX_KEY || record_len - consumed < 2 {
                return Err(invalid_tar("malformed pax record"));
            }
            key.push(b);
        }
        if key.is_empty() || record_len <= consumed {
            return Err(invalid_tar("malformed pax record"));
        }
        let value_len = record_len - consumed - 1;
        if key == b"path" {
            if value_len > limits.max_path_len as u64 {
                return Err(ExtractError::LimitExceeded("max_path_len"));
            }
            let mut value = vec![0u8; value_len as usize];
            read_exact_bytes(reader, &mut value, "pax path")?;
            remaining -= value_len;
            let value = String::from_utf8(value)
                .map_err(|_| ExtractError::UnsafeEntry("non-UTF-8 tar entry name".to_string()))?;
            *path = Some(value);
        } else {
            skip_bytes(reader, value_len)?;
            remaining -= value_len;
        }
        if remaining == 0 {
            return Err(invalid_tar("truncated pax record"));
        }
        let newline = read_one(reader, "pax record terminator")?;
        remaining -= 1;
        if newline != b'\n' {
            return Err(invalid_tar("malformed pax record terminator"));
        }
    }
    Ok(())
}

fn verify_checksum(block: &[u8; BLOCK]) -> Result<(), ExtractError> {
    let expected = parse_octal(&block[148..156], "checksum")?
        .ok_or_else(|| invalid_tar("missing checksum"))?;
    let mut computed: u64 = 0;
    for (i, &b) in block.iter().enumerate() {
        computed += if (148..156).contains(&i) { b' ' } else { b } as u64;
    }
    if computed != expected {
        return Err(invalid_tar("checksum mismatch"));
    }
    Ok(())
}

fn parse_octal(field: &[u8], what: &str) -> Result<Option<u64>, ExtractError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let trimmed = &field[..end];
    let mut start = 0;
    let mut stop = trimmed.len();
    while start < stop && trimmed[start] == b' ' {
        start += 1;
    }
    while stop > start && trimmed[stop - 1] == b' ' {
        stop -= 1;
    }
    if start == stop {
        return Ok(None);
    }
    let mut value: u64 = 0;
    for &b in &trimmed[start..stop] {
        if !(b'0'..=b'7').contains(&b) {
            return Err(invalid_tar(format!("non-octal {what}")));
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or_else(|| invalid_tar(format!("{what} overflow")))?;
    }
    Ok(Some(value))
}

fn field_string(bytes: &[u8], what: &str) -> Result<String, ExtractError> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec())
        .map_err(|_| ExtractError::UnsafeEntry(format!("non-UTF-8 tar {what}")))
}

fn invalid_tar(detail: impl AsRef<str>) -> ExtractError {
    ExtractError::UnsupportedFormat(format!("invalid tar: {}", detail.as_ref()))
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

fn drain_payload<R: Read>(reader: &mut R, size: u64) -> Result<(), ExtractError> {
    skip_bytes(reader, size)?;
    skip_bytes(reader, padding(size))
}

fn read_block<R: Read>(reader: &mut R, buf: &mut [u8; BLOCK]) -> Result<bool, ExtractError> {
    let mut filled = 0;
    while filled < BLOCK {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(invalid_tar("truncated header")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(invalid_tar("truncated header"));
            }
            Err(e) => return Err(ExtractError::Io(e)),
        }
    }
    Ok(true)
}

fn read_exact_bytes<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    what: &str,
) -> Result<(), ExtractError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(invalid_tar(format!("truncated {what}"))),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(invalid_tar(format!("truncated {what}")));
            }
            Err(e) => return Err(ExtractError::Io(e)),
        }
    }
    Ok(())
}

fn read_one<R: Read>(reader: &mut R, what: &str) -> Result<u8, ExtractError> {
    let mut buf = [0u8; 1];
    read_exact_bytes(reader, &mut buf, what)?;
    Ok(buf[0])
}

fn skip_bytes<R: Read>(reader: &mut R, mut len: u64) -> Result<(), ExtractError> {
    let mut buf = [0u8; 8192];
    while len > 0 {
        let chunk = len.min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..chunk]) {
            Ok(0) => return Err(invalid_tar("truncated payload")),
            Ok(n) => len -= n as u64,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(invalid_tar("truncated payload"));
            }
            Err(e) => return Err(ExtractError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256};

    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).expect("write gzip");
        encoder.finish().expect("finish gzip")
    }

    fn tar_header(name: &str, size: u64, typeflag: u8) -> [u8; BLOCK] {
        let mut header = [0u8; BLOCK];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..107].copy_from_slice(b"0000644");
        header[108..115].copy_from_slice(b"0000000");
        header[116..123].copy_from_slice(b"0000000");
        header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u64 = header.iter().map(|&b| b as u64).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        header
    }

    fn tar_archive(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data, typeflag) in entries {
            out.extend_from_slice(&tar_header(name, data.len() as u64, *typeflag));
            out.extend_from_slice(data);
            let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
        out
    }

    #[test]
    fn gzip_extracts_to_name_without_gz_suffix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("note.txt.gz");
        let content = b"hello gzip\n";
        fs::write(&archive, gzip(content)).expect("write gz");
        let dest = dir.path().join("out");
        let report =
            extract_gzip(&archive, &dest, &ExtractLimits::default()).expect("extract gzip");
        let extracted = dest.join("note.txt");
        assert_eq!(report.extracted, vec![extracted.clone()]);
        assert!(report.skipped.is_empty());
        assert_eq!(report.bytes_written, 11);
        let bytes = fs::read(&extracted).expect("read output");
        assert_eq!(bytes, content);
        assert_eq!(
            sha256_hex(&bytes),
            "cc19744a9c456a1d13c6a45c61299b20c80952c22e867bdfbecece10bd2ae150"
        );
    }

    #[test]
    fn tar_extracts_ustar_files_and_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("sample.tar");
        let a = b"tar file a\n";
        let b = b"tar file b\n";
        let bytes = tar_archive(&[
            ("docs/", b"", b'5'),
            ("docs/a.txt", a, b'0'),
            ("b.bin", b, 0),
        ]);
        fs::write(&archive, bytes).expect("write tar");
        let dest = dir.path().join("out");
        let report = extract_tar(&archive, &dest, &ExtractLimits::default()).expect("extract tar");
        assert_eq!(
            report.extracted,
            vec![dest.join("docs/a.txt"), dest.join("b.bin")]
        );
        assert!(report.skipped.is_empty());
        assert_eq!(report.bytes_written, 22);
        assert!(dest.join("docs").is_dir());
        let a_bytes = fs::read(dest.join("docs/a.txt")).expect("read a");
        let b_bytes = fs::read(dest.join("b.bin")).expect("read b");
        assert_eq!(a_bytes, a);
        assert_eq!(b_bytes, b);
        assert_eq!(
            sha256_hex(&a_bytes),
            "02bc0033ab06046f9c5913426454775c793f217811855e0db687ab24e248945d"
        );
        assert_eq!(
            sha256_hex(&b_bytes),
            "19957640617c33008c45c4273bba6a0a99dfe7356297e6fa6e10181935d7cc96"
        );
    }

    #[test]
    fn tar_slip_is_rejected_without_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("out");
        let archive = dir.path().join("slip.tar");
        let bytes = tar_archive(&[("ok.txt", b"ok\n", b'0'), ("../evil.txt", b"evil\n", b'0')]);
        fs::write(&archive, bytes).expect("write tar");
        let err = extract_tar(&archive, &dest, &ExtractLimits::default()).expect_err("reject slip");
        assert!(matches!(err, ExtractError::UnsafeEntry(_)));
        assert!(!dir.path().join("evil.txt").exists());
        assert!(!dest.join("ok.txt").exists());

        let archive_abs = dir.path().join("abs.tar");
        let bytes = tar_archive(&[("ok.txt", b"ok\n", b'0'), ("/etc/evil", b"evil\n", b'0')]);
        fs::write(&archive_abs, bytes).expect("write tar");
        let err =
            extract_tar(&archive_abs, &dest, &ExtractLimits::default()).expect_err("reject abs");
        assert!(matches!(err, ExtractError::UnsafeEntry(_)));
        assert!(!dest.join("ok.txt").exists());
    }

    #[test]
    fn tgz_extracts_gzip_wrapped_tar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("bundle.tgz");
        let a = b"tar file a\n";
        let b = b"tar file b\n";
        let tar = tar_archive(&[
            ("docs/", b"", b'5'),
            ("docs/a.txt", a, b'0'),
            ("b.bin", b, 0),
        ]);
        fs::write(&archive, gzip(&tar)).expect("write tgz");
        let dest = dir.path().join("out");
        let report = extract_tgz(&archive, &dest, &ExtractLimits::default()).expect("extract tgz");
        assert_eq!(
            report.extracted,
            vec![dest.join("docs/a.txt"), dest.join("b.bin")]
        );
        assert_eq!(report.bytes_written, 22);
        let a_bytes = fs::read(dest.join("docs/a.txt")).expect("read a");
        let b_bytes = fs::read(dest.join("b.bin")).expect("read b");
        assert_eq!(
            sha256_hex(&a_bytes),
            "02bc0033ab06046f9c5913426454775c793f217811855e0db687ab24e248945d"
        );
        assert_eq!(
            sha256_hex(&b_bytes),
            "19957640617c33008c45c4273bba6a0a99dfe7356297e6fa6e10181935d7cc96"
        );
    }

    #[test]
    fn tar_and_gzip_limits_are_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("out");
        let archive = dir.path().join("three.tar");
        let bytes = tar_archive(&[
            ("a.txt", b"aaaa", b'0'),
            ("b.txt", b"bbbb", b'0'),
            ("c.txt", b"cccc", b'0'),
        ]);
        fs::write(&archive, &bytes).expect("write tar");
        let limits = ExtractLimits {
            max_entries: 2,
            ..ExtractLimits::default()
        };
        let err = extract_tar(&archive, &dest, &limits).expect_err("entry limit");
        assert!(matches!(err, ExtractError::LimitExceeded("max_entries")));
        let limits = ExtractLimits {
            max_total_uncompressed_bytes: 8,
            ..ExtractLimits::default()
        };
        let err = extract_tar(&archive, &dest, &limits).expect_err("byte limit");
        assert!(matches!(
            err,
            ExtractError::LimitExceeded("max_total_uncompressed_bytes")
        ));
        assert!(!dest.join("a.txt").exists());

        let gz_archive = dir.path().join("ten.bin.gz");
        fs::write(&gz_archive, gzip(b"0123456789")).expect("write gz");
        let limits = ExtractLimits {
            max_total_uncompressed_bytes: 4,
            ..ExtractLimits::default()
        };
        let err = extract_gzip(&gz_archive, &dest, &limits).expect_err("gzip byte limit");
        assert!(matches!(
            err,
            ExtractError::LimitExceeded("max_total_uncompressed_bytes")
        ));
        assert!(!dest.join("ten.bin").exists());

        let tgz_archive = dir.path().join("three.tgz");
        fs::write(&tgz_archive, gzip(&bytes)).expect("write tgz");
        let err = extract_tgz(&tgz_archive, &dest, &limits).expect_err("tgz byte limit");
        assert!(matches!(
            err,
            ExtractError::LimitExceeded("max_total_uncompressed_bytes")
        ));
        assert!(!dest.join("a.txt").exists());
    }

    #[test]
    fn tar_gnu_longname_and_pax_path_are_supported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let content = b"tar file a\n";
        let long_a = format!("very/deep/{}/gnu-long-name.txt", "segment/".repeat(15));
        let long_b = format!("very/deep/{}/pax-long-name.txt", "segment/".repeat(15));

        let gnu_name = format!("{long_a}\0");
        let gnu_archive = dir.path().join("gnu.tar");
        fs::write(
            &gnu_archive,
            tar_archive(&[
                ("././@LongLink", gnu_name.as_bytes(), b'L'),
                ("ignored.txt", content, b'0'),
            ]),
        )
        .expect("write gnu tar");
        let gnu_dest = dir.path().join("gnu-out");
        let report = extract_tar(&gnu_archive, &gnu_dest, &ExtractLimits::default())
            .expect("extract gnu longname");
        assert_eq!(report.extracted, vec![gnu_dest.join(&long_a)]);
        let bytes = fs::read(gnu_dest.join(&long_a)).expect("read gnu output");
        assert_eq!(
            sha256_hex(&bytes),
            "02bc0033ab06046f9c5913426454775c793f217811855e0db687ab24e248945d"
        );

        let body = format!(" path={long_b}\n");
        let mut len = body.len();
        loop {
            let candidate = body.len() + len.to_string().len();
            if candidate == len {
                break;
            }
            len = candidate;
        }
        let pax_payload = format!("{len}{body}");
        let pax_archive = dir.path().join("pax.tar");
        fs::write(
            &pax_archive,
            tar_archive(&[
                ("PaxHeaders.0/file", pax_payload.as_bytes(), b'x'),
                ("ignored.txt", content, b'0'),
            ]),
        )
        .expect("write pax tar");
        let pax_dest = dir.path().join("pax-out");
        let report = extract_tar(&pax_archive, &pax_dest, &ExtractLimits::default())
            .expect("extract pax path");
        assert_eq!(report.extracted, vec![pax_dest.join(&long_b)]);
        let bytes = fs::read(pax_dest.join(&long_b)).expect("read pax output");
        assert_eq!(
            sha256_hex(&bytes),
            "02bc0033ab06046f9c5913426454775c793f217811855e0db687ab24e248945d"
        );
    }
}
