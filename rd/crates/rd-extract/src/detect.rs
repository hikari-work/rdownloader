//! Archive and split detection by file extension and magic bytes (doc 14 §5.3, §5.4).

use std::sync::LazyLock;

use regex::Regex;

use crate::ExtractError;

/// Archive format detected from a file name (doc 14 §5.3 `ArchiveType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArchiveType {
    RarMulti,
    RarMulti2,
    RarMulti3,
    RarMulti4,
    RarSingle,
    SevenZipSingle,
    SevenZipParts,
    ZipSingle,
    ZipMulti,
    ZipMulti2,
    TarSingle,
    TgzSingle,
    GzipSingle,
    Bzip2Single,
    LzhSingle,
    ArjSingle,
    CpioSingle,
}

impl ArchiveType {
    /// Legacy enum name used in logs and API payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RarMulti => "RAR_MULTI",
            Self::RarMulti2 => "RAR_MULTI2",
            Self::RarMulti3 => "RAR_MULTI3",
            Self::RarMulti4 => "RAR_MULTI4",
            Self::RarSingle => "RAR_SINGLE",
            Self::SevenZipSingle => "SEVENZIP_SINGLE",
            Self::SevenZipParts => "SEVENZIP_PARTS",
            Self::ZipSingle => "ZIP_SINGLE",
            Self::ZipMulti => "ZIP_MULTI",
            Self::ZipMulti2 => "ZIP_MULTI2",
            Self::TarSingle => "TAR_SINGLE",
            Self::TgzSingle => "TGZ_SINGLE",
            Self::GzipSingle => "GZIP_SINGLE",
            Self::Bzip2Single => "BZIP2_SINGLE",
            Self::LzhSingle => "LZH_SINGLE",
            Self::ArjSingle => "ARJ_SINGLE",
            Self::CpioSingle => "CPIO_SINGLE",
        }
    }

    /// True when the type names a multi-part archive set.
    pub const fn is_multi_part(self) -> bool {
        matches!(
            self,
            Self::RarMulti
                | Self::RarMulti2
                | Self::RarMulti3
                | Self::RarMulti4
                | Self::SevenZipParts
                | Self::ZipMulti
                | Self::ZipMulti2
        )
    }

    const fn tar_family(self) -> bool {
        matches!(self, Self::TarSingle | Self::TgzSingle | Self::GzipSingle)
    }
}

/// Split-file joiner detected from a file name (doc 14 §5.4 `SplitType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SplitType {
    XtreamSplit,
    UnixSplit,
    HjSplit,
    HachaSplit,
}

impl SplitType {
    /// Legacy enum name used in logs and API payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XtreamSplit => "XTREMSPLIT",
            Self::UnixSplit => "UNIX_SPLIT",
            Self::HjSplit => "HJ_SPLIT",
            Self::HachaSplit => "HACHA_SPLIT",
        }
    }
}

/// Either an archive format or a split-file joiner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "format", rename_all = "snake_case")]
pub enum ArchiveKind {
    Archive(ArchiveType),
    Split(SplitType),
}

impl ArchiveKind {
    /// Legacy label for logs and API payloads.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive(t) => t.as_str(),
            Self::Split(s) => s.as_str(),
        }
    }
}

/// Result of extension plus magic detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detected {
    pub kind: ArchiveKind,
    /// Magic bytes were present and authoritative; `None` when only the extension matched.
    pub magic: Option<ArchiveType>,
}

static RAR_MULTI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(.*)\.(part|p)(\.?)(\d{1,3})(\..*?|)\.rar$").expect("static regex")
});
static RAR_MULTI2: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.(\d{3})\.rar$").expect("static regex"));
static RAR_MULTI3_PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.([r-z]\d{2})$").expect("static regex"));
static RAR_MULTI4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.([0-9]{3})$").expect("static regex"));
static SEVENZIP_PARTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.7z\.(\d{1,3})$").expect("static regex"));
static ZIP_MULTI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.zip\.(\d{1,3})$").expect("static regex"));
static ZIP_MULTI2: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.z(ip|\d{1,3})$").expect("static regex"));
static XTREAM_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.(\d{1,3})\.xtm$").expect("static regex"));
static HACHA_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.(\d|[1-9][0-9]{1,2})$").expect("static regex"));
static HJ_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*)\.([0-9]{3})$").expect("static regex"));

/// Extensions that are archives, not UNIX split suffixes (`.rar` etc. are lowercase 3-letter names).
const NON_SPLIT_SUFFIXES: &[&str] = &[
    "zip", "rar", "tar", "tgz", "gz", "bz2", "7z", "lzh", "lha", "arj", "cpio", "xtm", "txt",
    "dat", "bin", "exe", "dll", "pdf", "jpg", "jpeg", "png", "gif", "webp", "mp3", "mp4", "mkv",
    "avi", "mov", "wav", "flac", "ogg", "log", "json", "xml", "html", "htm", "md", "iso", "img",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "ini", "cfg", "conf", "bak", "tmp", "part",
    "nfo", "sfv", "sub", "idx", "srt", "epub", "apk", "deb", "rpm", "sh",
];

/// Archive type from a file name, including multi-part variants.
pub fn archive_type_for_name(name: &str) -> Option<ArchiveType> {
    let file = file_name(name);
    if RAR_MULTI.is_match(file) {
        return Some(ArchiveType::RarMulti);
    }
    if RAR_MULTI2.is_match(file) {
        return Some(ArchiveType::RarMulti2);
    }
    if SEVENZIP_PARTS.is_match(file) {
        return Some(ArchiveType::SevenZipParts);
    }
    if ZIP_MULTI.is_match(file) {
        return Some(ArchiveType::ZipMulti);
    }
    let lower = file.to_ascii_lowercase();
    if lower.ends_with(".7z") {
        return Some(ArchiveType::SevenZipSingle);
    }
    if lower.ends_with(".zip") {
        return Some(ArchiveType::ZipSingle);
    }
    if ZIP_MULTI2.is_match(file) && !lower.ends_with(".zip") {
        return Some(ArchiveType::ZipMulti2);
    }
    if lower.ends_with(".tar") {
        return Some(ArchiveType::TarSingle);
    }
    if lower.ends_with(".tgz") {
        return Some(ArchiveType::TgzSingle);
    }
    if lower.ends_with(".gz") {
        return Some(ArchiveType::GzipSingle);
    }
    if lower.ends_with(".bz2") {
        return Some(ArchiveType::Bzip2Single);
    }
    if lower.ends_with(".lha") || lower.ends_with(".lzh") {
        return Some(ArchiveType::LzhSingle);
    }
    if lower.ends_with(".arj") {
        return Some(ArchiveType::ArjSingle);
    }
    if lower.ends_with(".cpio") {
        return Some(ArchiveType::CpioSingle);
    }
    if RAR_MULTI3_PART.is_match(file) {
        return Some(ArchiveType::RarMulti3);
    }
    if lower.ends_with(".rar") {
        return Some(ArchiveType::RarSingle);
    }
    if RAR_MULTI4.is_match(file) {
        return Some(ArchiveType::RarMulti4);
    }
    None
}

/// Split joiner type from a file name. Joiner order matches legacy `initExtractors()`.
pub fn detect_split_type(name: &str) -> Option<SplitType> {
    let file = file_name(name);
    // Unix split: lowercase 2-4 letter suffix; archive extensions are excluded by design.
    if let Some((_, suffix)) = file.rsplit_once('.') {
        if (2..=4).contains(&suffix.len())
            && suffix.bytes().all(|b| b.is_ascii_lowercase())
            && !NON_SPLIT_SUFFIXES.contains(&suffix)
        {
            return Some(SplitType::UnixSplit);
        }
    }
    if XTREAM_SPLIT.is_match(file) {
        return Some(SplitType::XtreamSplit);
    }
    if HACHA_SPLIT.is_match(file) {
        return Some(SplitType::HachaSplit);
    }
    if HJ_SPLIT.is_match(file) {
        return Some(SplitType::HjSplit);
    }
    None
}

/// Extension-only detection preserving legacy engine order: joiners first, then ZIP, then the rest.
pub fn detect_kind(name: &str) -> Option<ArchiveKind> {
    if let Some(split) = detect_split_type(name) {
        return Some(ArchiveKind::Split(split));
    }
    archive_type_for_name(name).map(ArchiveKind::Archive)
}

/// Archive type from leading file bytes. `None` for split files and unknown signatures.
pub fn detect_by_magic(head: &[u8]) -> Option<ArchiveType> {
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some(ArchiveType::ZipSingle);
    }
    if head.starts_with(b"Rar!\x1a\x07\x00") || head.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Some(ArchiveType::RarSingle);
    }
    if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(ArchiveType::SevenZipSingle);
    }
    if head.starts_with(b"\x1f\x8b") {
        return Some(ArchiveType::GzipSingle);
    }
    if head.starts_with(b"BZh") {
        return Some(ArchiveType::Bzip2Single);
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(ArchiveType::TarSingle);
    }
    None
}

/// Combined extension and magic detection.
///
/// A recognized magic signature that contradicts the extension fails with
/// [`ExtractError::FormatMismatch`] instead of guessing (doc 14 §5.5).
pub fn detect_archive(name: &str, head: &[u8]) -> Result<Detected, ExtractError> {
    let ext = detect_kind(name);
    let magic = detect_by_magic(head);
    match (ext, magic) {
        (Some(ArchiveKind::Split(split)), _) => Ok(Detected {
            kind: ArchiveKind::Split(split),
            magic: None,
        }),
        (Some(ArchiveKind::Archive(expected)), Some(found)) => {
            if magic_matches(expected, found) {
                Ok(Detected {
                    kind: ArchiveKind::Archive(expected),
                    magic: Some(found),
                })
            } else {
                Err(ExtractError::FormatMismatch {
                    expected: expected.as_str(),
                    found: found.as_str(),
                })
            }
        }
        (Some(ArchiveKind::Archive(expected)), None) => Ok(Detected {
            kind: ArchiveKind::Archive(expected),
            magic: None,
        }),
        (None, Some(found)) => Ok(Detected {
            kind: ArchiveKind::Archive(found),
            magic: Some(found),
        }),
        (None, None) => Err(ExtractError::UnsupportedFormat(name.to_string())),
    }
}

fn magic_matches(expected: ArchiveType, found: ArchiveType) -> bool {
    match expected {
        ArchiveType::ZipSingle | ArchiveType::ZipMulti | ArchiveType::ZipMulti2 => {
            found == ArchiveType::ZipSingle
        }
        ArchiveType::RarSingle
        | ArchiveType::RarMulti
        | ArchiveType::RarMulti2
        | ArchiveType::RarMulti3
        | ArchiveType::RarMulti4 => found == ArchiveType::RarSingle,
        ArchiveType::SevenZipSingle | ArchiveType::SevenZipParts => {
            found == ArchiveType::SevenZipSingle
        }
        ArchiveType::TarSingle => found == ArchiveType::TarSingle,
        ArchiveType::TgzSingle => expected.tar_family() && found == ArchiveType::GzipSingle,
        ArchiveType::GzipSingle => found == ArchiveType::GzipSingle,
        ArchiveType::Bzip2Single => found == ArchiveType::Bzip2Single,
        ArchiveType::LzhSingle | ArchiveType::ArjSingle | ArchiveType::CpioSingle => false,
    }
}

fn file_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_single_archive_types_by_extension() {
        let cases = [
            ("a.rar", ArchiveType::RarSingle),
            ("a.7z", ArchiveType::SevenZipSingle),
            ("a.zip", ArchiveType::ZipSingle),
            ("a.tar", ArchiveType::TarSingle),
            ("a.tgz", ArchiveType::TgzSingle),
            ("a.gz", ArchiveType::GzipSingle),
            ("a.bz2", ArchiveType::Bzip2Single),
            ("a.lha", ArchiveType::LzhSingle),
            ("a.arj", ArchiveType::ArjSingle),
            ("a.cpio", ArchiveType::CpioSingle),
        ];
        for (name, expected) in cases {
            assert_eq!(
                detect_kind(name),
                Some(ArchiveKind::Archive(expected)),
                "{name}"
            );
        }
    }

    #[test]
    fn detects_multipart_archives() {
        assert_eq!(
            detect_kind("Movie.part1.rar"),
            Some(ArchiveKind::Archive(ArchiveType::RarMulti))
        );
        assert_eq!(
            detect_kind("Movie.p02.rar"),
            Some(ArchiveKind::Archive(ArchiveType::RarMulti))
        );
        assert_eq!(
            detect_kind("Movie.002.rar"),
            Some(ArchiveKind::Archive(ArchiveType::RarMulti2))
        );
        assert_eq!(
            detect_kind("Movie.r01"),
            Some(ArchiveKind::Archive(ArchiveType::RarMulti3))
        );
        assert_eq!(
            archive_type_for_name("Set.7z.002"),
            Some(ArchiveType::SevenZipParts)
        );
        assert_eq!(
            detect_kind("Set.z01"),
            Some(ArchiveKind::Archive(ArchiveType::ZipMulti2))
        );
        assert_eq!(
            archive_type_for_name("Set.zip.002"),
            Some(ArchiveType::ZipMulti)
        );
    }

    #[test]
    fn split_joiners_win_over_archive_parts() {
        assert_eq!(
            detect_kind("data.001"),
            Some(ArchiveKind::Split(SplitType::HjSplit))
        );
        assert_eq!(
            detect_kind("data.7z.001"),
            Some(ArchiveKind::Split(SplitType::HjSplit))
        );
        assert_eq!(
            detect_kind("data.001.xtm"),
            Some(ArchiveKind::Split(SplitType::XtreamSplit))
        );
        assert_eq!(
            detect_kind("data.0"),
            Some(ArchiveKind::Split(SplitType::HachaSplit))
        );
        assert_eq!(
            detect_kind("data.ab"),
            Some(ArchiveKind::Split(SplitType::UnixSplit))
        );
        assert_eq!(
            detect_kind("data.rar"),
            Some(ArchiveKind::Archive(ArchiveType::RarSingle))
        );
    }

    #[test]
    fn detects_magic_and_rejects_mismatch() {
        let zip = b"PK\x03\x04rest";
        assert_eq!(detect_by_magic(zip), Some(ArchiveType::ZipSingle));
        assert_eq!(
            detect_by_magic(b"Rar!\x1a\x07\x00"),
            Some(ArchiveType::RarSingle)
        );
        assert_eq!(
            detect_by_magic(b"Rar!\x1a\x07\x01\x00"),
            Some(ArchiveType::RarSingle)
        );
        assert_eq!(
            detect_by_magic(b"7z\xbc\xaf\x27\x1c"),
            Some(ArchiveType::SevenZipSingle)
        );
        assert_eq!(
            detect_by_magic(b"\x1f\x8b\x08"),
            Some(ArchiveType::GzipSingle)
        );
        assert_eq!(detect_by_magic(b"BZh9"), Some(ArchiveType::Bzip2Single));
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect_by_magic(&tar), Some(ArchiveType::TarSingle));

        let ok = detect_archive("a.zip", zip).expect("extension matches magic");
        assert_eq!(ok.kind, ArchiveKind::Archive(ArchiveType::ZipSingle));
        assert_eq!(ok.magic, Some(ArchiveType::ZipSingle));

        let mismatch = detect_archive("a.zip", b"Rar!\x1a\x07\x00");
        assert!(matches!(mismatch, Err(ExtractError::FormatMismatch { .. })));

        let by_magic_only = detect_archive("blob.bin", zip).expect("magic-only detection");
        assert_eq!(
            by_magic_only.kind,
            ArchiveKind::Archive(ArchiveType::ZipSingle)
        );
        let no_head = detect_archive("a.zip", b"").expect("empty head falls back to extension");
        assert_eq!(no_head.kind, ArchiveKind::Archive(ArchiveType::ZipSingle));

        assert!(matches!(
            detect_archive("blob.bin", b"plain text"),
            Err(ExtractError::UnsupportedFormat(_))
        ));
    }
}
