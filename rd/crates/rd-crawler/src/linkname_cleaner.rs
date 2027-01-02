//! Archive-aware package and display name cleaning (`LinknameCleaner` equivalent).

use std::sync::LazyLock;

use regex::Regex;

const ARCHIVE_SUFFIX_PATTERNS: &[&str] = &[
    r"(?i)\.part\d{1,3}\.rar$",
    r"(?i)\.part\d{1,3}$",
    r"(?i)\.vol\d+(?:\+\d+)?\.par2$",
    r"(?i)\.vol\d+(?:\+\d+)?$",
    r"(?i)\.r\d{2,3}$",
    r"(?i)\.(?:7z|zip|rar|tar|tgz|gz|bz2|xz)\.\d{3}$",
    r"(?i)\._a$",
];

static ARCHIVE_SUFFIX_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    ARCHIVE_SUFFIX_PATTERNS
        .iter()
        .map(|pattern| Regex::new(pattern).expect("static archive suffix regex"))
        .collect()
});

static ARCHIVE_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:rar|zip|7z|tar|tgz|gz|bz2|xz|par2|mkv|mp4|avi|mov|mp3|flac|epub|pdf)$")
        .expect("archive extension regex is valid")
});

/// Strip known archive part suffixes from the end of a filename or package name.
pub fn strip_archive_suffix(name: &str) -> String {
    let mut current = name.trim().to_string();
    loop {
        let mut changed = false;
        for regex in ARCHIVE_SUFFIX_RES.iter() {
            if let Some(stripped) = regex
                .find(&current)
                .map(|m| current[..m.start()].to_string())
            {
                if !stripped.trim().is_empty() {
                    current = stripped;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }
    current
}

/// Trim trailing spaces and punctuation used as separators.
pub fn clean_package_name(name: &str) -> String {
    let mut current = name.trim().to_string();
    loop {
        let trimmed = current
            .trim_end_matches(|c: char| {
                c.is_whitespace() || matches!(c, '.' | '-' | '_' | ',' | ';' | ':')
            })
            .to_string();
        if trimmed == current {
            break;
        }
        current = trimmed;
    }
    current
}

/// Derive a package name from a filename, archive-part aware.
///
/// Returns `None` when no meaningful name remains.
pub fn derive_package_name_from_filename(filename: &str) -> Option<String> {
    let name = filename.trim();
    if name.is_empty() || name.eq_ignore_ascii_case("unknownFileName") {
        return None;
    }
    let stripped = strip_archive_suffix(name);
    let without_ext = ARCHIVE_EXT_RE
        .find(&stripped)
        .map(|m| stripped[..m.start()].to_string())
        .unwrap_or(stripped);
    let cleaned = clean_package_name(&without_ext);
    if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("unknownFileName") {
        return None;
    }
    Some(cleaned)
}

/// Clean a display name without changing its extension.
pub fn clean_display_name(name: &str) -> String {
    clean_package_name(&strip_archive_suffix(name))
}

/// True when the filename looks like an archive member archive file.
pub fn is_archive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".rar", ".zip", ".7z", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".par2",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}
