//! Regex dialect normalization and exception ledger for legacy Java URL patterns.
//!
//! Legacy Java patterns use lookaround, possessive quantifiers and `\Q...\E` quoting, which the
//! Rust `regex` crate rejects. [`normalize_quoted`] and [`rewrite_pattern`] produce Rust-compatible
//! matcher patterns; every rewrite is recorded in `url-dialect-exceptions.json` with the legacy
//! pattern, feature, strategy and bounded exception. Family core templates (XFS/Yeti/KVS) keep
//! legacy evidence and are planned as native family matchers in `rd-plugins` instead of shipped
//! lookaround regexes.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::inventory::normalize_quoted;
use crate::inventory::{Inventory, PluginRecord};

/// Schema version of `url-dialect-exceptions.json`.
pub const EXCEPTION_SCHEMA: u32 = 1;

/// Exception file schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionFile {
    /// Schema version.
    pub schema: u32,
    /// Entries, sorted by class then legacy pattern.
    pub exceptions: Vec<ExceptionEntry>,
}

/// One recorded dialect exception or rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionEntry {
    /// Legacy class name.
    pub class: String,
    /// Legacy pattern (normalized only for `\Q...\E` quoting).
    pub legacy_pattern: String,
    /// Dialect features found in the legacy pattern.
    pub feature: Vec<String>,
    /// `rewrite`, `native-family-matcher`, or `fancy-regex-allowlist`.
    pub strategy: String,
    /// Bounded input/exception strategy explanation.
    pub bounded_exception: String,
    /// Rust-compatible pattern when `strategy == "rewrite"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewritten_pattern: Option<String>,
    /// Matcher family for `native-family-matcher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_matcher: Option<String>,
}

/// Errors writing the exceptions file.
#[derive(Debug, Error)]
pub enum DialectError {
    /// Failed writing exceptions JSON.
    #[error("failed writing exceptions to {path}: {source}")]
    Write {
        /// Destination path.
        path: std::path::PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed serializing exceptions.
    #[error("failed serializing exceptions: {0}")]
    Json(#[from] serde_json::Error),
}

/// Unsupported regex-dialect features present in `pattern`.
pub fn features_of(pattern: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    if pattern.contains("(?!") {
        out.push("negative-lookahead");
    }
    if pattern.contains("(?=") {
        out.push("positive-lookahead");
    }
    if pattern.contains("(?<!") {
        out.push("negative-lookbehind");
    }
    if pattern.contains("(?<=") {
        out.push("positive-lookbehind");
    }
    if pattern.contains("(?>") {
        out.push("atomic-group");
    }
    if pattern.contains("&&") {
        out.push("class-intersection");
    }
    if pattern.contains("\\Q") || pattern.contains("\\E") {
        out.push("quote-escape");
    }
    if has_possessive(pattern) {
        out.push("possessive-quantifier");
    }
    if has_backreference(pattern) {
        out.push("backreference");
    }
    if invalid_word_dash_range(pattern) {
        out.push("invalid-char-range");
    }
    out
}

fn has_possessive(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if matches!(bytes[i], b'*' | b'+' | b'?' | b'}') && bytes[i + 1] == b'+' {
            return true;
        }
        i += 1;
    }
    false
}

fn has_backreference(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes[i + 1].is_ascii_digit() && bytes[i + 1] != b'0' {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

fn invalid_word_dash_range(pattern: &str) -> bool {
    pattern.contains(r"[\w-\.") || pattern.contains(r"[\w-/")
}

fn find_group_end(pattern: &str, open: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => in_class = true,
            b'(' => depth += 1,
            b')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Rewrites unsupported dialect constructs into a Rust `regex`-compatible matcher pattern.
///
/// Lookaround groups are dropped (the exception entry records the resulting over-match and the
/// plugin decrypt/check path rejects excluded URLs); possessive quantifier `+` suffixes are
/// removed; the invalid `[\w-\.]` class becomes `[\w.\-]`. Returns `None` when the pattern
/// already compiles and has no unsupported construct.
pub fn rewrite_pattern(pattern: &str) -> Option<String> {
    let features = features_of(pattern);
    if features.is_empty() {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0usize;
    let mut in_class = false;
    let mut changed = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let end = (i + 2).min(bytes.len());
            out.push_str(&pattern[i..end]);
            i = end;
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            out.push('[');
            i += 1;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            let ch = pattern[i..].chars().next().expect("valid utf-8");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            let rest = &pattern[i..];
            if rest.starts_with("(?!")
                || rest.starts_with("(?=")
                || rest.starts_with("(?<!")
                || rest.starts_with("(?<=")
            {
                let close = find_group_end(pattern, i)?;
                i = close + 1;
                if matches!(bytes.get(i), Some(b'?') | Some(b'*') | Some(b'+')) {
                    i += 1;
                }
                changed = true;
                continue;
            }
        }
        if matches!(b, b'*' | b'+' | b'?' | b'}') && bytes.get(i + 1) == Some(&b'+') {
            out.push(b as char);
            i += 2;
            changed = true;
            continue;
        }
        let ch = pattern[i..].chars().next().expect("valid utf-8");
        out.push(ch);
        i += ch.len_utf8();
    }
    let fixed = out
        .replace(r"[\w-\.]", r"[\w.\-]")
        .replace(r"[\w-/]", r"[\w\-/]");
    if fixed != pattern {
        changed = true;
    }
    if changed {
        Some(fixed)
    } else {
        None
    }
}

/// Builds the dialect exception ledger from a scanned inventory.
pub fn build_exceptions(inventory: &Inventory) -> ExceptionFile {
    let mut exceptions = Vec::new();
    for record in inventory.hosters.iter().chain(inventory.decrypters.iter()) {
        if let Some(family) = record.family.as_deref() {
            for pattern in &record.urls {
                if pattern.is_empty() {
                    continue;
                }
                exceptions.push(ExceptionEntry {
                    class: record.class.clone(),
                    legacy_pattern: pattern.clone(),
                    feature: vec![format!("family-core:{family}")],
                    strategy: "native-family-matcher".to_string(),
                    bounded_exception: format!(
                        "native {family} matcher in rd-plugins parses host and path segments without lookaround; bounded input 4096-byte URL; pattern kept as legacy evidence only"
                    ),
                    rewritten_pattern: None,
                    family_matcher: Some(family.to_string()),
                });
            }
        }
        for rewrite in &record.url_rewrites {
            exceptions.push(ExceptionEntry {
                class: record.class.clone(),
                legacy_pattern: rewrite.legacy.clone(),
                feature: rewrite.features.clone(),
                strategy: "rewrite".to_string(),
                bounded_exception:
                    "lookaround removed and possessive quantifiers normalized; matcher may over-match excluded prefixes, plugin decrypt rejects them; input URL bounded to 4096 bytes"
                        .to_string(),
                rewritten_pattern: Some(rewrite.rewritten.clone()),
                family_matcher: None,
            });
        }
    }
    exceptions.sort_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| a.legacy_pattern.cmp(&b.legacy_pattern))
    });
    ExceptionFile {
        schema: EXCEPTION_SCHEMA,
        exceptions,
    }
}

/// Serializes and writes the exception file, creating parent directories.
pub fn write_exceptions(file: &ExceptionFile, path: &Path) -> Result<(), DialectError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| DialectError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let mut json = serde_json::to_string_pretty(file)?;
    json.push('\n');
    fs::write(path, json).map_err(|source| DialectError::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// True when `pattern` compiles with the Rust `regex` crate (empty patterns are not shipped).
pub fn compiles(pattern: &str) -> bool {
    Regex::new(pattern).is_ok()
}

/// Checks whether a record's pattern is covered by a bounded exception.
pub fn covered_by_exception(file: &ExceptionFile, record: &PluginRecord, pattern: &str) -> bool {
    file.exceptions.iter().any(|entry| {
        entry.class == record.class
            && entry.legacy_pattern == normalize_quoted(pattern)
            && !entry.bounded_exception.trim().is_empty()
            && matches!(
                entry.strategy.as_str(),
                "rewrite" | "native-family-matcher" | "fancy-regex-allowlist"
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{InventoryCounts, PluginRecord, SourceInfo, UrlRewrite};

    fn record(class: &str, urls: Vec<String>, rewrites: Vec<UrlRewrite>) -> PluginRecord {
        PluginRecord {
            class: class.to_string(),
            file: "decrypter/Sample.java".to_string(),
            names: vec!["example.com".to_string()],
            domains: vec!["example.com".to_string()],
            interface_version: Some(3),
            revision: Some(1),
            extends: Some("PluginForDecrypt".to_string()),
            annotation_line: 1,
            abstract_class: false,
            urls,
            url_source: "generated".to_string(),
            url_builder: Some("getAnnotationUrls".to_string()),
            dependencies: Vec::new(),
            script_indicators: Vec::new(),
            captcha_indicators: Vec::new(),
            login_indicators: Vec::new(),
            drm_indicators: Vec::new(),
            password_indicators: Vec::new(),
            uses_br_get_page: false,
            instance_count: 1,
            fixture_note: None,
            family: None,
            url_rewrites: rewrites,
        }
    }

    #[test]
    fn rewrite_strips_lookaround_possessive_and_fixes_ranges() {
        let look = r"https?://(?:www\.)?example\.com/(?!(?:a|b)/)[a-z0-9\-]+";
        let rewritten = rewrite_pattern(look).expect("lookaround is rewritten");
        assert!(!rewritten.contains("(?!"), "{rewritten}");
        assert!(Regex::new(&rewritten).is_ok(), "{rewritten}");

        let possessive = r"https?://example\.com/s/([a-z]+)(?:/[a-z]*+)?+(?!\.html)";
        let rewritten = rewrite_pattern(possessive).expect("possessive rewritten");
        assert!(Regex::new(&rewritten).is_ok(), "{rewritten}");
        assert!(!rewritten.contains("*+") && !rewritten.contains("?+"));

        let class = r"https?://example\.com/(.*#?set/(\d+)|[\w-\.]+)";
        let rewritten = rewrite_pattern(class).expect("char class rewritten");
        assert!(Regex::new(&rewritten).is_ok(), "{rewritten}");
        assert_eq!(rewrite_pattern(r"https?://example\.com/.+"), None);
    }

    #[test]
    fn lookahead_quantifier_is_dropped_with_group() {
        let pattern = r"https?://(?!www\.)?[a-z0-9\-]+\.example\.com/?$";
        let rewritten = rewrite_pattern(pattern).expect("rewritten");
        assert!(rewritten.starts_with("https?://["), "{rewritten}");
        assert!(Regex::new(&rewritten).is_ok(), "{rewritten}");
    }

    #[test]
    fn exceptions_cover_rewrites_and_family_matchers() {
        let rewrite = UrlRewrite {
            legacy: "https?://(?!x)y".to_string(),
            rewritten: "https?://y".to_string(),
            features: vec!["negative-lookahead".to_string()],
        };
        let mut family = record(
            "jd.plugins.hoster.FamilyHost",
            vec!["https?://(?!x)y".to_string()],
            Vec::new(),
        );
        family.family = Some("YetiShareCore".to_string());
        let inventory = Inventory {
            schema: crate::inventory::CATALOG_SCHEMA,
            source: SourceInfo {
                root: "JDownloader/src/jd/plugins".to_string(),
                file_count: 1,
                plugin_file_count: 2,
                revision_min: Some(1),
                revision_max: Some(1),
            },
            counts: InventoryCounts {
                hosters: 1,
                decrypters: 1,
                decrypter_instances: 1,
            },
            hosters: vec![family],
            decrypters: vec![record(
                "jd.plugins.decrypter.Sample",
                vec!["https?://y".to_string()],
                vec![rewrite],
            )],
            decrypter_instances: Vec::new(),
        };
        let file = build_exceptions(&inventory);
        assert_eq!(file.exceptions.len(), 2);
        let family_entry = file
            .exceptions
            .iter()
            .find(|entry| entry.strategy == "native-family-matcher")
            .expect("family exception");
        assert_eq!(
            family_entry.family_matcher.as_deref(),
            Some("YetiShareCore")
        );
        let decrypt = inventory.decrypters[0].clone();
        assert!(covered_by_exception(
            &file,
            &decrypt,
            &decrypt.url_rewrites[0].legacy
        ));
        assert!(!covered_by_exception(&file, &decrypt, "https?://unrelated"));
    }
}
