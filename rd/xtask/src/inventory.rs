//! Plugin inventory scanner for the read-only legacy Java plugin source.
//!
//! Text/regex scan of `hoster/**/*.java` and `decrypter/**/*.java`: no Java compilation.
//! Annotation literals are parsed with a small string-aware scanner so regex braces and
//! parentheses inside quoted `urls` entries cannot truncate the annotation body.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Top-level plugin inventory emitted by `xtask inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// RFC 3339 UTC timestamp of the scan.
    pub generated_at: String,
    /// Number of scanned hoster and decrypter records.
    pub counts: InventoryCounts,
    /// Records from `@HostPlugin` classes.
    pub hosters: Vec<PluginRecord>,
    /// Records from `@DecrypterPlugin` classes.
    pub decrypters: Vec<PluginRecord>,
}

/// Record counts per plugin kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryCounts {
    /// Number of hoster records.
    pub hosters: usize,
    /// Number of decrypter records.
    pub decrypters: usize,
}

/// One annotated legacy plugin class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRecord {
    /// Fully qualified class name when a `package` declaration is present.
    pub class: String,
    /// Source path relative to the scanned plugin root, using `/` separators.
    pub file: String,
    /// Literal `names = { ... }` values from the annotation.
    pub names: Vec<String>,
    /// Domain strings from literal `new String[] { ... }` entries in `getPluginDomains()`.
    pub domains: Vec<String>,
    /// `interfaceVersion` annotation argument when present.
    pub interface_version: Option<u32>,
    /// Numeric legacy revision stripped from `$Revision: N $` when present.
    pub revision: Option<u64>,
    /// Direct superclass name from the class declaration when present.
    pub extends: Option<String>,
}

/// Errors raised while scanning the legacy plugin source.
#[derive(Debug, Error)]
pub enum InventoryError {
    /// Source argument does not point to a directory.
    #[error("source path is not a directory: {0}")]
    SourceNotDir(PathBuf),
    /// Source directory has neither `hoster/` nor `decrypter/`.
    #[error("source has no hoster or decrypter directory: {0}")]
    NoPluginDirs(PathBuf),
    /// File or directory read failure.
    #[error("failed reading {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A Java source file is not valid UTF-8.
    #[error("invalid utf-8 in {path}: {source}")]
    Utf8 {
        /// Path of the invalid file.
        path: PathBuf,
        /// Underlying UTF-8 error.
        #[source]
        source: std::str::Utf8Error,
    },
    /// Failed writing the inventory file.
    #[error("failed writing inventory to {path}: {source}")]
    Write {
        /// Output path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed serializing the inventory.
    #[error("failed serializing inventory: {0}")]
    Json(#[from] serde_json::Error),
}

/// Scans a legacy plugins root (`hoster/` and `decrypter/` below it) into an inventory.
pub fn scan(source: &Path) -> Result<Inventory, InventoryError> {
    if !source.is_dir() {
        return Err(InventoryError::SourceNotDir(source.to_path_buf()));
    }
    let hoster_dir = source.join("hoster");
    let decrypter_dir = source.join("decrypter");
    if !hoster_dir.is_dir() && !decrypter_dir.is_dir() {
        return Err(InventoryError::NoPluginDirs(source.to_path_buf()));
    }
    let hosters = scan_kind(source, &hoster_dir, "@HostPlugin")?;
    let decrypters = scan_kind(source, &decrypter_dir, "@DecrypterPlugin")?;
    Ok(Inventory {
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        counts: InventoryCounts {
            hosters: hosters.len(),
            decrypters: decrypters.len(),
        },
        hosters,
        decrypters,
    })
}

/// Serializes an inventory as pretty JSON with a trailing newline.
pub fn render_json(inventory: &Inventory) -> Result<String, InventoryError> {
    let mut json = serde_json::to_string_pretty(inventory)?;
    json.push('\n');
    Ok(json)
}

/// Renders and writes the inventory JSON, creating parent directories when needed.
pub fn write_inventory(inventory: &Inventory, path: &Path) -> Result<(), InventoryError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| InventoryError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let json = render_json(inventory)?;
    fs::write(path, json).map_err(|source| InventoryError::Write {
        path: path.to_path_buf(),
        source,
    })
}

fn scan_kind(
    source: &Path,
    dir: &Path,
    annotation: &str,
) -> Result<Vec<PluginRecord>, InventoryError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    collect_java_files(dir, &mut files)?;
    files.sort();
    let mut records = Vec::new();
    for path in files {
        if let Some(record) = parse_java_file(source, &path, annotation)? {
            records.push(record);
        }
    }
    Ok(records)
}

fn collect_java_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), InventoryError> {
    let entries = fs::read_dir(dir).map_err(|source| InventoryError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| InventoryError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| InventoryError::Read {
            path: entry.path(),
            source,
        })?;
        children.push((entry.path(), file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, file_type) in children {
        if file_type.is_dir() {
            collect_java_files(&path, out)?;
        } else if file_type.is_file() && path.extension() == Some(OsStr::new("java")) {
            out.push(path);
        }
    }
    Ok(())
}

fn parse_java_file(
    source: &Path,
    path: &Path,
    annotation_name: &str,
) -> Result<Option<PluginRecord>, InventoryError> {
    let bytes = fs::read(path).map_err(|source| InventoryError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            return Err(InventoryError::Utf8 {
                path: path.to_path_buf(),
                source: err.utf8_error(),
            });
        }
    };
    let clean = sanitize_comments(&text);
    let Some(annotation) = find_annotation(&clean, annotation_name) else {
        return Ok(None);
    };
    let body = &clean[annotation.body_start..annotation.body_end];
    let (class_name, extends) = parse_class_header(&clean, annotation.end, path);
    let class = match PACKAGE_RE.captures(&clean).and_then(|caps| caps.get(1)) {
        Some(pkg) => format!("{}.{}", pkg.as_str(), class_name),
        None => class_name,
    };
    let names = find_field(body, "names")
        .map(parse_string_set)
        .unwrap_or_default();
    let interface_version = find_field(body, "interfaceVersion").and_then(parse_u32_prefix);
    let revision = find_field(body, "revision").and_then(parse_revision);
    let constants = parse_string_constants(&clean);
    let domains = find_method_block(&clean, "getPluginDomains")
        .map(|block| parse_domains(block, &constants))
        .unwrap_or_default();
    Ok(Some(PluginRecord {
        class,
        file: relative_display(source, path),
        names,
        domains,
        interface_version,
        revision,
        extends,
    }))
}

static PACKAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*package\s+([\w.]+)\s*;").expect("package pattern compiles")
});
static CLASS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+([A-Za-z_$][\w$]*)").expect("class pattern compiles"));
static EXTENDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bextends\s+([A-Za-z_$][\w$.]*)").expect("extends pattern compiles")
});

fn parse_class_header(clean: &str, annotation_end: usize, path: &Path) -> (String, Option<String>) {
    let fallback = path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("Unknown")
        .to_string();
    let suffix = &clean[annotation_end..];
    let Some(caps) = CLASS_RE.captures(suffix) else {
        return (fallback, None);
    };
    let name = caps
        .get(1)
        .map(|m| m.as_str().to_string())
        .unwrap_or(fallback);
    let rest_start = caps.get(0).map(|m| m.end()).unwrap_or(0);
    let extends = suffix[rest_start..].find('{').and_then(|brace| {
        let header = &suffix[rest_start..rest_start + brace];
        EXTENDS_RE
            .captures(header)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
    });
    (name, extends)
}

fn relative_display(source: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(source).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

struct Annotation {
    end: usize,
    body_start: usize,
    body_end: usize,
}

fn find_annotation(clean: &str, name: &str) -> Option<Annotation> {
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(clean, i),
            b'\'' => i = skip_char(clean, i),
            b'@' => {
                if clean[i..].starts_with(name) {
                    let after = i + name.len();
                    if after >= bytes.len() || !is_ident_byte(bytes[after]) {
                        let j = skip_ws(bytes, after);
                        if j < bytes.len() && bytes[j] == b'(' {
                            let close = matching_delim(clean, j, b'(', b')')?;
                            return Some(Annotation {
                                end: close + 1,
                                body_start: j + 1,
                                body_end: close,
                            });
                        }
                        return None;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn find_field<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(src, i),
            b'\'' => i = skip_char(src, i),
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &src[start..i] == key {
                    let mut j = skip_ws(bytes, i);
                    if j < bytes.len() && bytes[j] == b'=' {
                        j = skip_ws(bytes, j + 1);
                        return Some(&src[j..]);
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_string_set(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let Some(open) = bytes.iter().position(|b| !b.is_ascii_whitespace()) else {
        return Vec::new();
    };
    if bytes[open] != b'{' {
        return Vec::new();
    }
    let Some(close) = matching_delim(value, open, b'{', b'}') else {
        return Vec::new();
    };
    let inner = &value[open + 1..close];
    let inner_bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < inner_bytes.len() {
        if inner_bytes[i] == b'"' {
            match parse_string_at(inner, i) {
                Some((text, next)) => {
                    if !text.is_empty() {
                        out.push(text);
                    }
                    i = next;
                }
                None => break,
            }
        } else {
            i += 1;
        }
    }
    out
}

fn parse_u32_prefix(value: &str) -> Option<u32> {
    let trimmed = value.trim_start();
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_revision(value: &str) -> Option<u64> {
    let trimmed = value.trim_start();
    if trimmed.starts_with('"') {
        let (text, _) = parse_string_at(trimmed, 0)?;
        return first_number(&text);
    }
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn first_number(text: &str) -> Option<u64> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn find_method_block<'a>(clean: &'a str, method: &str) -> Option<&'a str> {
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(clean, i),
            b'\'' => i = skip_char(clean, i),
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &clean[start..i] != method {
                    continue;
                }
                let mut j = skip_ws(bytes, i);
                if bytes.get(j) != Some(&b'(') {
                    continue;
                }
                let close_paren = matching_delim(clean, j, b'(', b')')?;
                j = skip_ws(bytes, close_paren + 1);
                let open = if bytes.get(j) == Some(&b'{') {
                    j
                } else if bytes.get(j..).is_some_and(|s| s.starts_with(b"throws")) {
                    let mut k = j + b"throws".len();
                    loop {
                        match bytes.get(k).copied() {
                            Some(b'{') => break k,
                            Some(b';') | None => return None,
                            Some(b'"') => k = skip_string(clean, k),
                            _ => k += 1,
                        }
                    }
                } else {
                    continue;
                };
                let close = matching_delim(clean, open, b'{', b'}')?;
                return Some(&clean[open + 1..close]);
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_string_constants(clean: &str) -> BTreeMap<String, String> {
    let bytes = clean.as_bytes();
    let mut constants = BTreeMap::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(clean, i),
            b'\'' => i = skip_char(clean, i),
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &clean[start..i] != "String" {
                    continue;
                }
                let mut j = skip_ws(bytes, i);
                if j >= bytes.len() || !is_ident_start(bytes[j]) {
                    continue;
                }
                let name_start = j;
                j += 1;
                while j < bytes.len() && is_ident_byte(bytes[j]) {
                    j += 1;
                }
                let name = &clean[name_start..j];
                j = skip_ws(bytes, j);
                if bytes.get(j) != Some(&b'=') {
                    continue;
                }
                j = skip_ws(bytes, j + 1);
                if bytes.get(j) != Some(&b'"') {
                    continue;
                }
                if let Some((value, next)) = parse_string_at(clean, j) {
                    constants.insert(name.to_string(), value);
                    i = next;
                }
            }
            _ => i += 1,
        }
    }
    constants
}

fn parse_domains(body: &str, constants: &BTreeMap<String, String>) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(body, i),
            b'\'' => i = skip_char(body, i),
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &body[start..i] != "new" {
                    continue;
                }
                let Some(array_open) = parse_new_string_array(body, i) else {
                    continue;
                };
                let prev = bytes[..start]
                    .iter()
                    .rev()
                    .find(|b| !b.is_ascii_whitespace())
                    .copied();
                if !matches!(prev, Some(b'(') | Some(b'{')) {
                    i = array_open + 1;
                    continue;
                }
                let Some(close) = matching_delim(body, array_open, b'{', b'}') else {
                    break;
                };
                parse_array_entries(&body[array_open + 1..close], constants, &mut out);
                i = close + 1;
            }
            _ => i += 1,
        }
    }
    out
}

fn parse_new_string_array(body: &str, after_new: usize) -> Option<usize> {
    let bytes = body.as_bytes();
    let i = consume_word(body, skip_ws(bytes, after_new), "String")?;
    let i = skip_ws(bytes, i);
    if bytes.get(i) != Some(&b'[') {
        return None;
    }
    let i = skip_ws(bytes, i + 1);
    if bytes.get(i) != Some(&b']') {
        return None;
    }
    let i = skip_ws(bytes, i + 1);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    Some(i)
}

fn consume_word(src: &str, pos: usize, word: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let end = pos.checked_add(word.len())?;
    if bytes.get(pos..end) != Some(word.as_bytes()) {
        return None;
    }
    if end < bytes.len() && is_ident_byte(bytes[end]) {
        return None;
    }
    Some(end)
}

fn parse_array_entries(inner: &str, constants: &BTreeMap<String, String>, out: &mut Vec<String>) {
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => match parse_string_at(inner, i) {
                Some((text, next)) => {
                    push_unique(out, text);
                    i = next;
                }
                None => break,
            },
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && (is_ident_byte(bytes[i]) || bytes[i] == b'.') {
                    i += 1;
                }
                let token = &inner[start..i];
                let name = match token.rsplit_once('.') {
                    Some((_, tail)) => tail,
                    None => token,
                };
                if let Some(value) = constants.get(name) {
                    push_unique(out, value.clone());
                }
            }
            _ => i += 1,
        }
    }
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !value.is_empty() && !out.contains(&value) {
        out.push(value);
    }
}

fn parse_string_at(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        i += 2;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        i += 2;
                    }
                    b'"' | b'\'' | b'\\' | b'/' => {
                        out.push(esc as char);
                        i += 2;
                    }
                    b'u' => {
                        let end = i + 6;
                        let hex_ok = end <= bytes.len()
                            && bytes[i + 2..end].iter().all(u8::is_ascii_hexdigit);
                        if hex_ok {
                            let code = u32::from_str_radix(&src[i + 2..end], 16).unwrap_or(0);
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                            i = end;
                        } else {
                            out.push('u');
                            i += 2;
                        }
                    }
                    other if other.is_ascii() => {
                        out.push(other as char);
                        i += 2;
                    }
                    _ => {
                        out.push('\\');
                        i += 1;
                    }
                }
            }
            _ => {
                let ch = src[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

fn sanitize_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(src, i),
            b'\'' => i = skip_char(src, i),
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                let mut j = i;
                while j < bytes.len() && bytes[j] != b'\n' {
                    out[j] = b' ';
                    j += 1;
                }
                i = j;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let mut j = i;
                while j < bytes.len() {
                    if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
                        out[j] = b' ';
                        out[j + 1] = b' ';
                        j += 2;
                        break;
                    }
                    if bytes[j] != b'\n' && bytes[j] != b'\r' {
                        out[j] = b' ';
                    }
                    j += 1;
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("comment blanking keeps valid utf-8")
}

fn skip_string(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_char(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\'' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn matching_delim(src: &str, open: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i = skip_string(src, i);
                continue;
            }
            b'\'' => {
                i = skip_char(src, i);
                continue;
            }
            ch if ch == open_ch => depth += 1,
            ch if ch == close_ch => {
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

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_ident_byte(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn sample_tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "hoster/SampleHost.java",
            r#"package jd.plugins.hoster;

import jd.plugins.HostPlugin;

@HostPlugin(revision = "$Revision: 12345 $", interfaceVersion = 3, names = { "example.com", "www.example.org" }, urls = { "https?://(?:www\\.)?example\\.com/file/(?:[a-z0-9]{4})" })
public class SampleHost extends PluginForHost {
    public static final String MAIN_DOMAIN = "example.org";

    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        // comment with ret.add(new String[] { "ignored.example" });
        ret.add(new String[] { "example.com", MAIN_DOMAIN });
        return ret;
    }
}
"#,
        );
        write(
            dir.path(),
            "hoster/nested/NestedHost.java",
            r#"package jd.plugins.hoster;

@HostPlugin(revision = "$Revision: 9 $", names = {}, urls = {})
public class NestedHost extends XFileSharingProBasic {
    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        ret.add(new String[] { "nested.example" });
        return ret;
    }
}
"#,
        );
        write(
            dir.path(),
            "hoster/Helper.java",
            "package jd.plugins.hoster;\nclass Helper {}\n",
        );
        write(
            dir.path(),
            "decrypter/SampleDecrypter.java",
            r#"package jd.plugins.decrypter;

@DecrypterPlugin(
    revision = "$Revision: 77 $",
    interfaceVersion = 2,
    names = {},
    urls = { "https?://(?:www\\.)?example\\.com/folder/([a-z0-9]+)[)]" }
)
@PluginDependencies(dependencies = { SampleHost.class })
public class SampleDecrypter extends PluginForDecrypt implements Runnable {
    private static List<String[]> getPluginDomains() {
        return SampleHost.getPluginDomains();
    }
}
"#,
        );
        dir
    }

    #[test]
    fn scans_annotations_domains_and_metadata() {
        let tree = sample_tree();
        let inventory = scan(tree.path()).unwrap();
        assert_eq!(inventory.counts.hosters, 2);
        assert_eq!(inventory.counts.decrypters, 1);
        assert!(!inventory.generated_at.is_empty());

        let sample = inventory
            .hosters
            .iter()
            .find(|r| r.file == "hoster/SampleHost.java")
            .unwrap();
        assert_eq!(sample.class, "jd.plugins.hoster.SampleHost");
        assert_eq!(sample.names, vec!["example.com", "www.example.org"]);
        assert_eq!(sample.domains, vec!["example.com", "example.org"]);
        assert_eq!(sample.interface_version, Some(3));
        assert_eq!(sample.revision, Some(12345));
        assert_eq!(sample.extends.as_deref(), Some("PluginForHost"));

        let nested = inventory
            .hosters
            .iter()
            .find(|r| r.file == "hoster/nested/NestedHost.java")
            .unwrap();
        assert_eq!(nested.class, "jd.plugins.hoster.NestedHost");
        assert!(nested.names.is_empty());
        assert_eq!(nested.domains, vec!["nested.example"]);
        assert_eq!(nested.interface_version, None);
        assert_eq!(nested.revision, Some(9));
        assert_eq!(nested.extends.as_deref(), Some("XFileSharingProBasic"));

        let decrypter = &inventory.decrypters[0];
        assert_eq!(decrypter.class, "jd.plugins.decrypter.SampleDecrypter");
        assert_eq!(decrypter.file, "decrypter/SampleDecrypter.java");
        assert!(decrypter.names.is_empty());
        assert!(decrypter.domains.is_empty());
        assert_eq!(decrypter.interface_version, Some(2));
        assert_eq!(decrypter.revision, Some(77));
        assert_eq!(decrypter.extends.as_deref(), Some("PluginForDecrypt"));

        let json = render_json(&inventory).unwrap();
        let parsed: Inventory = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, inventory);
    }

    #[test]
    fn rejects_missing_source_and_empty_tree() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        assert!(matches!(
            scan(&missing),
            Err(InventoryError::SourceNotDir(_))
        ));
        assert!(matches!(
            scan(dir.path()),
            Err(InventoryError::NoPluginDirs(_))
        ));
    }

    #[test]
    fn writes_inventory_creating_parents() {
        let dir = tempfile::tempdir().unwrap();
        let inventory = Inventory {
            generated_at: "2027-01-01T00:00:00Z".to_string(),
            counts: InventoryCounts {
                hosters: 1,
                decrypters: 0,
            },
            hosters: vec![PluginRecord {
                class: "jd.plugins.hoster.Example".to_string(),
                file: "hoster/Example.java".to_string(),
                names: vec!["example.com".to_string()],
                domains: vec!["example.com".to_string()],
                interface_version: Some(3),
                revision: Some(1),
                extends: Some("PluginForHost".to_string()),
            }],
            decrypters: Vec::new(),
        };
        let out = dir.path().join("plugins/inventory.json");
        write_inventory(&inventory, &out).unwrap();
        let parsed: Inventory = serde_json::from_str(&fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(parsed, inventory);
    }

    #[test]
    fn parses_escaped_strings_and_unicode_escapes() {
        let (text, next) = parse_string_at(r#""a\"b\\c\u0041""#, 0).unwrap();
        assert_eq!(text, "a\"b\\cA");
        assert_eq!(next, r#""a\"b\\c\u0041""#.len());
        assert_eq!(parse_u32_prefix(" 12 "), Some(12));
        assert_eq!(parse_u32_prefix("x"), None);
        assert_eq!(parse_revision(r#""$Revision: 54289 $""#), Some(54289));
        assert_eq!(parse_revision("42"), Some(42));
    }
}
