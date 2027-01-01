//! Dynamic tag expansion for packagizer fields (docs 13 §2.4).

use std::collections::BTreeMap;
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use regex::{Captures, Regex};
use serde_json::Value;

static TAG_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<jd:([^>:/]+)(?::(.+?))?\s*/?\s*>").expect("tag regex compiles"));

static PROCESS_ENV: LazyLock<BTreeMap<String, String>> =
    LazyLock::new(|| std::env::vars().collect());

/// Field being expanded; directory/filename fields sanitize values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TagField {
    #[default]
    General,
    Directory,
    Filename,
    PackageName,
    PackageKey,
    Comment,
}

/// Values needed to expand `<jd:...>` tags.
#[derive(Debug, Clone, PartialEq)]
pub struct TagContext {
    pub package_name: String,
    pub original_package_name: String,
    pub original_filename: String,
    pub original_file_type: String,
    pub hoster: String,
    pub hoster_url: String,
    pub source_urls: Vec<String>,
    pub source_captures: Vec<String>,
    pub hoster_captures: Vec<String>,
    pub filename_captures: Vec<String>,
    pub package_captures: Vec<String>,
    pub now_ms: i64,
    pub env: BTreeMap<String, String>,
    pub properties: BTreeMap<String, Value>,
    pub global_properties: BTreeMap<String, Value>,
    pub default_download_path: String,
    pub subfolder_by_plugin: String,
    pub job_id: Option<u64>,
    pub job_source: Option<String>,
    pub index_of: Option<usize>,
    pub index_of_total: usize,
    pub comment: Option<String>,
    pub append: Option<String>,
}

impl Default for TagContext {
    fn default() -> Self {
        Self {
            package_name: String::new(),
            original_package_name: String::new(),
            original_filename: String::new(),
            original_file_type: String::new(),
            hoster: String::new(),
            hoster_url: String::new(),
            source_urls: Vec::new(),
            source_captures: Vec::new(),
            hoster_captures: Vec::new(),
            filename_captures: Vec::new(),
            package_captures: Vec::new(),
            now_ms: chrono::Utc::now().timestamp_millis(),
            env: PROCESS_ENV.clone(),
            properties: BTreeMap::new(),
            global_properties: BTreeMap::new(),
            default_download_path: String::new(),
            subfolder_by_plugin: String::new(),
            job_id: None,
            job_source: None,
            index_of: None,
            index_of_total: 0,
            comment: None,
            append: None,
        }
    }
}

/// Expands tags using the field type carried by the context-independent default (`General`).
///
/// Use [`expand_tags_for`] when expanding directory/filename fields.
#[must_use]
pub fn expand_tags(input: &str, ctx: &TagContext) -> String {
    expand_tags_for(input, ctx, TagField::General)
}

/// Expands tags for a specific field, applying sanitization rules.
#[must_use]
pub fn expand_tags_for(input: &str, ctx: &TagContext, field: TagField) -> String {
    if !input.contains("<jd:") {
        return match field {
            TagField::Directory => normalize_directory(input),
            TagField::Filename => sanitize_filename(input),
            _ => input.to_owned(),
        };
    }
    let expanded = TAG_REGEX
        .replace_all(input, |caps: &Captures<'_>| {
            let tag = caps[1].trim().to_ascii_lowercase();
            let arg = caps.get(2).map(|m| m.as_str());
            let raw = resolve_tag(&tag, arg, ctx);
            let value = match tag.as_str() {
                "subfolderbyplugin" => sanitize_subfolder(&ctx.subfolder_by_plugin),
                "default_download_path" | "append" => raw,
                _ if field == TagField::Directory => sanitize_path_segment(&raw),
                _ if field == TagField::Filename => sanitize_filename(&raw),
                _ => raw,
            };
            value
        })
        .into_owned();
    match field {
        TagField::Directory => normalize_directory(&expanded),
        TagField::Filename => sanitize_filename(&expanded),
        _ => expanded,
    }
}

fn resolve_tag(tag: &str, arg: Option<&str>, ctx: &TagContext) -> String {
    match tag {
        "packagename" => ctx.package_name.clone(),
        "orgpackagename" => match capture_arg(arg, &ctx.package_captures) {
            Some(v) => v,
            None => ctx.original_package_name.clone(),
        },
        "orgfilename" => match capture_arg(arg, &ctx.filename_captures) {
            Some(v) => v,
            None => ctx.original_filename.clone(),
        },
        "orgfilenamewithoutext" => strip_extension(&ctx.original_filename),
        "orgfiletype" => match capture_arg(arg, &ctx.filename_captures) {
            Some(v) => v,
            None => {
                if ctx.original_file_type.is_empty() {
                    file_extension(&ctx.original_filename)
                } else {
                    ctx.original_file_type.clone()
                }
            }
        },
        "hoster" => match arg.map(str::trim) {
            None | Some("") | Some("-1") => ctx.hoster.clone(),
            Some(other) => index_capture(other, &ctx.hoster_captures),
        },
        "source" => match arg.map(str::trim) {
            None | Some("") => ctx
                .source_captures
                .first()
                .cloned()
                .or_else(|| ctx.source_urls.first().cloned())
                .unwrap_or_default(),
            Some(other) => {
                let normalized = other.strip_prefix('-').unwrap_or(other);
                index_capture(normalized, &ctx.source_captures)
            }
        },
        "simpledate" | "date" => match arg {
            Some(pattern) if !pattern.trim().is_empty() => {
                format_java_date(ctx.now_ms, pattern.trim())
            }
            _ => String::new(),
        },
        "env" => match arg {
            Some(key) if !key.is_empty() => {
                lookup_env(&ctx.env, key).unwrap_or_default().to_owned()
            }
            _ => String::new(),
        },
        "prop" => arg
            .and_then(|k| ctx.properties.get(k))
            .map(value_to_string)
            .unwrap_or_default(),
        "globprop" => arg
            .and_then(|k| ctx.global_properties.get(k))
            .map(value_to_string)
            .unwrap_or_default(),
        "default_download_path" => ctx.default_download_path.clone(),
        "append" => ctx.append.clone().unwrap_or_default(),
        "subfolderbyplugin" => sanitize_subfolder(&ctx.subfolder_by_plugin),
        "job.id" => ctx.job_id.map(|id| id.to_string()).unwrap_or_default(),
        "job.source" => ctx.job_source.clone().unwrap_or_default(),
        "indexof" => format_index_of(ctx, arg),
        "comment" => ctx.comment.clone().unwrap_or_default(),
        _ => String::new(),
    }
}

fn capture_arg(arg: Option<&str>, captures: &[String]) -> Option<String> {
    let arg = arg?.trim();
    if arg.is_empty() {
        return None;
    }
    index_capture(arg, captures).into()
}

fn index_capture(raw: &str, captures: &[String]) -> String {
    let Ok(index) = raw.trim().parse::<usize>() else {
        return String::new();
    };
    if index == 0 {
        return String::new();
    }
    captures.get(index - 1).cloned().unwrap_or_default()
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn lookup_env<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = env.get(key) {
        return Some(v.as_str());
    }
    if let Some((_, v)) = env.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
        return Some(v.as_str());
    }
    env.iter()
        .find(|(k, _)| k.to_ascii_lowercase().contains(&key.to_ascii_lowercase()))
        .map(|(_, v)| v.as_str())
}

fn format_index_of(ctx: &TagContext, arg: Option<&str>) -> String {
    let Some(index) = ctx.index_of else {
        return String::new();
    };
    let total = ctx.index_of_total.max(index);
    let default_pad = total.to_string().len().max(1);
    let custom_pad = arg
        .map(|a| {
            let a = a.trim();
            a.strip_prefix("pad=")
                .unwrap_or(a)
                .trim()
                .parse::<usize>()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let pad = default_pad.max(custom_pad);
    format!("{index:0pad$}")
}

/// Extension without the leading dot (`""` when absent).
pub(crate) fn file_extension(name: &str) -> String {
    match name.rfind('.') {
        Some(idx) if idx + 1 < name.len() => {
            let ext = &name[idx + 1..];
            if ext.chars().all(|c| c.is_ascii_alphanumeric()) {
                ext.to_owned()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// Removes the extension; multipart suffixes `.partNN.rar` / `.7z.NNN` are removed as a unit.
pub(crate) fn strip_extension(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if let Some(idx) = lower.rfind(".part") {
        let suffix = &name[idx + 5..];
        if let Some(dot) = suffix.find('.') {
            let digits = &suffix[..dot];
            let rest = &suffix[dot..].to_ascii_lowercase();
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) && rest == ".rar" {
                return name[..idx].to_owned();
            }
        }
    }
    if let Some(idx) = lower.rfind(".7z.") {
        let digits = &name[idx + 4..];
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return name[..idx].to_owned();
        }
    }
    match name.rfind('.') {
        Some(idx) => name[..idx].to_owned(),
        None => name.to_owned(),
    }
}

// ---- sanitization ----

/// Makes one path segment safe: removes traversal dots and forbidden characters.
#[must_use]
pub fn sanitize_path_segment(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let trimmed = input.trim();
    let mut replaced = String::with_capacity(trimmed.len());
    let mut last_illegal = false;
    for ch in trimmed.chars() {
        let illegal =
            ch.is_control() || matches!(ch, '\\' | '<' | '>' | '|' | '"' | ':' | '*' | '?' | '/');
        if illegal {
            if !last_illegal {
                replaced.push('_');
                last_illegal = true;
            }
        } else {
            replaced.push(ch);
            last_illegal = false;
        }
    }
    let without_leading = replaced.trim_start_matches('.');
    let without_trailing = without_leading.trim_end_matches('.');
    let out = without_trailing.trim();
    if out.is_empty() {
        "_".to_owned()
    } else {
        out.to_owned()
    }
}

/// Sanitizes a plugin-provided relative subfolder; absolute paths are rejected.
#[must_use]
pub fn sanitize_subfolder(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return String::new();
    }
    let mut parts = Vec::new();
    for part in trimmed.split(['/', '\\']) {
        if part.trim().is_empty() {
            continue;
        }
        parts.push(sanitize_path_segment(part));
    }
    parts.join("/")
}

fn sanitize_filename(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned == "." || cleaned == ".." {
        "_".to_owned()
    } else {
        cleaned.trim().to_owned()
    }
}

fn normalize_directory(input: &str) -> String {
    let raw = input.trim();
    if raw.is_empty() {
        return String::new();
    }
    let unified = raw.replace('\\', "/");
    let absolute = unified.starts_with('/');
    let mut parts = Vec::new();
    for part in unified.split('/') {
        let part = part.trim();
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        let cleaned: String = part.chars().filter(|c| !c.is_control()).collect();
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

// ---- Java SimpleDateFormat subset ----

fn format_java_date(now_ms: i64, pattern: &str) -> String {
    let Some(dt) = Utc.timestamp_millis_opt(now_ms).single() else {
        return String::new();
    };
    let mut out = String::new();
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut in_quote = false;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            if i + 1 < chars.len() && chars[i + 1] == '\'' {
                out.push('\'');
                i += 2;
                continue;
            }
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if in_quote {
            out.push(ch);
            i += 1;
            continue;
        }
        if !ch.is_ascii_alphabetic() {
            out.push(ch);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < chars.len() && chars[j] == ch {
            j += 1;
        }
        let count = j - i;
        push_date_token(&mut out, ch, count, &dt);
        i = j;
    }
    out
}

fn push_date_token(out: &mut String, ch: char, count: usize, dt: &DateTime<Utc>) {
    match ch {
        'y' => {
            let year = dt.year();
            if count == 2 {
                out.push_str(&format!("{:02}", year.rem_euclid(100)));
            } else {
                out.push_str(&format!("{year:04}"));
            }
        }
        'M' => {
            let month = dt.month();
            match count {
                1 => out.push_str(&month.to_string()),
                2 => out.push_str(&format!("{month:02}")),
                3 => out.push_str(month_short(month)),
                _ => out.push_str(month_long(month)),
            }
        }
        'd' => {
            let day = dt.day();
            if count >= 2 {
                out.push_str(&format!("{day:02}"));
            } else {
                out.push_str(&day.to_string());
            }
        }
        'H' => {
            let hour = dt.hour();
            if count >= 2 {
                out.push_str(&format!("{hour:02}"));
            } else {
                out.push_str(&hour.to_string());
            }
        }
        'h' => {
            let hour = dt.hour12().1;
            if count >= 2 {
                out.push_str(&format!("{hour:02}"));
            } else {
                out.push_str(&hour.to_string());
            }
        }
        'm' => {
            let minute = dt.minute();
            if count >= 2 {
                out.push_str(&format!("{minute:02}"));
            } else {
                out.push_str(&minute.to_string());
            }
        }
        's' => {
            let second = dt.second();
            if count >= 2 {
                out.push_str(&format!("{second:02}"));
            } else {
                out.push_str(&second.to_string());
            }
        }
        'S' => {
            let millis = dt.timestamp_subsec_millis();
            out.push_str(&format!("{millis:03}"));
        }
        'E' => {
            let weekday = dt.weekday();
            if count >= 4 {
                out.push_str(weekday_long(weekday));
            } else {
                out.push_str(weekday_short(weekday));
            }
        }
        'D' => out.push_str(&dt.ordinal().to_string()),
        'a' => out.push_str(if dt.hour() < 12 { "AM" } else { "PM" }),
        'Z' | 'X' | 'z' => out.push_str("+0000"),
        _ => {
            for _ in 0..count {
                out.push(ch);
            }
        }
    }
}

fn month_short(month: u32) -> &'static str {
    match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    }
}

fn month_long(month: u32) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        _ => "December",
    }
}

fn weekday_short(day: chrono::Weekday) -> &'static str {
    match day {
        chrono::Weekday::Mon => "Mon",
        chrono::Weekday::Tue => "Tue",
        chrono::Weekday::Wed => "Wed",
        chrono::Weekday::Thu => "Thu",
        chrono::Weekday::Fri => "Fri",
        chrono::Weekday::Sat => "Sat",
        chrono::Weekday::Sun => "Sun",
    }
}

fn weekday_long(day: chrono::Weekday) -> &'static str {
    match day {
        chrono::Weekday::Mon => "Monday",
        chrono::Weekday::Tue => "Tuesday",
        chrono::Weekday::Wed => "Wednesday",
        chrono::Weekday::Thu => "Thursday",
        chrono::Weekday::Fri => "Friday",
        chrono::Weekday::Sat => "Saturday",
        chrono::Weekday::Sun => "Sunday",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_sanitizers_block_traversal() {
        assert_eq!(sanitize_path_segment("..\\..\\evil"), "_.._evil");
        assert_eq!(sanitize_path_segment("../evil"), "_evil");
        assert_eq!(sanitize_path_segment("a:b?c"), "a_b_c");
        assert_eq!(sanitize_subfolder("/etc/passwd"), "");
        assert_eq!(sanitize_subfolder("C:\\Windows"), "");
        assert_eq!(sanitize_subfolder("author/../x"), "author/_/x");
        assert_eq!(sanitize_subfolder("my author"), "my author");
        assert_eq!(normalize_directory("a//b\\\\c"), "a/b/c");
        assert_eq!(normalize_directory("../a/b"), "a/b");
        assert_eq!(normalize_directory("/home/u"), "/home/u");
    }

    #[test]
    fn strip_extension_handles_multipart() {
        assert_eq!(strip_extension("archive.tar.gz"), "archive.tar");
        assert_eq!(strip_extension("movie.part01.rar"), "movie");
        assert_eq!(strip_extension("disk.7z.001"), "disk");
        assert_eq!(strip_extension("plain"), "plain");
    }
}
