//! Golden URL corpus generation for decrypter plugin URL patterns.
//!
//! One tracked file per resolvable decrypter class under `tests/fixtures/plugin_urls/`
//! (`decrypter%3A<ClassName>.json`, filename-safe PluginId encoding). Samples are generated
//! offline from the resolved patterns; no network access. Patterns whose sample cannot be
//! generated reliably are recorded as an explicit note instead of inventing a URL.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::inventory::Inventory;

/// Schema version of each plugin URL corpus fixture.
pub const CORPUS_SCHEMA: u32 = 1;

/// Fixture document for one decrypter plugin class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCorpus {
    /// Schema version.
    pub schema: u32,
    /// PluginId (`decrypter:<ClassName>`).
    pub plugin_id: String,
    /// Legacy class name.
    pub class: String,
    /// Inventory `url_source` of the class.
    pub url_source: String,
    /// One case group per resolved pattern, in legacy instance order.
    pub patterns: Vec<PatternCases>,
}

/// Valid/invalid URL samples for one resolved pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternCases {
    /// Zero-based pattern index within the class.
    pub index: usize,
    /// Resolved matcher pattern used to validate the samples.
    pub pattern: String,
    /// URLs expected to match `pattern`.
    pub valid: Vec<String>,
    /// URLs expected not to match `pattern`.
    pub invalid: Vec<String>,
    /// Explicit reason when valid/invalid samples could not be generated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Errors writing URL corpus fixtures.
#[derive(Debug, Error)]
pub enum CorpusError {
    /// Directory or file I/O failure.
    #[error("failed writing {path}: {source}")]
    Write {
        /// Destination path.
        path: std::path::PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed serializing a fixture.
    #[error("failed serializing fixture: {0}")]
    Json(#[from] serde_json::Error),
}

/// Filename for a PluginId using `%3A` as the filename-safe colon encoding.
pub fn fixture_file_name(plugin_id: &str) -> String {
    format!("{}.json", plugin_id.replace(':', "%3A"))
}

/// Generates corpus fixtures for every resolvable decrypter class.
///
/// Returns `(file_name, corpus)` pairs sorted by file name, plus per-class notes for patterns
/// whose samples could not be generated.
pub fn generate_corpus(
    inventory: &Inventory,
) -> (Vec<(String, PluginCorpus)>, BTreeMap<String, String>) {
    let mut fixtures = Vec::new();
    let mut notes: BTreeMap<String, String> = BTreeMap::new();
    for record in &inventory.decrypters {
        let simple = record.class.rsplit('.').next().unwrap_or(&record.class);
        let plugin_id = format!("decrypter:{simple}");
        if record.urls.is_empty() || record.urls.iter().all(|pattern| pattern.is_empty()) {
            notes.insert(
                record.class.clone(),
                "empty or unresolved URL pattern; no URL sample exists".to_string(),
            );
            continue;
        }
        let class_regexes: Vec<Option<Regex>> = record
            .urls
            .iter()
            .map(|pattern| Regex::new(pattern).ok())
            .collect();
        let mut cases = Vec::with_capacity(record.urls.len());
        let mut class_notes = Vec::new();
        for (index, pattern) in record.urls.iter().enumerate() {
            let mut case = PatternCases {
                index,
                pattern: pattern.clone(),
                valid: Vec::new(),
                invalid: Vec::new(),
                note: None,
            };
            if pattern.is_empty() {
                case.note = Some("empty pattern; no URL sample exists".to_string());
                class_notes.push(format!(
                    "pattern {index}: empty pattern; no URL sample exists"
                ));
                cases.push(case);
                continue;
            }
            let Some(regex) = class_regexes[index].as_ref() else {
                case.note = Some("pattern does not compile with Rust regex".to_string());
                class_notes.push(format!("pattern {index}: does not compile with Rust regex"));
                cases.push(case);
                continue;
            };
            let mut pattern_notes = Vec::new();
            match generate_valid(pattern, regex) {
                Some(valid) => {
                    match generate_invalid(&valid, &class_regexes) {
                        Some(invalid) => {
                            case.valid.push(valid);
                            case.invalid.push(invalid);
                        }
                        None => {
                            case.valid.push(valid);
                            let note = "pattern matches every invalid candidate; no invalid sample generated".to_string();
                            case.note = Some(note.clone());
                            pattern_notes.push(note);
                        }
                    }
                }
                None => {
                    let note = "no valid URL sample could be generated from pattern".to_string();
                    case.note = Some(note.clone());
                    pattern_notes.push(note);
                }
            }
            if !pattern_notes.is_empty() {
                class_notes.push(format!("pattern {index}: {}", pattern_notes.join("; ")));
            }
            cases.push(case);
        }
        if !class_notes.is_empty() {
            notes.insert(record.class.clone(), class_notes.join("; "));
        }
        let file_name = fixture_file_name(&plugin_id);
        fixtures.push((
            file_name,
            PluginCorpus {
                schema: CORPUS_SCHEMA,
                plugin_id,
                class: record.class.clone(),
                url_source: record.url_source.clone(),
                patterns: cases,
            },
        ));
    }
    fixtures.sort_by(|a, b| a.0.cmp(&b.0));
    (fixtures, notes)
}

/// Writes corpus fixtures into `dir`, removing stale `decrypter%3A*.json` files first.
pub fn write_corpus(fixtures: &[(String, PluginCorpus)], dir: &Path) -> Result<(), CorpusError> {
    fs::create_dir_all(dir).map_err(|source| CorpusError::Write {
        path: dir.to_path_buf(),
        source,
    })?;
    let expected: BTreeSet<String> = fixtures
        .iter()
        .map(|(file_name, _)| file_name.clone())
        .collect();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with("decrypter%3A")
                && name.ends_with(".json")
                && !expected.contains(name)
            {
                fs::remove_file(&path).map_err(|source| CorpusError::Write {
                    path: path.clone(),
                    source,
                })?;
            }
        }
    }
    for (file_name, corpus) in fixtures {
        let mut json = serde_json::to_string_pretty(corpus)?;
        json.push('\n');
        let path = dir.join(file_name);
        fs::write(&path, json).map_err(|source| CorpusError::Write {
            path: path.clone(),
            source,
        })?;
    }
    Ok(())
}

/// Reads and parses every corpus fixture JSON file in `dir`, sorted by file name.
pub fn read_corpus(dir: &Path) -> Result<Vec<(String, PluginCorpus)>, CorpusError> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| CorpusError::Write {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CorpusError::Write {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let raw = fs::read_to_string(&path).map_err(|source| CorpusError::Write {
            path: path.clone(),
            source,
        })?;
        let corpus: PluginCorpus = serde_json::from_str(&raw)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        out.push((name, corpus));
    }
    Ok(out)
}

fn generate_valid(pattern: &str, regex: &Regex) -> Option<String> {
    let nodes = parse_regex(pattern)?;
    for attempt in 0..12usize {
        let mut gen = Generator {
            attempt,
            counter: attempt,
        };
        let mut sample = String::new();
        gen.emit(&nodes, &mut sample);
        if sample.starts_with("http") && sample.contains("://") && regex.is_match(&sample) {
            return Some(sample);
        }
    }
    let fallback = "https://example.com/".to_string();
    if regex.is_match(&fallback) {
        return Some(fallback);
    }
    None
}

fn generate_invalid(valid: &str, class_regexes: &[Option<Regex>]) -> Option<String> {
    let mut candidates = Vec::new();
    candidates.push(mutate_host(
        valid,
        "invalid.invalid",
        "/__fixture_invalid__",
    ));
    candidates.push("https://invalid.invalid/__fixture_invalid__".to_string());
    candidates.push("ftp://invalid.invalid/__fixture_invalid__".to_string());
    candidates.push(format!(
        "{}/__fixture_invalid__",
        valid.trim_end_matches('/')
    ));
    candidates.push("not-a-url".to_string());
    candidates.push(String::new());
    candidates.into_iter().find(|candidate| {
        class_regexes
            .iter()
            .flatten()
            .all(|regex| !regex.is_match(candidate))
    })
}

fn mutate_host(valid: &str, host: &str, path: &str) -> String {
    if let Some(scheme_end) = valid.find("://") {
        let scheme = &valid[..scheme_end];
        return format!("{scheme}://{host}{path}");
    }
    format!("https://{host}{path}")
}

#[derive(Debug, Clone)]
enum Node {
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Char(ClassSpec),
    Literal(String),
    Repeat(Box<Node>, usize, usize),
    Any,
    Empty,
}

#[derive(Debug, Clone)]
struct ClassSpec {
    negated: bool,
    items: Vec<ClassItem>,
}

#[derive(Debug, Clone)]
enum ClassItem {
    Char(char),
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
}

fn parse_regex(pattern: &str) -> Option<Node> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = Parser {
        chars: &chars,
        pos: 0,
    };
    let node = parser.parse_alt()?;
    if parser.pos != chars.len() {
        return None;
    }
    Some(node)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_alt(&mut self) -> Option<Node> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Some(branches.pop().expect("one branch"))
        } else {
            Some(Node::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Option<Node> {
        let mut nodes = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            nodes.push(self.parse_quantified()?);
        }
        if nodes.len() == 1 {
            Some(nodes.pop().expect("one node"))
        } else {
            Some(Node::Seq(nodes))
        }
    }

    fn parse_quantified(&mut self) -> Option<Node> {
        let atom = self.parse_atom()?;
        let mut node = atom;
        loop {
            match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    self.skip_quantifier_suffix();
                    node = Node::Repeat(Box::new(node), 0, 1);
                }
                Some('+') => {
                    self.pos += 1;
                    self.skip_quantifier_suffix();
                    node = Node::Repeat(Box::new(node), 1, 1);
                }
                Some('?') => {
                    self.pos += 1;
                    self.skip_quantifier_suffix();
                    node = Node::Repeat(Box::new(node), 0, 1);
                }
                Some('{') => {
                    let save = self.pos;
                    if let Some((min, max)) = self.parse_braces() {
                        self.skip_quantifier_suffix();
                        node = Node::Repeat(Box::new(node), min, max);
                    } else {
                        self.pos = save;
                        break;
                    }
                }
                _ => break,
            }
        }
        Some(node)
    }

    fn skip_quantifier_suffix(&mut self) {
        // Lazy `?` or possessive `+` modifier after a quantifier.
        if matches!(self.peek(), Some('?') | Some('+')) {
            self.pos += 1;
        }
    }

    fn parse_braces(&mut self) -> Option<(usize, usize)> {
        if self.next() != Some('{') {
            return None;
        }
        let mut digits = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                digits.push(ch);
                self.pos += 1;
            } else {
                break;
            }
        }
        let min: usize = digits.parse().ok()?;
        let max = match self.peek() {
            Some(',') => {
                self.pos += 1;
                let mut upper = String::new();
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_digit() {
                        upper.push(ch);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if upper.is_empty() {
                    min
                } else {
                    upper.parse().ok()?
                }
            }
            _ => min,
        };
        if self.next() != Some('}') {
            return None;
        }
        Some((min, max))
    }

    fn parse_atom(&mut self) -> Option<Node> {
        let ch = self.next()?;
        match ch {
            '(' => {
                if self.peek() == Some('?') {
                    self.pos += 1;
                    match self.peek()? {
                        ':' => {
                            self.pos += 1;
                        }
                        'P' => {
                            self.pos += 1;
                            if self.next() != Some('<') {
                                return None;
                            }
                            while self.peek().is_some() && self.peek() != Some('>') {
                                self.pos += 1;
                            }
                            self.pos += 1;
                        }
                        '<' => {
                            self.pos += 1;
                            while self.peek().is_some() && self.peek() != Some('>') {
                                self.pos += 1;
                            }
                            self.pos += 1;
                        }
                        '-' | 'i' | 'm' | 's' | 'U' | 'x' | 'u' => {
                            // Inline flags `(?i)` or `(?i:...)`.
                            while let Some(flag) = self.peek() {
                                if flag == ')' {
                                    self.pos += 1;
                                    return Some(Node::Empty);
                                }
                                if flag == ':' {
                                    self.pos += 1;
                                    break;
                                }
                                self.pos += 1;
                            }
                        }
                        _ => return None,
                    }
                }
                let inner = self.parse_alt()?;
                if self.next() != Some(')') {
                    return None;
                }
                Some(inner)
            }
            '[' => self.parse_class(ch),
            '.' => Some(Node::Any),
            '^' | '$' => Some(Node::Empty),
            '\\' => self.parse_escape(),
            _ if ch == ')' || ch == '|' => None,
            other => Some(Node::Literal(other.to_string())),
        }
    }

    fn parse_escape(&mut self) -> Option<Node> {
        let ch = self.next()?;
        match ch {
            'd' => Some(Node::Char(ClassSpec {
                negated: false,
                items: vec![ClassItem::Digit],
            })),
            'D' => Some(Node::Char(ClassSpec {
                negated: true,
                items: vec![ClassItem::Digit],
            })),
            'w' => Some(Node::Char(ClassSpec {
                negated: false,
                items: vec![ClassItem::Word],
            })),
            'W' => Some(Node::Char(ClassSpec {
                negated: true,
                items: vec![ClassItem::Word],
            })),
            's' => Some(Node::Char(ClassSpec {
                negated: false,
                items: vec![ClassItem::Space],
            })),
            'S' => Some(Node::Char(ClassSpec {
                negated: true,
                items: vec![ClassItem::Space],
            })),
            'p' | 'P' => {
                let negated = ch == 'P';
                if self.peek() == Some('{') {
                    self.pos += 1;
                    while self.peek().is_some() && self.peek() != Some('}') {
                        self.pos += 1;
                    }
                    self.pos += 1;
                } else {
                    self.pos += 1;
                }
                Some(Node::Char(ClassSpec {
                    negated,
                    items: vec![ClassItem::Word],
                }))
            }
            'b' | 'B' | 'A' | 'z' => Some(Node::Empty),
            'n' => Some(Node::Literal("x".to_string())),
            'r' | 't' => Some(Node::Literal(" ".to_string())),
            'x' => {
                let mut hex = String::new();
                if self.peek() == Some('{') {
                    self.pos += 1;
                    while let Some(h) = self.peek() {
                        self.pos += 1;
                        if h == '}' {
                            break;
                        }
                        hex.push(h);
                    }
                } else {
                    for _ in 0..2 {
                        if let Some(h) = self.next() {
                            hex.push(h);
                        }
                    }
                }
                let ch = u32::from_str_radix(&hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('a');
                Some(Node::Literal(ch.to_string()))
            }
            other => Some(Node::Literal(other.to_string())),
        }
    }

    fn parse_class(&mut self, _open: char) -> Option<Node> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ']' {
                self.pos += 1;
                return Some(Node::Char(ClassSpec { negated, items }));
            }
            self.pos += 1;
            let item = match ch {
                '\\' => {
                    let esc = self.next()?;
                    match esc {
                        'd' => ClassItem::Digit,
                        'D' => ClassItem::NotDigit,
                        'w' => ClassItem::Word,
                        'W' => ClassItem::NotWord,
                        's' => ClassItem::Space,
                        'S' => ClassItem::NotSpace,
                        'p' | 'P' => {
                            if self.peek() == Some('{') {
                                self.pos += 1;
                                while self.peek().is_some() && self.peek() != Some('}') {
                                    self.pos += 1;
                                }
                                self.pos += 1;
                            }
                            ClassItem::Word
                        }
                        'n' => ClassItem::Char('x'),
                        'r' | 't' => ClassItem::Space,
                        'x' => {
                            let mut hex = String::new();
                            for _ in 0..2 {
                                if let Some(h) = self.next() {
                                    hex.push(h);
                                }
                            }
                            ClassItem::Char(
                                u32::from_str_radix(&hex, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                    .unwrap_or('a'),
                            )
                        }
                        other => ClassItem::Char(other),
                    }
                }
                '-' => ClassItem::Char('-'),
                other => ClassItem::Char(other),
            };
            // Range `a-z`.
            if let ClassItem::Char(start) = item {
                if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                    self.pos += 1;
                    let end_ch = self.next()?;
                    let end = if end_ch == '\\' { self.next()? } else { end_ch };
                    items.push(ClassItem::Range(start, end));
                    continue;
                }
                items.push(ClassItem::Char(start));
            } else {
                items.push(item);
            }
        }
        None
    }
}

struct Generator {
    attempt: usize,
    counter: usize,
}

impl Generator {
    fn emit(&mut self, node: &Node, out: &mut String) {
        match node {
            Node::Seq(nodes) => {
                for child in nodes {
                    self.emit(child, out);
                }
            }
            Node::Alt(branches) => {
                if branches.is_empty() {
                    return;
                }
                let index = if self.attempt == 0 {
                    0
                } else {
                    self.counter = self.counter.wrapping_mul(1103515245).wrapping_add(12345);
                    self.counter % branches.len()
                };
                self.emit(&branches[index], out);
            }
            Node::Char(spec) => out.push(pick_class_char(spec)),
            Node::Literal(text) => out.push_str(text),
            Node::Repeat(child, min, max) => {
                let count = if self.attempt == 0 {
                    *min
                } else {
                    let extra = max.saturating_sub(*min);
                    let chosen = extra.min(2);
                    if chosen == 0 {
                        *min
                    } else {
                        self.counter = self.counter.wrapping_mul(1103515245).wrapping_add(12345);
                        *min + (self.counter % (chosen + 1))
                    }
                };
                for _ in 0..count {
                    self.emit(child, out);
                }
            }
            Node::Any => out.push('a'),
            Node::Empty => {}
        }
    }
}

fn pick_class_char(spec: &ClassSpec) -> char {
    let candidates = ['a', 'x', '1', '0', 'A', '-', '_', '.', '~', '!'];
    if spec.negated {
        for candidate in candidates {
            if !class_matches(spec, candidate) {
                return candidate;
            }
        }
        return 'a';
    }
    // Prefer a printable alphanumeric character from the class.
    for candidate in ['a', '1', 'A', '0', 'x', 'z'] {
        if class_matches(spec, candidate) {
            return candidate;
        }
    }
    match spec.items.first() {
        Some(ClassItem::Char(ch)) => *ch,
        Some(ClassItem::Range(start, _)) => *start,
        Some(ClassItem::Digit | ClassItem::NotDigit | ClassItem::NotSpace) => '1',
        Some(ClassItem::Word) => 'a',
        Some(ClassItem::Space) => ' ',
        Some(ClassItem::NotWord) => '-',
        None => 'a',
    }
}

fn class_matches(spec: &ClassSpec, ch: char) -> bool {
    let mut matched = false;
    for item in &spec.items {
        matched |= match item {
            ClassItem::Char(c) => *c == ch,
            ClassItem::Range(a, b) => ch >= *a && ch <= *b,
            ClassItem::Digit => ch.is_ascii_digit(),
            ClassItem::NotDigit => !ch.is_ascii_digit(),
            ClassItem::Word => ch.is_ascii_alphanumeric() || ch == '_',
            ClassItem::NotWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            ClassItem::Space => ch.is_whitespace(),
            ClassItem::NotSpace => !ch.is_whitespace(),
        };
    }
    if spec.negated {
        !matched
    } else {
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_and_invalid_samples_for_url_patterns() {
        let pattern = r"https?://(?:www\.)?example\.com/(?:file|f)/([A-Za-z0-9]+)";
        let regex = Regex::new(pattern).unwrap();
        let valid = generate_valid(pattern, &regex).expect("valid sample");
        assert!(regex.is_match(&valid), "{valid}");
        assert!(valid.starts_with("http"));
        let regexes = vec![Some(regex)];
        let invalid = generate_invalid(&valid, &regexes).expect("invalid sample");
        assert!(
            !regexes[0].as_ref().unwrap().is_match(&invalid),
            "{invalid}"
        );
    }

    #[test]
    fn impossible_invalid_sample_is_not_invented() {
        let pattern = r".*";
        let regex = Regex::new(pattern).unwrap();
        let valid = generate_valid(pattern, &regex).expect("valid sample");
        assert!(valid.starts_with("http"));
        assert!(generate_invalid(&valid, &[Some(regex)]).is_none());
    }

    #[test]
    fn fixture_filename_percent_encodes_colon() {
        assert_eq!(
            fixture_file_name("decrypter:SampleFolder"),
            "decrypter%3ASampleFolder.json"
        );
    }

    #[test]
    fn write_corpus_removes_only_stale_corpus_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("unrelated.json"), "{}").unwrap();
        fs::write(dir.path().join("decrypter%3AStale.json"), "{}").unwrap();
        let corpus = PluginCorpus {
            schema: CORPUS_SCHEMA,
            plugin_id: "decrypter:Fresh".to_string(),
            class: "jd.plugins.decrypter.Fresh".to_string(),
            url_source: "annotation".to_string(),
            patterns: Vec::new(),
        };
        write_corpus(
            &[("decrypter%3AFresh.json".to_string(), corpus)],
            dir.path(),
        )
        .unwrap();
        assert!(dir.path().join("unrelated.json").is_file());
        assert!(!dir.path().join("decrypter%3AStale.json").exists());
        assert!(dir.path().join("decrypter%3AFresh.json").is_file());
    }
}
