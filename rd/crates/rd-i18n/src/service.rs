//! `I18n` service: pack loading, language selection, fallback and placeholders.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::{builtin::builtin_english, I18nError, LanguagePack};

/// Fallback resolution and message formatting service.
///
/// Lookup order per key: custom override for the selected language, selected
/// language pack, English pack, then the key itself.
#[derive(Debug, Clone)]
pub struct I18n {
    selected: String,
    packs: HashMap<String, LanguagePack>,
    custom: HashMap<String, HashMap<String, String>>,
}

impl Default for I18n {
    fn default() -> Self {
        Self::new()
    }
}

impl I18n {
    /// Creates a service with the built-in English pack selected.
    pub fn new() -> Self {
        let mut packs = HashMap::new();
        let en = builtin_english();
        packs.insert(en.language().to_owned(), en);
        Self {
            selected: "en".to_owned(),
            packs,
            custom: HashMap::new(),
        }
    }

    /// Creates a service selecting `language` (falls back to English when unknown).
    pub fn with_language(language: impl Into<String>) -> Self {
        let mut service = Self::new();
        service.set_language(language);
        service
    }

    /// Selects the active language code. Unknown codes resolve to English.
    pub fn set_language(&mut self, language: impl Into<String>) {
        self.selected = language.into();
    }

    /// Returns the active language code.
    pub fn language(&self) -> &str {
        &self.selected
    }

    /// Merges a language pack into the loaded packs.
    pub fn register_pack(&mut self, pack: LanguagePack) {
        match self.packs.get_mut(pack.language()) {
            Some(existing) => {
                for (key, value) in pack.entries() {
                    existing.insert(key.clone(), value.clone());
                }
            }
            None => {
                self.packs.insert(pack.language().to_owned(), pack);
            }
        }
    }

    /// Loads every `*.lng` file directly under `dir` into the loaded packs.
    ///
    /// The language code comes from `<Domain>.<lang>.lng` file names, or from
    /// the parent directory name when the file name has no language segment.
    /// Returns the number of files loaded. A missing directory yields `Ok(0)`.
    pub fn load_from_dir(&mut self, dir: impl AsRef<Path>) -> Result<usize, I18nError> {
        let mut count = 0;
        load_dir_into(dir.as_ref(), &mut |language, entries| {
            self.register_pack(LanguagePack::from_entries(language, entries));
            count += 1;
        })?;
        Ok(count)
    }

    /// Loads every `*.lng` file directly under `dir` as custom overrides.
    ///
    /// Same file naming rules as [`I18n::load_from_dir`]. Custom entries take
    /// precedence over the selected language and English packs.
    pub fn load_custom_dir(&mut self, dir: impl AsRef<Path>) -> Result<usize, I18nError> {
        let mut count = 0;
        load_dir_into(dir.as_ref(), &mut |language, entries| {
            self.custom.entry(language).or_default().extend(entries);
            count += 1;
        })?;
        Ok(count)
    }

    /// Loads packs from each directory in `dirs`, returning the total file count.
    pub fn load_from_dirs<I, P>(&mut self, dirs: I) -> Result<usize, I18nError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut total = 0;
        for dir in dirs {
            total += self.load_from_dir(dir)?;
        }
        Ok(total)
    }

    /// Resolves `key` through custom override, selected, English, then key.
    pub fn t<'a>(&'a self, key: &'a str) -> &'a str {
        if let Some(value) = self.custom.get(&self.selected).and_then(|map| map.get(key)) {
            return value;
        }
        if let Some(value) = self
            .packs
            .get(&self.selected)
            .and_then(|pack| pack.get(key))
        {
            return value;
        }
        if let Some(value) = self.packs.get("en").and_then(|pack| pack.get(key)) {
            return value;
        }
        key
    }

    /// Resolves `key` and substitutes positional placeholders from `args`.
    pub fn format(&self, key: &str, args: &[&str]) -> String {
        format_placeholders(self.t(key), args)
    }
}

/// Loads `*.lng` files directly in `dir` and invokes `sink(language, entries)`.
fn load_dir_into(
    dir: &Path,
    sink: &mut dyn FnMut(String, HashMap<String, String>),
) -> Result<usize, I18nError> {
    let read_dir = match fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(I18nError::Io(format!("{}: {err}", dir.display()))),
    };
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| I18nError::Io(e.to_string()))?;
        let path = entry.path();
        if path.is_dir() {
            subdirs.push(path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("lng") {
            files.push(path);
        }
    }
    // Also accept the `lang/<code>/<domain>.lng` layout one level down.
    for subdir in subdirs {
        let nested = fs::read_dir(&subdir)
            .map_err(|e| I18nError::Io(format!("{}: {e}", subdir.display())))?;
        for entry in nested {
            let entry = entry.map_err(|e| I18nError::Io(e.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("lng") && path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut count = 0;
    for path in files {
        let language = language_from_path(&path)?;
        let text = fs::read_to_string(&path)
            .map_err(|e| I18nError::Io(format!("{}: {e}", path.display())))?;
        sink(language, crate::parse_lng(&text));
        count += 1;
    }
    Ok(count)
}

/// Derives a language code from `<Domain>.<lang>.lng` or a `<lang>/<Domain>.lng` path.
fn language_from_path(path: &Path) -> Result<String, I18nError> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| I18nError::InvalidPath(path.to_path_buf()))?;
    if let Some((_, lang)) = stem.rsplit_once('.') {
        if !lang.is_empty() {
            return Ok(lang.to_owned());
        }
    }
    if let Some(parent) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        if !parent.is_empty() {
            return Ok(parent.to_owned());
        }
    }
    Ok("en".to_owned())
}

/// Substitutes `%s` (ordered) and `%sN` (1-based indexed) placeholders.
///
/// Missing arguments leave the placeholder literal instead of panicking.
/// Extra arguments are ignored.
pub fn format_placeholders(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut chars = template.char_indices().peekable();
    let mut next_ordered = 0usize;
    while let Some((idx, ch)) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(&(_, 's')) = chars.peek() else {
            out.push(ch);
            continue;
        };
        chars.next();
        let digits_start = idx + 2;
        let mut digits_end = digits_start;
        while let Some(&(i, c)) = chars.peek() {
            if c.is_ascii_digit() {
                digits_end = i + c.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        let placeholder = &template[idx..digits_end];
        if digits_end == digits_start {
            let value = args.get(next_ordered);
            next_ordered += 1;
            match value {
                Some(arg) => out.push_str(arg),
                None => out.push_str(placeholder),
            }
        } else {
            let index: usize = template[digits_start..digits_end].parse().unwrap_or(0);
            if index >= 1 && index <= args.len() {
                out.push_str(args[index - 1]);
            } else {
                out.push_str(placeholder);
            }
        }
    }
    out
}
