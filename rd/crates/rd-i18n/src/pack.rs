//! Language pack: one language's key/value translations.

use std::collections::HashMap;

use crate::lng::parse_lng;

/// A single language's translation entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguagePack {
    language: String,
    entries: HashMap<String, String>,
}

impl LanguagePack {
    /// Creates an empty pack for `language`.
    pub fn new(language: impl Into<String>) -> Self {
        Self {
            language: language.into(),
            entries: HashMap::new(),
        }
    }

    /// Parses `.lng` text into a pack for `language`.
    pub fn parse(language: impl Into<String>, text: &str) -> Self {
        Self {
            language: language.into(),
            entries: parse_lng(text),
        }
    }

    /// Builds a pack from an explicit entry map.
    pub fn from_entries(language: impl Into<String>, entries: HashMap<String, String>) -> Self {
        Self {
            language: language.into(),
            entries,
        }
    }

    /// Returns the pack's language code.
    pub fn language(&self) -> &str {
        &self.language
    }

    /// Looks up a key in this pack.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Inserts or replaces one entry.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.entries.insert(key.into(), value.into());
    }

    /// Number of entries in the pack.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the pack has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borrows all entries.
    pub fn entries(&self) -> &HashMap<String, String> {
        &self.entries
    }
}
