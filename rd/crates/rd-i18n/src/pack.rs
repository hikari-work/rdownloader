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
    pub fn new(language: impl Into<String>) -> Self {
        Self {
            language: language.into(),
            entries: HashMap::new(),
        }
    }

    pub fn parse(language: impl Into<String>, text: &str) -> Self {
        Self {
            language: language.into(),
            entries: parse_lng(text),
        }
    }

    pub fn from_entries(language: impl Into<String>, entries: HashMap<String, String>) -> Self {
        Self {
            language: language.into(),
            entries,
        }
    }

    pub fn language(&self) -> &str {
        &self.language
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.entries.insert(key.into(), value.into());
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &HashMap<String, String> {
        &self.entries
    }
}
