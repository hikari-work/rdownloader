//! Localization: `.lng` parsing, language packs, fallback resolution, placeholder formatting.

mod builtin;
mod lng;
mod pack;
mod service;

pub use builtin::builtin_english;
pub use lng::{parse_json_map, parse_lng};
pub use pack::LanguagePack;
pub use service::{format_placeholders, I18n};

use std::path::PathBuf;

/// Errors returned by language pack loading.
#[derive(Debug, thiserror::Error)]
pub enum I18nError {
    /// A translation file could not be read or a directory could not be listed.
    #[error("io error: {0}")]
    Io(String),
    /// A JSON translation map could not be parsed.
    #[error("json error: {0}")]
    Json(String),
    /// A directory entry has no usable file name.
    #[error("invalid translation path: {0}")]
    InvalidPath(PathBuf),
}
