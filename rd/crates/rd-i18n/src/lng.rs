//! Parsers for `.lng` text files and JSON translation maps.

use std::collections::HashMap;

use crate::I18nError;

/// Parses `.lng` text into key/value pairs.
///
/// Format: one `key=value` per line. Blank lines, `//` comment lines and lines
/// without `=` are skipped. Only the first `=` separates key and value, so
/// values may contain further `=` characters. Values may be empty.
pub fn parse_lng(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(text.lines().count());
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.starts_with("//") || key.starts_with('#') {
            continue;
        }
        out.insert(key.to_owned(), value.to_owned());
    }
    out
}

/// Parses a JSON object of string translations into key/value pairs.
///
/// Tolerates non-string values (skipped) and non-object JSON fails with
/// [`I18nError::Json`].
pub fn parse_json_map(text: &str) -> Result<HashMap<String, String>, I18nError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| I18nError::Json(e.to_string()))?;
    let serde_json::Value::Object(map) = value else {
        return Err(I18nError::Json("expected a json object".to_owned()));
    };
    let mut out = HashMap::with_capacity(map.len());
    for (key, value) in map {
        if let serde_json::Value::String(text) = value {
            out.insert(key, text);
        }
    }
    Ok(out)
}
