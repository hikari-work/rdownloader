//! Shared repository encoding helpers.

use std::collections::BTreeMap;

use rd_security::{KeyStore, ENVELOPE_PREFIX};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::StoreError;

/// Hidden property key holding typed store-only extras.
pub(crate) const HIDDEN_KEY: &str = "__rd";

/// Current wall-clock epoch milliseconds.
pub(crate) fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Serializes a value to JSON text.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(|e| StoreError::InvalidData(e.to_string()))
}

/// Parses JSON text into a typed value.
pub(crate) fn from_json<T: DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_str(text).map_err(|e| StoreError::InvalidData(e.to_string()))
}

/// Encodes a JSON object map as text.
pub(crate) fn encode_map(map: &Map<String, Value>) -> Result<String, StoreError> {
    to_json(&Value::Object(map.clone()))
}

/// Decodes a JSON object text into a map; empty strings yield an empty map.
pub(crate) fn decode_map(text: &str) -> Result<Map<String, Value>, StoreError> {
    if text.is_empty() {
        return Ok(Map::new());
    }
    match from_json::<Value>(text)? {
        Value::Object(map) => Ok(map),
        _ => Err(StoreError::InvalidData(
            "property column is not a JSON object".to_owned(),
        )),
    }
}

/// Splits the hidden `__rd` extras object out of a decoded property map.
pub(crate) fn take_hidden(map: &mut Map<String, Value>) -> Map<String, Value> {
    match map.remove(HIDDEN_KEY) {
        Some(Value::Object(extra)) => extra,
        _ => Map::new(),
    }
}

/// Converts the public property map into a JSON map.
pub(crate) fn properties_to_map(props: &BTreeMap<String, Value>) -> Map<String, Value> {
    props.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Converts a JSON map back into the public property bag without hidden keys.
pub(crate) fn map_to_properties(map: Map<String, Value>) -> BTreeMap<String, Value> {
    map.into_iter().filter(|(k, _)| k != HIDDEN_KEY).collect()
}

/// True when `value` is already a sealed `rdsec1:` envelope.
pub(crate) fn is_envelope(value: &str) -> bool {
    value.starts_with(ENVELOPE_PREFIX)
}

/// Seals `plaintext` unless it is already an envelope or sealing is disabled.
pub(crate) fn seal_optional(
    key: &KeyStore,
    plaintext: &str,
    enabled: bool,
    aad: &[u8],
) -> Result<String, StoreError> {
    if !enabled || is_envelope(plaintext) {
        return Ok(plaintext.to_owned());
    }
    Ok(key.seal(plaintext.as_bytes(), aad)?)
}

/// Opens an envelope when possible; returns the stored value unchanged when
/// the key is unavailable or the value is not an envelope.
pub(crate) fn open_optional(key: &KeyStore, stored: &str, aad: &[u8]) -> String {
    if !is_envelope(stored) {
        return stored.to_owned();
    }
    match key.open(stored, aad) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(err) => {
            tracing::warn!(error = %err, "secret envelope could not be opened");
            stored.to_owned()
        }
    }
}

/// Seals a secret and returns its envelope.
pub(crate) fn seal_required(
    key: &KeyStore,
    plaintext: &str,
    aad: &[u8],
) -> Result<String, StoreError> {
    if is_envelope(plaintext) {
        return Ok(plaintext.to_owned());
    }
    Ok(key.seal(plaintext.as_bytes(), aad)?)
}
