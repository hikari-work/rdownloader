//! `settings` repository (JSON bookkeeping values).

use rusqlite::{params, Connection};
use serde_json::Value;

use crate::error::StoreError;
use crate::repos::util;

/// Sets a JSON setting value.
pub(crate) fn set(conn: &Connection, key: &str, value: &Value) -> Result<(), StoreError> {
    let text = util::to_json(value)?;
    conn.execute(
        "INSERT INTO settings (key, value, updated) VALUES (?1, ?2, ?3) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
        params![key, text, util::now_ms()],
    )?;
    Ok(())
}

/// Reads a JSON setting value, or `None` when absent.
pub(crate) fn get(conn: &Connection, key: &str) -> Result<Option<Value>, StoreError> {
    let text = match conn.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    ) {
        Ok(text) => text,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    Ok(Some(util::from_json(&text)?))
}

/// Deletes a setting key.
pub(crate) fn delete(conn: &Connection, key: &str) -> Result<(), StoreError> {
    conn.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
    Ok(())
}
