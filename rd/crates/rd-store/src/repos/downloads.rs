//! `download_packages` repository.

use rd_core::{DownloadPackage, PackageId, Priority};
use rusqlite::{params, Connection, Row};
use serde_json::{Map, Value};

use crate::error::StoreError;
use crate::repos::util::{self, HIDDEN_KEY};

const SELECT_PACKAGES: &str = "SELECT id, name, download_folder, comment, priority, expanded, enabled, position, created, modified, properties FROM download_packages";

pub(crate) struct RawPackage {
    pub id: i64,
    pub name: String,
    pub download_folder: Option<String>,
    pub comment: Option<String>,
    pub priority: i64,
    pub expanded: i64,
    pub enabled: i64,
    pub position: i64,
    pub created: i64,
    pub modified: i64,
    pub properties: String,
}

fn read_raw(row: &Row<'_>) -> rusqlite::Result<RawPackage> {
    Ok(RawPackage {
        id: row.get(0)?,
        name: row.get(1)?,
        download_folder: row.get(2)?,
        comment: row.get(3)?,
        priority: row.get(4)?,
        expanded: row.get(5)?,
        enabled: row.get(6)?,
        position: row.get(7)?,
        created: row.get(8)?,
        modified: row.get(9)?,
        properties: row.get(10)?,
    })
}

fn decode(raw: RawPackage) -> Result<DownloadPackage, StoreError> {
    let map = util::decode_map(&raw.properties)?;
    let sorter_id = map
        .get(HIDDEN_KEY)
        .and_then(|v| v.get("sorter_id"))
        .and_then(Value::as_str)
        .or_else(|| map.get("legacy.sorterId").and_then(Value::as_str))
        .or_else(|| map.get("sorterId").and_then(Value::as_str))
        .map(str::to_owned);
    Ok(DownloadPackage {
        id: PackageId(raw.id as u64),
        name: raw.name,
        download_folder: raw.download_folder.unwrap_or_default(),
        comment: raw.comment,
        priority: Priority::from_i8(raw.priority as i8),
        expanded: raw.expanded != 0,
        enabled: raw.enabled != 0,
        created: raw.created,
        modified: raw.modified,
        order: u32::try_from(raw.position).unwrap_or(0),
        sorter_id,
    })
}

/// Inserts or updates a package row with explicit properties JSON.
pub(crate) fn upsert_with_properties(
    conn: &Connection,
    pkg: &DownloadPackage,
    properties: &Map<String, Value>,
) -> Result<(), StoreError> {
    let properties_text = util::encode_map(properties)?;
    conn.prepare_cached(
        "INSERT INTO download_packages (id, name, download_folder, comment, priority, expanded, enabled, position, created, modified, properties) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, download_folder=excluded.download_folder, \
         comment=excluded.comment, priority=excluded.priority, expanded=excluded.expanded, \
         enabled=excluded.enabled, position=excluded.position, created=excluded.created, \
         modified=excluded.modified, properties=excluded.properties",
    )?
    .execute(params![
        pkg.id.0 as i64,
        pkg.name,
        pkg.download_folder,
        pkg.comment,
        pkg.priority.as_i8() as i64,
        i64::from(pkg.expanded),
        i64::from(pkg.enabled),
        i64::from(pkg.order),
        pkg.created,
        pkg.modified,
        properties_text,
    ])?;
    Ok(())
}

/// Upserts a package, preserving unrelated stored properties.
pub(crate) fn upsert(conn: &Connection, pkg: &DownloadPackage) -> Result<(), StoreError> {
    let mut properties = match conn.query_row(
        "SELECT properties FROM download_packages WHERE id = ?1",
        params![pkg.id.0 as i64],
        |row| row.get::<_, String>(0),
    ) {
        Ok(text) => util::decode_map(&text)?,
        Err(rusqlite::Error::QueryReturnedNoRows) => Map::new(),
        Err(err) => return Err(err.into()),
    };
    let mut hidden = util::take_hidden(&mut properties);
    match &pkg.sorter_id {
        Some(sorter) => {
            hidden.insert("sorter_id".to_owned(), Value::String(sorter.clone()));
        }
        None => {
            hidden.remove("sorter_id");
        }
    }
    if hidden.is_empty() {
        properties.remove(HIDDEN_KEY);
    } else {
        properties.insert(HIDDEN_KEY.to_owned(), Value::Object(hidden));
    }
    upsert_with_properties(conn, pkg, &properties)
}

/// Deletes a package; links cascade.
pub(crate) fn delete(conn: &Connection, id: PackageId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM download_packages WHERE id = ?1",
        params![id.0 as i64],
    )?;
    Ok(())
}

/// Lists packages ordered by `position`.
pub(crate) fn list(conn: &Connection) -> Result<Vec<DownloadPackage>, StoreError> {
    let mut stmt = conn.prepare(&format!("{SELECT_PACKAGES} ORDER BY position ASC, id ASC"))?;
    let rows = stmt.query_map([], read_raw)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode(row?)?);
    }
    Ok(out)
}

/// Rewrites dense positions for the given order.
pub(crate) fn reorder(conn: &Connection, ordered: &[PackageId]) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("UPDATE download_packages SET position = ?1 WHERE id = ?2")?;
    for (index, id) in ordered.iter().enumerate() {
        stmt.execute(params![index as i64, id.0 as i64])?;
    }
    Ok(())
}

/// Properties map helper used by the importer.
pub(crate) fn properties_for_import(
    pkg: &DownloadPackage,
    legacy_uid: Option<i64>,
) -> Map<String, Value> {
    let mut properties = Map::new();
    let mut hidden = Map::new();
    if let Some(sorter) = &pkg.sorter_id {
        hidden.insert("sorter_id".to_owned(), Value::String(sorter.clone()));
    }
    if !hidden.is_empty() {
        properties.insert(HIDDEN_KEY.to_owned(), Value::Object(hidden));
    }
    if let Some(uid) = legacy_uid {
        properties.insert("legacy.uid".to_owned(), Value::from(uid));
    }
    if let Some(sorter) = &pkg.sorter_id {
        properties.insert("legacy.sorterId".to_owned(), Value::String(sorter.clone()));
    }
    properties
}
