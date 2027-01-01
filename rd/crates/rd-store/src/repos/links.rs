//! `download_links` and `download_history` repositories.

use std::collections::BTreeMap;

use rd_core::{
    ArchiveInfo, Availability, ConditionalSkipReason, DownloadLink, FinalLinkState, HashInfo,
    LinkId, LinkStatus, LinkStatusInfo, PackageId, PluginId, Priority, UrlProtection,
};
use rd_security::KeyStore;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::StoreError;
use crate::repos::util::{self, HIDDEN_KEY};

const URL_AAD: &[u8] = b"download_links.url";
const PASSWORD_AAD: &[u8] = b"download_links.download_password";
const UNMAPPED_PLUGIN: &str = "hoster:unmapped";

const SELECT_COLUMNS: &str = "SELECT id, package_id, position, url, url_protection, url_origin, url_container, \
    name, final_filename, hoster, plugin_id, bytes_total, bytes_loaded, status, final_state, availability, \
    priority, enabled, resumeable, chunks, speed_limit, hash_info, archive, comment, download_password, \
    resume_ranges, properties, created, modified, finished_at FROM download_links";

const INSERT_HEAD: &str = "INSERT INTO download_links (\
    id, package_id, position, url, url_protection, url_origin, url_container, name, final_filename, \
    hoster, plugin_id, bytes_total, bytes_loaded, status, final_state, availability, priority, enabled, \
    resumeable, chunks, speed_limit, hash_info, archive, comment, download_password, resume_ranges, \
    properties, created, modified, finished_at) VALUES (\
    ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30) \
    ON CONFLICT(id) DO UPDATE SET \
    package_id=excluded.package_id, url=excluded.url, url_protection=excluded.url_protection, \
    url_origin=excluded.url_origin, url_container=excluded.url_container, name=excluded.name, \
    final_filename=excluded.final_filename, hoster=excluded.hoster, plugin_id=excluded.plugin_id, \
    bytes_total=excluded.bytes_total, bytes_loaded=excluded.bytes_loaded, status=excluded.status, \
    final_state=excluded.final_state, availability=excluded.availability, priority=excluded.priority, \
    enabled=excluded.enabled, resumeable=excluded.resumeable, chunks=excluded.chunks, \
    speed_limit=excluded.speed_limit, hash_info=excluded.hash_info, archive=excluded.archive, \
    comment=excluded.comment, download_password=excluded.download_password, \
    properties=excluded.properties, created=excluded.created, modified=excluded.modified, \
    finished_at=excluded.finished_at";

/// Full stored link row including fields that live outside the domain struct.
#[derive(Debug, Clone)]
pub struct LinkRecord {
    /// Domain link.
    pub link: DownloadLink,
    /// Verified completed byte ranges `[[start,end),..]`, sorted and merged.
    pub resume_ranges: Option<Vec<(u64, u64)>>,
    /// Dense in-package display position.
    pub position: u32,
}

/// One completed-download history row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadHistoryRow {
    /// Link id at completion time (may reference a deleted row).
    pub link_id: Option<LinkId>,
    /// Package name snapshot.
    pub package_name: Option<String>,
    /// Link/file name.
    pub name: String,
    /// URL snapshot (sealed when protected).
    pub url: Option<String>,
    /// Hoster name.
    pub hoster: Option<String>,
    /// Expected total size in bytes.
    pub size: Option<i64>,
    /// Bytes loaded at completion.
    pub bytes_loaded: Option<i64>,
    /// Terminal state storage string.
    pub final_state: String,
    /// Download duration in milliseconds.
    pub duration_ms: Option<i64>,
    /// Completion timestamp (Unix ms).
    pub finished_at: i64,
}

struct RawLink {
    id: i64,
    package_id: i64,
    position: i64,
    url: String,
    url_protection: String,
    url_origin: Option<String>,
    url_container: Option<String>,
    name: String,
    final_filename: Option<String>,
    hoster: Option<String>,
    plugin_id: Option<String>,
    bytes_total: i64,
    bytes_loaded: i64,
    status: i64,
    final_state: Option<String>,
    availability: i64,
    priority: i64,
    enabled: i64,
    resumeable: i64,
    chunks: i64,
    speed_limit: i64,
    hash_info: Option<String>,
    archive: Option<String>,
    comment: Option<String>,
    download_password: Option<String>,
    resume_ranges: Option<String>,
    properties: String,
    created: i64,
    modified: i64,
    finished_at: Option<i64>,
}

fn read_raw(row: &Row<'_>) -> rusqlite::Result<RawLink> {
    Ok(RawLink {
        id: row.get(0)?,
        package_id: row.get(1)?,
        position: row.get(2)?,
        url: row.get(3)?,
        url_protection: row.get(4)?,
        url_origin: row.get(5)?,
        url_container: row.get(6)?,
        name: row.get(7)?,
        final_filename: row.get(8)?,
        hoster: row.get(9)?,
        plugin_id: row.get(10)?,
        bytes_total: row.get(11)?,
        bytes_loaded: row.get(12)?,
        status: row.get(13)?,
        final_state: row.get(14)?,
        availability: row.get(15)?,
        priority: row.get(16)?,
        enabled: row.get(17)?,
        resumeable: row.get(18)?,
        chunks: row.get(19)?,
        speed_limit: row.get(20)?,
        hash_info: row.get(21)?,
        archive: row.get(22)?,
        comment: row.get(23)?,
        download_password: row.get(24)?,
        resume_ranges: row.get(25)?,
        properties: row.get(26)?,
        created: row.get(27)?,
        modified: row.get(28)?,
        finished_at: row.get(29)?,
    })
}

/// Sorts and merges half-open byte ranges.
#[must_use]
pub fn normalize_ranges(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = ranges.iter().copied().filter(|(s, e)| e > s).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn encode_ranges(ranges: Option<&[(u64, u64)]>) -> Result<Option<String>, StoreError> {
    match ranges {
        None => Ok(None),
        Some(ranges) => {
            let merged = normalize_ranges(ranges);
            Ok(Some(util::to_json(&merged)?))
        }
    }
}

fn decode_ranges(text: Option<&str>) -> Result<Option<Vec<(u64, u64)>>, StoreError> {
    match text {
        None => Ok(None),
        Some(text) => Ok(Some(util::from_json::<Vec<(u64, u64)>>(text)?)),
    }
}

fn extra_get<T: serde::de::DeserializeOwned>(
    extra: &Map<String, Value>,
    key: &str,
) -> Result<Option<T>, StoreError> {
    match extra.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|e| StoreError::InvalidData(format!("{key}: {e}"))),
    }
}

fn pack_properties(link: &DownloadLink) -> Result<String, StoreError> {
    let mut map: Map<String, Value> = link
        .properties
        .iter()
        .filter(|(k, _)| k.as_str() != HIDDEN_KEY)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut extra = Map::new();
    if let Some(v) = &link.forced_filename {
        extra.insert("forced_filename".to_owned(), Value::String(v.clone()));
    }
    if let Some(v) = link.verified_size {
        extra.insert("verified_size".to_owned(), Value::from(v));
    }
    if let Some(v) = &link.url_content {
        extra.insert("url_content".to_owned(), Value::String(v.clone()));
    }
    if let Some(v) = &link.url_referrer {
        extra.insert("url_referrer".to_owned(), Value::String(v.clone()));
    }
    if let Some(v) = &link.url_custom {
        extra.insert("url_custom".to_owned(), Value::String(v.clone()));
    }
    if link.status_info != LinkStatusInfo::default() {
        extra.insert(
            "status_info".to_owned(),
            serde_json::to_value(&link.status_info)
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
    }
    if !link.chunks_progress.is_empty() {
        extra.insert(
            "chunks_progress".to_owned(),
            serde_json::to_value(&link.chunks_progress)
                .map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
    }
    if let Some(v) = link.extraction_status {
        extra.insert(
            "extraction_status".to_owned(),
            serde_json::to_value(v).map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
    }
    if let Some(v) = link.skip_reason {
        extra.insert(
            "skip_reason".to_owned(),
            serde_json::to_value(v).map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
    }
    if let Some(v) = &link.conditional_skip {
        extra.insert(
            "conditional_skip".to_owned(),
            serde_json::to_value(v).map_err(|e| StoreError::InvalidData(e.to_string()))?,
        );
    }
    if link.resumeable.is_none() {
        extra.insert("resumeable_none".to_owned(), Value::Bool(true));
    }
    if !extra.is_empty() {
        map.insert(HIDDEN_KEY.to_owned(), Value::Object(extra));
    }
    util::encode_map(&map)
}

struct UnpackedProperties {
    properties: BTreeMap<String, Value>,
    extra: Map<String, Value>,
}

fn unpack_properties(text: &str) -> Result<UnpackedProperties, StoreError> {
    let mut map = util::decode_map(text)?;
    let extra = util::take_hidden(&mut map);
    Ok(UnpackedProperties {
        properties: util::map_to_properties(map),
        extra,
    })
}

fn decode(raw: RawLink, key: &KeyStore) -> Result<LinkRecord, StoreError> {
    let UnpackedProperties { properties, extra } = unpack_properties(&raw.properties)?;
    let protection = UrlProtection::from_db_str(&raw.url_protection);
    let url = if protection != UrlProtection::Unset {
        util::open_optional(key, &raw.url, URL_AAD)
    } else {
        raw.url
    };
    let download_password = raw
        .download_password
        .map(|stored| util::open_optional(key, &stored, PASSWORD_AAD));
    let plugin_id = raw
        .plugin_id
        .as_deref()
        .and_then(|s| PluginId::parse(s).ok())
        .unwrap_or_else(|| PluginId::parse(UNMAPPED_PLUGIN).expect("static plugin id"));
    let resumeable = if extra
        .get("resumeable_none")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        None
    } else {
        Some(raw.resumeable != 0)
    };
    let link = DownloadLink {
        id: LinkId(raw.id as u64),
        package_id: PackageId(raw.package_id as u64),
        url,
        url_origin: raw.url_origin,
        url_container: raw.url_container,
        url_content: extra_get(&extra, "url_content")?,
        url_referrer: extra_get(&extra, "url_referrer")?,
        url_custom: extra_get(&extra, "url_custom")?,
        url_protection: protection,
        name: raw.name,
        forced_filename: extra_get(&extra, "forced_filename")?,
        final_filename: raw.final_filename,
        hoster: raw.hoster.unwrap_or_default(),
        plugin_id,
        size: if raw.bytes_total < 0 {
            None
        } else {
            Some(raw.bytes_total)
        },
        verified_size: extra_get(&extra, "verified_size")?,
        bytes_loaded: raw.bytes_loaded,
        status: LinkStatus::from_bits_truncate(raw.status as u32),
        status_info: extra_get(&extra, "status_info")?.unwrap_or_default(),
        final_state: raw.final_state.as_deref().and_then(FinalLinkState::parse),
        availability: Availability::from_i64(raw.availability).unwrap_or_default(),
        priority: Priority::from_i8(raw.priority as i8),
        enabled: raw.enabled != 0,
        resumeable,
        chunks: u32::try_from(raw.chunks).unwrap_or(0),
        chunks_progress: extra_get(&extra, "chunks_progress")?.unwrap_or_default(),
        speed_limit: raw.speed_limit,
        hash_info: match raw.hash_info.as_deref() {
            Some(text) => Some(util::from_json::<HashInfo>(text)?),
            None => None,
        },
        archive: match raw.archive.as_deref() {
            Some(text) => Some(util::from_json::<ArchiveInfo>(text)?),
            None => None,
        },
        extraction_status: extra_get(&extra, "extraction_status")?,
        comment: raw.comment,
        download_password,
        properties,
        created: raw.created,
        modified: raw.modified,
        finished_at: raw.finished_at,
        skip_reason: extra_get(&extra, "skip_reason")?,
        conditional_skip: extra_get::<ConditionalSkipReason>(&extra, "conditional_skip")?,
    };
    Ok(LinkRecord {
        link,
        resume_ranges: decode_ranges(raw.resume_ranges.as_deref())?,
        position: u32::try_from(raw.position).unwrap_or(0),
    })
}

fn sql_text(value: Option<String>) -> SqlValue {
    value.map(SqlValue::Text).unwrap_or(SqlValue::Null)
}

fn build_params(
    link: &DownloadLink,
    position: i64,
    ranges: Option<&[(u64, u64)]>,
    key: &KeyStore,
) -> Result<Vec<SqlValue>, StoreError> {
    let sealed_url = util::seal_optional(
        key,
        &link.url,
        link.url_protection != UrlProtection::Unset,
        URL_AAD,
    )?;
    let sealed_password = match &link.download_password {
        Some(password) => Some(util::seal_required(key, password, PASSWORD_AAD)?),
        None => None,
    };
    let hash_info = link.hash_info.as_ref().map(util::to_json).transpose()?;
    let archive = link.archive.as_ref().map(util::to_json).transpose()?;
    let properties = pack_properties(link)?;
    let resume_ranges = encode_ranges(ranges)?;
    let final_state = link.final_state.map(|s| s.as_storage_str());
    Ok(vec![
        SqlValue::Integer(link.id.0 as i64),
        SqlValue::Integer(link.package_id.0 as i64),
        SqlValue::Integer(position),
        SqlValue::Text(sealed_url),
        SqlValue::Text(link.url_protection.db_str().to_owned()),
        sql_text(link.url_origin.clone()),
        sql_text(link.url_container.clone()),
        SqlValue::Text(link.name.clone()),
        sql_text(link.final_filename.clone()),
        SqlValue::Text(link.hoster.clone()),
        SqlValue::Text(link.plugin_id.as_str().to_owned()),
        SqlValue::Integer(link.size.unwrap_or(-1)),
        SqlValue::Integer(link.bytes_loaded),
        SqlValue::Integer(i64::from(link.status.bits())),
        sql_text(final_state),
        SqlValue::Integer(link.availability.as_i64()),
        SqlValue::Integer(i64::from(link.priority.as_i8())),
        SqlValue::Integer(i64::from(link.enabled)),
        SqlValue::Integer(i64::from(link.resumeable.unwrap_or(true))),
        SqlValue::Integer(i64::from(link.chunks)),
        SqlValue::Integer(link.speed_limit),
        sql_text(hash_info),
        sql_text(archive),
        sql_text(link.comment.clone()),
        sql_text(sealed_password),
        sql_text(resume_ranges),
        SqlValue::Text(properties),
        SqlValue::Integer(link.created),
        SqlValue::Integer(link.modified),
        link.finished_at
            .map(SqlValue::Integer)
            .unwrap_or(SqlValue::Null),
    ])
}

fn execute_upsert(conn: &Connection, sql: &str, params: Vec<SqlValue>) -> Result<(), StoreError> {
    conn.prepare_cached(sql)?
        .execute(rusqlite::params_from_iter(params))?;
    Ok(())
}

fn next_position(conn: &Connection, package_id: PackageId) -> Result<i64, StoreError> {
    let position: i64 = conn.query_row(
        "SELECT COALESCE(MAX(position) + 1, 0) FROM download_links WHERE package_id = ?1",
        params![package_id.0 as i64],
        |row| row.get(0),
    )?;
    Ok(position)
}

/// Upserts a link; a new row gets the next position, an update keeps its
/// stored position and resume ranges.
pub(crate) fn upsert(
    conn: &Connection,
    key: &KeyStore,
    link: &DownloadLink,
) -> Result<(), StoreError> {
    let position = match conn.query_row(
        "SELECT position FROM download_links WHERE id = ?1",
        params![link.id.0 as i64],
        |row| row.get::<_, i64>(0),
    ) {
        Ok(pos) => pos,
        Err(rusqlite::Error::QueryReturnedNoRows) => next_position(conn, link.package_id)?,
        Err(err) => return Err(err.into()),
    };
    let params = build_params(link, position, None, key)?;
    execute_upsert(conn, INSERT_HEAD, params)
}

/// Upserts a full link record including position and resume ranges.
pub(crate) fn upsert_record(
    conn: &Connection,
    key: &KeyStore,
    record: &LinkRecord,
) -> Result<(), StoreError> {
    let params = build_params(
        &record.link,
        i64::from(record.position),
        record.resume_ranges.as_deref(),
        key,
    )?;
    let sql =
        format!("{INSERT_HEAD}, position=excluded.position, resume_ranges=excluded.resume_ranges");
    execute_upsert(conn, &sql, params)
}

/// Reads one link record.
pub(crate) fn get_record(
    conn: &Connection,
    key: &KeyStore,
    id: LinkId,
) -> Result<Option<LinkRecord>, StoreError> {
    let mut stmt = conn.prepare(&format!("{SELECT_COLUMNS} WHERE id = ?1"))?;
    let mut rows = stmt.query_map(params![id.0 as i64], read_raw)?;
    match rows.next() {
        Some(row) => Ok(Some(decode(row?, key)?)),
        None => Ok(None),
    }
}

/// Reads one link.
pub(crate) fn get(
    conn: &Connection,
    key: &KeyStore,
    id: LinkId,
) -> Result<Option<DownloadLink>, StoreError> {
    Ok(get_record(conn, key, id)?.map(|record| record.link))
}

/// Reads resume ranges for a link.
pub(crate) fn get_ranges(
    conn: &Connection,
    id: LinkId,
) -> Result<Option<Vec<(u64, u64)>>, StoreError> {
    let text: Option<Option<String>> = conn
        .query_row(
            "SELECT resume_ranges FROM download_links WHERE id = ?1",
            params![id.0 as i64],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|err| match err {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    match text {
        Some(value) => decode_ranges(value.as_deref()),
        None => Ok(None),
    }
}

fn query_records(
    conn: &Connection,
    key: &KeyStore,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<LinkRecord>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, read_raw)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode(row?, key)?);
    }
    Ok(out)
}

/// Lists links of one package ordered by `position`.
pub(crate) fn list_by_package(
    conn: &Connection,
    key: &KeyStore,
    package_id: PackageId,
) -> Result<Vec<LinkRecord>, StoreError> {
    query_records(
        conn,
        key,
        &format!("{SELECT_COLUMNS} WHERE package_id = ?1 ORDER BY position ASC, id ASC"),
        params![package_id.0 as i64],
    )
}

/// Lists every link ordered by package then position.
pub(crate) fn list_all(conn: &Connection, key: &KeyStore) -> Result<Vec<LinkRecord>, StoreError> {
    query_records(
        conn,
        key,
        &format!("{SELECT_COLUMNS} ORDER BY package_id ASC, position ASC, id ASC"),
        [],
    )
}

/// Deletes a link row.
pub(crate) fn delete(conn: &Connection, id: LinkId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM download_links WHERE id = ?1",
        params![id.0 as i64],
    )?;
    Ok(())
}

/// Updates progress fields and resume ranges for a link.
pub(crate) fn update_progress(
    conn: &Connection,
    id: LinkId,
    bytes_loaded: i64,
    status: LinkStatus,
    resume_ranges: Option<&[(u64, u64)]>,
) -> Result<(), StoreError> {
    let ranges = encode_ranges(resume_ranges)?;
    conn.execute(
        "UPDATE download_links SET bytes_loaded = ?2, status = ?3, resume_ranges = ?4, modified = ?5 WHERE id = ?1",
        params![
            id.0 as i64,
            bytes_loaded,
            i64::from(status.bits()),
            ranges,
            util::now_ms(),
        ],
    )?;
    Ok(())
}

/// Rewrites dense positions for links in one package.
pub(crate) fn reorder(
    conn: &Connection,
    package_id: PackageId,
    ordered: &[LinkId],
) -> Result<(), StoreError> {
    let mut stmt =
        conn.prepare("UPDATE download_links SET position = ?1 WHERE id = ?2 AND package_id = ?3")?;
    for (index, id) in ordered.iter().enumerate() {
        stmt.execute(params![index as i64, id.0 as i64, package_id.0 as i64])?;
    }
    Ok(())
}

/// Inserts a completed-download history row.
pub(crate) fn insert_history(
    conn: &Connection,
    row: &DownloadHistoryRow,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO download_history (link_id, package_name, name, url, hoster, size, bytes_loaded, final_state, duration_ms, finished_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            row.link_id.map(|id| id.0 as i64),
            row.package_name,
            row.name,
            row.url,
            row.hoster,
            row.size,
            row.bytes_loaded,
            row.final_state,
            row.duration_ms,
            row.finished_at,
        ],
    )?;
    Ok(())
}

/// Lists recent download history rows, newest first.
pub(crate) fn list_history(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<DownloadHistoryRow>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT link_id, package_name, name, url, hoster, size, bytes_loaded, final_state, duration_ms, finished_at \
         FROM download_history ORDER BY finished_at DESC, id DESC LIMIT ?1",
    )?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt.query_map(params![limit], |row| {
        Ok(DownloadHistoryRow {
            link_id: row.get::<_, Option<i64>>(0)?.map(|v| LinkId(v as u64)),
            package_name: row.get(1)?,
            name: row.get(2)?,
            url: row.get(3)?,
            hoster: row.get(4)?,
            size: row.get(5)?,
            bytes_loaded: row.get(6)?,
            final_state: row.get(7)?,
            duration_ms: row.get(8)?,
            finished_at: row.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
