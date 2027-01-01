//! `crawled_packages` and `crawled_links` repositories.

use rd_core::{
    ArchiveInfo, Availability, CrawledLink, CrawledPackage, CrawledPackageKind, LinkId, LinkOrigin,
    PackageId, PluginId, Priority,
};
use rusqlite::{params, Connection, Row};
use serde_json::{Map, Value};

use crate::error::StoreError;
use crate::repos::util::{self, HIDDEN_KEY};

const UNMAPPED_PLUGIN: &str = "decrypter:unmapped";

const SELECT_PACKAGES: &str = "SELECT id, name, comment, download_folder, type, priority, expanded, enabled, position, sorter_id, created, modified, properties FROM crawled_packages";
const SELECT_LINKS: &str = "SELECT id, package_id, position, url, url_protection, name, enabled, availability, size, \
    hoster, plugin_id, origin, origin_details, archive, properties, created, modified FROM crawled_links";

struct RawPackage {
    id: i64,
    name: String,
    comment: Option<String>,
    download_folder: Option<String>,
    kind: String,
    priority: i64,
    expanded: i64,
    enabled: i64,
    position: i64,
    sorter_id: Option<String>,
    created: i64,
    modified: i64,
    properties: String,
}

struct RawLink {
    id: i64,
    package_id: i64,
    #[allow(dead_code)]
    position: i64,
    url: String,
    #[allow(dead_code)]
    url_protection: String,
    name: String,
    enabled: i64,
    availability: i64,
    size: i64,
    hoster: Option<String>,
    plugin_id: Option<String>,
    origin: Option<String>,
    origin_details: Option<String>,
    archive: Option<String>,
    properties: String,
    created: i64,
    modified: i64,
}

fn read_raw_package(row: &Row<'_>) -> rusqlite::Result<RawPackage> {
    Ok(RawPackage {
        id: row.get(0)?,
        name: row.get(1)?,
        comment: row.get(2)?,
        download_folder: row.get(3)?,
        kind: row.get(4)?,
        priority: row.get(5)?,
        expanded: row.get(6)?,
        enabled: row.get(7)?,
        position: row.get(8)?,
        sorter_id: row.get(9)?,
        created: row.get(10)?,
        modified: row.get(11)?,
        properties: row.get(12)?,
    })
}

fn decode_package(raw: RawPackage) -> Result<CrawledPackage, StoreError> {
    let properties = util::map_to_properties(util::decode_map(&raw.properties)?);
    Ok(CrawledPackage {
        id: PackageId(raw.id as u64),
        name: raw.name,
        kind: CrawledPackageKind::from_db_str(&raw.kind),
        comment: raw.comment,
        download_folder: raw.download_folder,
        priority: Priority::from_i8(raw.priority as i8),
        expanded: raw.expanded != 0,
        enabled: raw.enabled != 0,
        order: u32::try_from(raw.position).unwrap_or(0),
        sorter_id: raw.sorter_id,
        created: raw.created,
        modified: raw.modified,
        properties,
    })
}

fn read_raw_link(row: &Row<'_>) -> rusqlite::Result<RawLink> {
    Ok(RawLink {
        id: row.get(0)?,
        package_id: row.get(1)?,
        position: row.get(2)?,
        url: row.get(3)?,
        url_protection: row.get(4)?,
        name: row.get(5)?,
        enabled: row.get(6)?,
        availability: row.get(7)?,
        size: row.get(8)?,
        hoster: row.get(9)?,
        plugin_id: row.get(10)?,
        origin: row.get(11)?,
        origin_details: row.get(12)?,
        archive: row.get(13)?,
        properties: row.get(14)?,
        created: row.get(15)?,
        modified: row.get(16)?,
    })
}

fn decode_link(raw: RawLink) -> Result<CrawledLink, StoreError> {
    let mut map = util::decode_map(&raw.properties)?;
    let extra = util::take_hidden(&mut map);
    let properties = util::map_to_properties(map);
    let plugin_id = raw
        .plugin_id
        .as_deref()
        .and_then(|s| PluginId::parse(s).ok())
        .unwrap_or_else(|| PluginId::parse(UNMAPPED_PLUGIN).expect("static plugin id"));
    let origin = match raw.origin.as_deref() {
        Some(text) => serde_json::from_value::<LinkOrigin>(Value::String(text.to_owned())).ok(),
        None => None,
    };
    let origin_details = match raw.origin_details.as_deref() {
        Some(text) => Some(util::from_json::<Value>(text)?),
        None => None,
    };
    let archive = match raw.archive.as_deref() {
        Some(text) => Some(util::from_json::<ArchiveInfo>(text)?),
        None => None,
    };
    let url_origin = extra
        .get("url_origin")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let url_container = extra
        .get("url_container")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(CrawledLink {
        id: LinkId(raw.id as u64),
        package_id: Some(PackageId(raw.package_id as u64)),
        url: raw.url,
        url_origin,
        url_container,
        name: raw.name,
        hoster: raw.hoster.unwrap_or_default(),
        plugin_id,
        availability: Availability::from_i64(raw.availability).unwrap_or_default(),
        size: if raw.size < 0 { None } else { Some(raw.size) },
        enabled: raw.enabled != 0,
        origin,
        origin_details,
        archive,
        properties,
        created: raw.created,
        modified: raw.modified,
    })
}

/// Upserts a crawled package.
pub(crate) fn upsert_package(conn: &Connection, pkg: &CrawledPackage) -> Result<(), StoreError> {
    let properties = util::encode_map(&util::properties_to_map(&pkg.properties))?;
    conn.execute(
        "INSERT INTO crawled_packages (id, name, comment, download_folder, type, priority, expanded, enabled, position, sorter_id, created, modified, properties) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, comment=excluded.comment, \
         download_folder=excluded.download_folder, type=excluded.type, priority=excluded.priority, \
         expanded=excluded.expanded, enabled=excluded.enabled, position=excluded.position, \
         sorter_id=excluded.sorter_id, created=excluded.created, modified=excluded.modified, \
         properties=excluded.properties",
        params![
            pkg.id.0 as i64,
            pkg.name,
            pkg.comment,
            pkg.download_folder,
            pkg.kind.db_str(),
            pkg.priority.as_i8() as i64,
            i64::from(pkg.expanded),
            i64::from(pkg.enabled),
            i64::from(pkg.order),
            pkg.sorter_id,
            pkg.created,
            pkg.modified,
            properties,
        ],
    )?;
    Ok(())
}

/// Deletes a crawled package; links cascade.
pub(crate) fn delete_package(conn: &Connection, id: PackageId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM crawled_packages WHERE id = ?1",
        params![id.0 as i64],
    )?;
    Ok(())
}

/// Lists crawled packages ordered by `position`.
pub(crate) fn list_packages(conn: &Connection) -> Result<Vec<CrawledPackage>, StoreError> {
    let mut stmt = conn.prepare(&format!("{SELECT_PACKAGES} ORDER BY position ASC, id ASC"))?;
    let rows = stmt.query_map([], read_raw_package)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_package(row?)?);
    }
    Ok(out)
}

fn pack_link_properties(link: &CrawledLink) -> Result<String, StoreError> {
    let mut map: Map<String, Value> = link
        .properties
        .iter()
        .filter(|(k, _)| k.as_str() != HIDDEN_KEY)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut extra = Map::new();
    if let Some(v) = &link.url_origin {
        extra.insert("url_origin".to_owned(), Value::String(v.clone()));
    }
    if let Some(v) = &link.url_container {
        extra.insert("url_container".to_owned(), Value::String(v.clone()));
    }
    if !extra.is_empty() {
        map.insert(HIDDEN_KEY.to_owned(), Value::Object(extra));
    }
    util::encode_map(&map)
}

fn write_link(conn: &Connection, link: &CrawledLink, position: i64) -> Result<(), StoreError> {
    let package_id = link
        .package_id
        .ok_or_else(|| StoreError::InvalidData("crawled link requires package_id".to_owned()))?;
    let origin = link.origin.and_then(|origin| {
        serde_json::to_value(origin)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
    });
    let origin_details = link
        .origin_details
        .as_ref()
        .map(util::to_json)
        .transpose()?;
    let archive = link.archive.as_ref().map(util::to_json).transpose()?;
    let properties = pack_link_properties(link)?;
    conn.execute(
        "INSERT INTO crawled_links (id, package_id, position, url, url_protection, name, enabled, availability, size, hoster, plugin_id, origin, origin_details, archive, properties, created, modified) \
         VALUES (?1, ?2, ?3, ?4, 'unset', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) \
         ON CONFLICT(id) DO UPDATE SET package_id=excluded.package_id, position=excluded.position, \
         url=excluded.url, name=excluded.name, enabled=excluded.enabled, availability=excluded.availability, \
         size=excluded.size, hoster=excluded.hoster, plugin_id=excluded.plugin_id, origin=excluded.origin, \
         origin_details=excluded.origin_details, archive=excluded.archive, properties=excluded.properties, \
         created=excluded.created, modified=excluded.modified",
        params![
            link.id.0 as i64,
            package_id.0 as i64,
            position,
            link.url,
            link.name,
            i64::from(link.enabled),
            link.availability.as_i64(),
            link.size.unwrap_or(-1),
            link.hoster,
            link.plugin_id.as_str(),
            origin,
            origin_details,
            archive,
            properties,
            link.created,
            link.modified,
        ],
    )?;
    Ok(())
}

/// Upserts a crawled link; a new row gets the next position in its package.
pub(crate) fn upsert_link(conn: &Connection, link: &CrawledLink) -> Result<(), StoreError> {
    let position = match conn.query_row(
        "SELECT position FROM crawled_links WHERE id = ?1",
        params![link.id.0 as i64],
        |row| row.get::<_, i64>(0),
    ) {
        Ok(pos) => pos,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            let package_id = link.package_id.ok_or_else(|| {
                StoreError::InvalidData("crawled link requires package_id".to_owned())
            })?;
            conn.query_row(
                "SELECT COALESCE(MAX(position) + 1, 0) FROM crawled_links WHERE package_id = ?1",
                params![package_id.0 as i64],
                |row| row.get(0),
            )?
        }
        Err(err) => return Err(err.into()),
    };
    write_link(conn, link, position)
}

/// Upserts a crawled link at an explicit position.
pub(crate) fn upsert_link_at(
    conn: &Connection,
    link: &CrawledLink,
    position: u32,
) -> Result<(), StoreError> {
    write_link(conn, link, i64::from(position))
}

/// Deletes a crawled link row.
pub(crate) fn delete_link(conn: &Connection, id: LinkId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM crawled_links WHERE id = ?1",
        params![id.0 as i64],
    )?;
    Ok(())
}

/// Lists crawled links of one package ordered by `position`.
pub(crate) fn list_links_by_package(
    conn: &Connection,
    package_id: PackageId,
) -> Result<Vec<CrawledLink>, StoreError> {
    let mut stmt = conn.prepare(&format!(
        "{SELECT_LINKS} WHERE package_id = ?1 ORDER BY position ASC, id ASC"
    ))?;
    let rows = stmt.query_map(params![package_id.0 as i64], read_raw_link)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_link(row?)?);
    }
    Ok(out)
}

/// Lists every crawled link ordered by package then position.
pub(crate) fn list_links(conn: &Connection) -> Result<Vec<CrawledLink>, StoreError> {
    let mut stmt = conn.prepare(&format!(
        "{SELECT_LINKS} ORDER BY package_id ASC, position ASC, id ASC"
    ))?;
    let rows = stmt.query_map([], read_raw_link)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_link(row?)?);
    }
    Ok(out)
}
