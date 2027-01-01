//! Rule repositories: packagizer, link filters, crawler rules, domain rules, hoster rules.

use rd_core::{
    AccountGroup, DomainRule, HosterRule, LinkCrawlerRule, LinkFilterRule, PackagizerRule, RuleId,
};
use rusqlite::{params, Connection, Row};

use crate::error::StoreError;
use crate::repos::util;

/// Maps a string rule id to a stable positive INTEGER row id.
pub(crate) fn rule_row_id(id: &RuleId) -> i64 {
    if let Ok(parsed) = id.0.as_str().parse::<i64>() {
        if parsed != 0 {
            return parsed;
        }
    }
    let hash = rd_core::stable_hash(id.0.as_str()) & 0x7fff_ffff_ffff_ffff;
    i64::try_from(hash).unwrap_or(1).max(1)
}

// ---- packagizer_rules ----

struct RawJsonRule {
    id: i64,
    name: String,
    enabled: i64,
    position: i64,
    rule: String,
    #[allow(dead_code)]
    modified: i64,
}

fn read_raw_json_rule(row: &Row<'_>) -> rusqlite::Result<RawJsonRule> {
    Ok(RawJsonRule {
        id: row.get(0)?,
        name: row.get(1)?,
        enabled: row.get(2)?,
        position: row.get(3)?,
        rule: row.get(4)?,
        modified: row.get(5)?,
    })
}

/// Upserts a packagizer rule.
pub(crate) fn upsert_packagizer(
    conn: &Connection,
    rule: &PackagizerRule,
) -> Result<(), StoreError> {
    let rule_json = util::to_json(rule)?;
    conn.execute(
        "INSERT INTO packagizer_rules (id, name, enabled, position, rule, modified) VALUES (?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, enabled=excluded.enabled, \
         position=excluded.position, rule=excluded.rule, modified=excluded.modified",
        params![
            rule_row_id(&rule.id),
            rule.name,
            i64::from(rule.enabled),
            i64::from(rule.order),
            rule_json,
            util::now_ms(),
        ],
    )?;
    Ok(())
}

/// Lists packagizer rules ordered by position.
pub(crate) fn list_packagizer(conn: &Connection) -> Result<Vec<PackagizerRule>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, enabled, position, rule, modified FROM packagizer_rules ORDER BY position ASC, id ASC",
    )?;
    let rows = stmt.query_map([], read_raw_json_rule)?;
    let mut out = Vec::new();
    for row in rows {
        let raw = row?;
        let mut rule: PackagizerRule = util::from_json(&raw.rule)?;
        if rule.id.0.is_empty() {
            rule.id = RuleId(raw.id.to_string());
        }
        rule.name = raw.name;
        rule.enabled = raw.enabled != 0;
        rule.order = i32::try_from(raw.position).unwrap_or(0);
        out.push(rule);
    }
    Ok(out)
}

/// Reads one packagizer rule.
pub(crate) fn get_packagizer(
    conn: &Connection,
    id: &RuleId,
) -> Result<Option<PackagizerRule>, StoreError> {
    Ok(list_packagizer(conn)?
        .into_iter()
        .find(|r| r.id.0.as_str() == id.0.as_str()))
}

/// Deletes a packagizer rule.
pub(crate) fn delete_packagizer(conn: &Connection, id: &RuleId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM packagizer_rules WHERE id = ?1",
        params![rule_row_id(id)],
    )?;
    Ok(())
}

// ---- link_filters ----

/// Upserts a link filter rule.
pub(crate) fn upsert_link_filter(
    conn: &Connection,
    rule: &LinkFilterRule,
) -> Result<(), StoreError> {
    let rule_json = util::to_json(rule)?;
    conn.execute(
        "INSERT INTO link_filters (id, name, enabled, position, rule, modified) VALUES (?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, enabled=excluded.enabled, \
         position=excluded.position, rule=excluded.rule, modified=excluded.modified",
        params![
            rule_row_id(&rule.id),
            rule.name,
            i64::from(rule.enabled),
            i64::from(rule.order),
            rule_json,
            util::now_ms(),
        ],
    )?;
    Ok(())
}

/// Lists link filter rules ordered by position.
pub(crate) fn list_link_filters(conn: &Connection) -> Result<Vec<LinkFilterRule>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, enabled, position, rule, modified FROM link_filters ORDER BY position ASC, id ASC",
    )?;
    let rows = stmt.query_map([], read_raw_json_rule)?;
    let mut out = Vec::new();
    for row in rows {
        let raw = row?;
        let mut rule: LinkFilterRule = util::from_json(&raw.rule)?;
        if rule.id.0.is_empty() {
            rule.id = RuleId(raw.id.to_string());
        }
        rule.name = raw.name;
        rule.enabled = raw.enabled != 0;
        rule.order = i32::try_from(raw.position).unwrap_or(0);
        out.push(rule);
    }
    Ok(out)
}

/// Reads one link filter rule.
pub(crate) fn get_link_filter(
    conn: &Connection,
    id: &RuleId,
) -> Result<Option<LinkFilterRule>, StoreError> {
    Ok(list_link_filters(conn)?
        .into_iter()
        .find(|r| r.id.0.as_str() == id.0.as_str()))
}

/// Deletes a link filter rule.
pub(crate) fn delete_link_filter(conn: &Connection, id: &RuleId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM link_filters WHERE id = ?1",
        params![rule_row_id(id)],
    )?;
    Ok(())
}

// ---- crawler_rules ----

/// Upserts a crawler rule at an explicit position.
pub(crate) fn upsert_crawler_rule(
    conn: &Connection,
    rule: &LinkCrawlerRule,
    position: u32,
) -> Result<(), StoreError> {
    let rule_json = util::to_json(rule)?;
    conn.execute(
        "INSERT INTO crawler_rules (id, name, enabled, position, rule, modified) VALUES (?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, enabled=excluded.enabled, \
         position=excluded.position, rule=excluded.rule, modified=excluded.modified",
        params![
            rule_row_id(&rule.id),
            rule.name,
            i64::from(rule.enabled),
            i64::from(position),
            rule_json,
            util::now_ms(),
        ],
    )?;
    Ok(())
}

/// Lists crawler rules ordered by position.
pub(crate) fn list_crawler_rules(conn: &Connection) -> Result<Vec<LinkCrawlerRule>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, enabled, position, rule, modified FROM crawler_rules ORDER BY position ASC, id ASC",
    )?;
    let rows = stmt.query_map([], read_raw_json_rule)?;
    let mut out = Vec::new();
    for row in rows {
        let raw = row?;
        let mut rule: LinkCrawlerRule = util::from_json(&raw.rule)?;
        if rule.id.0.is_empty() {
            rule.id = RuleId(raw.id.to_string());
        }
        rule.name = raw.name;
        rule.enabled = raw.enabled != 0;
        out.push(rule);
    }
    Ok(out)
}

/// Reads one crawler rule.
pub(crate) fn get_crawler_rule(
    conn: &Connection,
    id: &RuleId,
) -> Result<Option<LinkCrawlerRule>, StoreError> {
    Ok(list_crawler_rules(conn)?
        .into_iter()
        .find(|r| r.id.0.as_str() == id.0.as_str()))
}

/// Deletes a crawler rule.
pub(crate) fn delete_crawler_rule(conn: &Connection, id: &RuleId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM crawler_rules WHERE id = ?1",
        params![rule_row_id(id)],
    )?;
    Ok(())
}

// ---- domain_rules ----

struct RawDomainRule {
    id: i64,
    domain_pattern: String,
    account_pattern: Option<String>,
    plugin_pattern: Option<String>,
    filename_pattern: Option<String>,
    enabled: i64,
    max_simultaneous_downloads: i64,
    max_chunks: Option<i64>,
    allow_exceed_global_limit: i64,
    position: i64,
}

fn decode_domain_rule(raw: RawDomainRule) -> DomainRule {
    DomainRule {
        id: RuleId(raw.id.to_string()),
        domain_pattern: raw.domain_pattern,
        account_pattern: raw.account_pattern,
        plugin_pattern: raw.plugin_pattern,
        filename_pattern: raw.filename_pattern,
        enabled: raw.enabled != 0,
        max_simultaneous_downloads: u32::try_from(raw.max_simultaneous_downloads).unwrap_or(0),
        max_chunks: raw.max_chunks.and_then(|v| u32::try_from(v).ok()),
        allow_exceed_global_limit: raw.allow_exceed_global_limit != 0,
        position: u32::try_from(raw.position).unwrap_or(0),
    }
}

/// Upserts a domain rule.
pub(crate) fn upsert_domain_rule(conn: &Connection, rule: &DomainRule) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO domain_rules (id, domain_pattern, account_pattern, plugin_pattern, filename_pattern, \
         enabled, max_simultaneous_downloads, max_chunks, allow_exceed_global_limit, position, modified) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) \
         ON CONFLICT(id) DO UPDATE SET domain_pattern=excluded.domain_pattern, \
         account_pattern=excluded.account_pattern, plugin_pattern=excluded.plugin_pattern, \
         filename_pattern=excluded.filename_pattern, enabled=excluded.enabled, \
         max_simultaneous_downloads=excluded.max_simultaneous_downloads, max_chunks=excluded.max_chunks, \
         allow_exceed_global_limit=excluded.allow_exceed_global_limit, position=excluded.position, \
         modified=excluded.modified",
        params![
            rule_row_id(&rule.id),
            rule.domain_pattern,
            rule.account_pattern,
            rule.plugin_pattern,
            rule.filename_pattern,
            i64::from(rule.enabled),
            i64::from(rule.max_simultaneous_downloads),
            rule.max_chunks.map(i64::from),
            i64::from(rule.allow_exceed_global_limit),
            i64::from(rule.position),
            util::now_ms(),
        ],
    )?;
    Ok(())
}

/// Lists domain rules ordered by position.
pub(crate) fn list_domain_rules(conn: &Connection) -> Result<Vec<DomainRule>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, domain_pattern, account_pattern, plugin_pattern, filename_pattern, enabled, \
         max_simultaneous_downloads, max_chunks, allow_exceed_global_limit, position \
         FROM domain_rules ORDER BY position ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RawDomainRule {
            id: row.get(0)?,
            domain_pattern: row.get(1)?,
            account_pattern: row.get(2)?,
            plugin_pattern: row.get(3)?,
            filename_pattern: row.get(4)?,
            enabled: row.get(5)?,
            max_simultaneous_downloads: row.get(6)?,
            max_chunks: row.get(7)?,
            allow_exceed_global_limit: row.get(8)?,
            position: row.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_domain_rule(row?));
    }
    Ok(out)
}

/// Reads one domain rule.
pub(crate) fn get_domain_rule(
    conn: &Connection,
    id: &RuleId,
) -> Result<Option<DomainRule>, StoreError> {
    Ok(list_domain_rules(conn)?
        .into_iter()
        .find(|r| r.id.0.as_str() == id.0.as_str()))
}

/// Deletes a domain rule.
pub(crate) fn delete_domain_rule(conn: &Connection, id: &RuleId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM domain_rules WHERE id = ?1",
        params![rule_row_id(id)],
    )?;
    Ok(())
}

// ---- hoster_rules ----

struct RawHosterRule {
    id: i64,
    hoster: String,
    enabled: i64,
    groups: String,
    modified: i64,
}

fn decode_hoster_rule(raw: RawHosterRule) -> Result<HosterRule, StoreError> {
    let groups = util::from_json::<Vec<AccountGroup>>(&raw.groups)?;
    Ok(HosterRule {
        id: RuleId(raw.id.to_string()),
        hoster: raw.hoster,
        enabled: raw.enabled != 0,
        groups,
        modified: raw.modified,
    })
}

/// Upserts a hoster rule.
pub(crate) fn upsert_hoster_rule(conn: &Connection, rule: &HosterRule) -> Result<(), StoreError> {
    let groups = util::to_json(&rule.groups)?;
    let modified = if rule.modified != 0 {
        rule.modified
    } else {
        util::now_ms()
    };
    conn.execute(
        "INSERT INTO hoster_rules (id, hoster, enabled, groups, modified) VALUES (?1,?2,?3,?4,?5) \
         ON CONFLICT(id) DO UPDATE SET hoster=excluded.hoster, enabled=excluded.enabled, \
         groups=excluded.groups, modified=excluded.modified",
        params![
            rule_row_id(&rule.id),
            rule.hoster,
            i64::from(rule.enabled),
            groups,
            modified,
        ],
    )?;
    Ok(())
}

/// Lists hoster rules ordered by hoster.
pub(crate) fn list_hoster_rules(conn: &Connection) -> Result<Vec<HosterRule>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, hoster, enabled, groups, modified FROM hoster_rules ORDER BY hoster ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RawHosterRule {
            id: row.get(0)?,
            hoster: row.get(1)?,
            enabled: row.get(2)?,
            groups: row.get(3)?,
            modified: row.get(4)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_hoster_rule(row?)?);
    }
    Ok(out)
}

/// Reads one hoster rule.
pub(crate) fn get_hoster_rule(
    conn: &Connection,
    id: &RuleId,
) -> Result<Option<HosterRule>, StoreError> {
    Ok(list_hoster_rules(conn)?
        .into_iter()
        .find(|r| r.id.0.as_str() == id.0.as_str()))
}

/// Deletes a hoster rule.
pub(crate) fn delete_hoster_rule(conn: &Connection, id: &RuleId) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM hoster_rules WHERE id = ?1",
        params![rule_row_id(id)],
    )?;
    Ok(())
}
