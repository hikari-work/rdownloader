//! `search_history` repository.

use rusqlite::{params, Connection};

use crate::error::StoreError;

/// Records a search query, bumping hits and last-used timestamp.
pub(crate) fn record(
    conn: &Connection,
    scope: &str,
    query: &str,
    now_ms: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO search_history (scope, query, last_used, hits) VALUES (?1, ?2, ?3, 1) \
         ON CONFLICT(scope, query) DO UPDATE SET last_used=excluded.last_used, hits=hits + 1",
        params![scope, query, now_ms],
    )?;
    Ok(())
}

/// Lists recent queries in a scope, newest first.
pub(crate) fn list(
    conn: &Connection,
    scope: &str,
    limit: usize,
) -> Result<Vec<String>, StoreError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "SELECT query FROM search_history WHERE scope = ?1 \
         ORDER BY last_used DESC, id DESC LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![scope, limit], |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
