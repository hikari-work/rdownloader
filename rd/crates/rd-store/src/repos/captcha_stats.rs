//! `captcha_stats` repository.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;

/// Attempt outcome classified into one counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaOutcome {
    /// Challenge answered successfully.
    Solved,
    /// Solver answered incorrectly.
    Failed,
    /// Challenge timed out.
    TimedOut,
}

/// One `(hoster, solver)` statistics row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptchaStat {
    /// Hoster name.
    pub hoster: String,
    /// Solver id.
    pub solver: String,
    /// Solved count.
    pub solved: i64,
    /// Failed count.
    pub failed: i64,
    /// Timed-out count.
    pub timed_out: i64,
    /// Cumulative solve duration in milliseconds.
    pub total_ms: i64,
    /// Last attempt timestamp in Unix ms.
    pub last_attempt: Option<i64>,
}

/// Adds counters to a `(hoster, solver)` row, creating it when absent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn increment(
    conn: &Connection,
    hoster: &str,
    solver: &str,
    solved: i64,
    failed: i64,
    timed_out: i64,
    total_ms: i64,
    last_attempt: Option<i64>,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO captcha_stats (hoster, solver, solved, failed, timed_out, total_ms, last_attempt) \
         VALUES (?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(hoster, solver) DO UPDATE SET solved=solved + excluded.solved, \
         failed=failed + excluded.failed, timed_out=timed_out + excluded.timed_out, \
         total_ms=total_ms + excluded.total_ms, \
         last_attempt=COALESCE(excluded.last_attempt, last_attempt)",
        params![
            hoster,
            solver,
            solved,
            failed,
            timed_out,
            total_ms,
            last_attempt,
        ],
    )?;
    Ok(())
}

/// Records one attempt outcome.
pub(crate) fn record_attempt(
    conn: &Connection,
    hoster: &str,
    solver: &str,
    outcome: CaptchaOutcome,
    duration_ms: i64,
    at_ms: i64,
) -> Result<(), StoreError> {
    let (solved, failed, timed_out) = match outcome {
        CaptchaOutcome::Solved => (1, 0, 0),
        CaptchaOutcome::Failed => (0, 1, 0),
        CaptchaOutcome::TimedOut => (0, 0, 1),
    };
    increment(
        conn,
        hoster,
        solver,
        solved,
        failed,
        timed_out,
        duration_ms.max(0),
        Some(at_ms),
    )
}

/// Lists all captcha statistics ordered by hoster and solver.
pub(crate) fn list(conn: &Connection) -> Result<Vec<CaptchaStat>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT hoster, solver, solved, failed, timed_out, total_ms, last_attempt \
         FROM captcha_stats ORDER BY hoster ASC, solver ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(CaptchaStat {
            hoster: row.get(0)?,
            solver: row.get(1)?,
            solved: row.get(2)?,
            failed: row.get(3)?,
            timed_out: row.get(4)?,
            total_ms: row.get(5)?,
            last_attempt: row.get(6)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
