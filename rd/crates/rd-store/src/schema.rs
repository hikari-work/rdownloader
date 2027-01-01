//! SQLite schema migrations (`PRAGMA user_version`).

/// Ordered migration SQL. Index `i` upgrades `user_version` from `i` to `i + 1`.
pub const MIGRATIONS: &[&str] = &[include_str!("migrations/0001_init.sql")];

/// Current schema version supported by this build.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;
