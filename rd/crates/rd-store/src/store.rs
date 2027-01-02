//! Store handle: connection lifecycle, pragmas, migrations, corruption
//! recovery, snapshots, and typed repository entry points.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rd_config::AppPaths;
use rd_core::{
    AccountId, CrawledLink, CrawledPackage, DomainRule, DownloadLink, DownloadPackage, HosterRule,
    IdGen, LinkCrawlerRule, LinkFilterRule, LinkId, LinkStatus, PackageId, PackagizerRule, RuleId,
    SystemClock, TimeIdGen,
};
use rd_security::KeyStore;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde_json::Value;

use crate::error::StoreError;
use crate::repos::accounts::{self, AccountRecord};
use crate::repos::captcha_stats::{self, CaptchaOutcome, CaptchaStat};
use crate::repos::crawled;
use crate::repos::downloads;
use crate::repos::links::{self, DownloadHistoryRow, LinkRecord};
use crate::repos::rules;
use crate::repos::search_history;
use crate::repos::settings;
use crate::repos::util::now_ms;
use crate::schema::{MIGRATIONS, SCHEMA_VERSION};

const PRAGMAS: &str = "PRAGMA foreign_keys=ON; \
    PRAGMA synchronous=NORMAL; \
    PRAGMA busy_timeout=5000; \
    PRAGMA temp_store=MEMORY; \
    PRAGMA wal_autocheckpoint=1000;";

/// Report produced when a corrupt database was moved aside at open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Corrupt files moved to `state.db.corrupt-<ts>*`.
    pub corrupt_files: Vec<PathBuf>,
    /// Backup snapshot restored, when one was readable.
    pub restored_from: Option<PathBuf>,
    /// True when no readable backup existed and a fresh schema was created.
    pub data_loss: bool,
}

/// State store handle. All methods take `&self` and serialize through an
/// internal connection mutex.
pub struct Store {
    paths: AppPaths,
    conn: Mutex<Connection>,
    key: Arc<KeyStore>,
    ids: Arc<dyn IdGen>,
    recovery: Option<RecoveryReport>,
}

enum PrepareError {
    Corrupt(String),
    Unsupported(i64),
    Fatal(StoreError),
}

impl Store {
    /// Opens `<home>/state.db`, creating directories and schema as needed.
    ///
    /// Secrets written by this handle are sealed with an ephemeral key; use
    /// [`Store::open_with_key`] when a persistent key is available.
    pub fn open(paths: &AppPaths) -> Result<Self, StoreError> {
        let key = KeyStore::generate_ephemeral()?;
        Self::open_inner(paths, Arc::new(key))
    }

    /// Opens the store with a persistent key store for sealing secrets.
    pub fn open_with_key(paths: &AppPaths, key: KeyStore) -> Result<Self, StoreError> {
        Self::open_inner(paths, Arc::new(key))
    }

    fn open_inner(paths: &AppPaths, key: Arc<KeyStore>) -> Result<Self, StoreError> {
        paths.ensure_dirs()?;
        let db_path = paths.state_db();
        let mut recovery: Option<RecoveryReport> = None;
        let conn = if db_path.exists() {
            let len = fs::metadata(&db_path)?.len();
            if len == 0 {
                let rep = recover_corrupt(paths, &db_path)?;
                recovery = Some(rep);
                finish_recovered(paths, &db_path, &mut recovery)?
            } else {
                match prepare_existing(paths, &db_path) {
                    Ok(conn) => conn,
                    Err(PrepareError::Unsupported(found)) => {
                        return Err(StoreError::UnsupportedSchema {
                            found,
                            supported: SCHEMA_VERSION,
                        });
                    }
                    Err(PrepareError::Corrupt(reason)) => {
                        tracing::error!(path = %db_path.display(), reason = %reason, "state database corrupt");
                        let rep = recover_corrupt(paths, &db_path)?;
                        recovery = Some(rep);
                        finish_recovered(paths, &db_path, &mut recovery)?
                    }
                    Err(PrepareError::Fatal(err)) => return Err(err),
                }
            }
        } else {
            open_fresh(&db_path)?
        };
        tighten_mode(&db_path)?;
        settings::set(&conn, "clean_shutdown", &Value::from(0))?;
        let high_water = high_water_id(&conn)?;
        let clock: Arc<dyn rd_core::Clock> = Arc::new(SystemClock);
        let ids: Arc<dyn IdGen> = Arc::new(TimeIdGen::new(clock, high_water));
        Ok(Self {
            paths: paths.clone(),
            conn: Mutex::new(conn),
            key,
            ids,
            recovery,
        })
    }

    /// Resolved application paths.
    #[must_use]
    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    /// Recovery report when the database had to be recovered at open.
    #[must_use]
    pub fn recovery_report(&self) -> Option<&RecoveryReport> {
        self.recovery.as_ref()
    }

    pub(crate) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("store connection lock poisoned")
    }

    /// Shared key store used to seal and open secrets.
    #[must_use]
    pub fn key_store(&self) -> Arc<KeyStore> {
        Arc::clone(&self.key)
    }

    pub(crate) fn id_gen(&self) -> &dyn IdGen {
        self.ids.as_ref()
    }

    /// Seals `plaintext` into an `rdsec1:` envelope bound to `aad`.
    pub fn seal_secret(&self, plaintext: &str, aad: &[u8]) -> Result<String, StoreError> {
        Ok(self.key.seal(plaintext.as_bytes(), aad)?)
    }

    /// Marks a clean shutdown in the store settings.
    pub fn clean_shutdown(&self) -> Result<(), StoreError> {
        self.set_setting("clean_shutdown", &Value::from(1))
    }

    /// Writes a snapshot to `backups/state-<ts>.db` with default retention.
    pub fn snapshot(&self) -> Result<PathBuf, StoreError> {
        self.snapshot_backup(5)
    }

    /// Writes a snapshot and prunes older `state-*` snapshots to `keep_old_lists`
    /// (at least one snapshot is always retained).
    pub fn snapshot_backup(&self, keep_old_lists: usize) -> Result<PathBuf, StoreError> {
        let backups = self.paths.backups_dir();
        fs::create_dir_all(&backups)?;
        let existing_max = list_state_backups(&self.paths)
            .iter()
            .filter_map(|path| backup_timestamp(path))
            .max()
            .unwrap_or(0);
        let mut ts = now_ms().max(0);
        if ts <= existing_max {
            ts = existing_max + 1;
        }
        let target = backups.join(format!("state-{ts}.db"));
        {
            let conn = self.lock_conn();
            vacuum_into(&conn, &target)?;
        }
        tighten_mode(&target)?;
        let keep = keep_old_lists.max(1);
        for old in list_state_backups(&self.paths).into_iter().skip(keep) {
            if old != target {
                if let Err(err) = fs::remove_file(&old) {
                    tracing::warn!(path = %old.display(), error = %err, "failed to prune snapshot");
                }
            }
        }
        Ok(target)
    }

    // settings

    /// Reads a JSON setting.
    pub fn get_setting(&self, key: &str) -> Result<Option<Value>, StoreError> {
        let conn = self.lock_conn();
        settings::get(&conn, key)
    }

    /// Writes a JSON setting.
    pub fn set_setting(&self, key: &str, value: &Value) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        settings::set(&conn, key, value)
    }

    /// Deletes a setting key.
    pub fn delete_setting(&self, key: &str) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        settings::delete(&conn, key)
    }

    // downloads

    /// Inserts or updates a download package.
    pub fn upsert_package(&self, pkg: &DownloadPackage) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        downloads::upsert(&conn, pkg)
    }

    /// Deletes a package; child links cascade.
    pub fn delete_package(&self, id: PackageId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        downloads::delete(&conn, id)
    }

    /// Lists download packages ordered by `position`.
    pub fn list_packages(&self) -> Result<Vec<DownloadPackage>, StoreError> {
        let conn = self.lock_conn();
        downloads::list(&conn)
    }

    /// Rewrites package positions in the given order.
    pub fn reorder_packages(&self, ordered: &[PackageId]) -> Result<(), StoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        downloads::reorder(&tx, ordered)?;
        tx.commit()?;
        Ok(())
    }

    // links

    /// Inserts or updates a download link (new rows append to package order;
    /// updates preserve position and stored resume ranges).
    pub fn upsert_link(&self, link: &DownloadLink) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        links::upsert(&conn, &self.key, link)
    }

    /// Inserts or updates a full link record including position and ranges.
    pub fn upsert_link_record(&self, record: &LinkRecord) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        links::upsert_record(&conn, &self.key, record)
    }

    /// Reads a link by id.
    pub fn get_link(&self, id: LinkId) -> Result<Option<DownloadLink>, StoreError> {
        let conn = self.lock_conn();
        links::get(&conn, &self.key, id)
    }

    /// Reads a link record with resume ranges and position.
    pub fn get_link_record(&self, id: LinkId) -> Result<Option<LinkRecord>, StoreError> {
        let conn = self.lock_conn();
        links::get_record(&conn, &self.key, id)
    }

    /// Reads stored resume ranges for a link.
    pub fn get_link_resume_ranges(
        &self,
        id: LinkId,
    ) -> Result<Option<Vec<(u64, u64)>>, StoreError> {
        let conn = self.lock_conn();
        links::get_ranges(&conn, id)
    }

    /// Lists links of a package ordered by `position`.
    pub fn list_links_by_package(
        &self,
        package_id: PackageId,
    ) -> Result<Vec<DownloadLink>, StoreError> {
        let conn = self.lock_conn();
        let records = links::list_by_package(&conn, &self.key, package_id)?;
        Ok(records.into_iter().map(|r| r.link).collect())
    }

    /// Lists all links ordered by package then position.
    pub fn list_all_links(&self) -> Result<Vec<DownloadLink>, StoreError> {
        let conn = self.lock_conn();
        let records = links::list_all(&conn, &self.key)?;
        Ok(records.into_iter().map(|r| r.link).collect())
    }

    /// Deletes a link row.
    pub fn delete_link(&self, id: LinkId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        links::delete(&conn, id)
    }

    /// Updates progress fields and resume ranges for a link.
    pub fn update_link_progress(
        &self,
        id: LinkId,
        bytes_loaded: i64,
        status: LinkStatus,
        resume_ranges: Option<&[(u64, u64)]>,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        links::update_progress(&conn, id, bytes_loaded, status, resume_ranges)
    }

    /// Rewrites link positions in one package.
    pub fn reorder_links(
        &self,
        package_id: PackageId,
        ordered: &[LinkId],
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        links::reorder(&tx, package_id, ordered)?;
        tx.commit()?;
        Ok(())
    }

    /// Inserts a completed-download history row.
    pub fn insert_download_history(&self, row: &DownloadHistoryRow) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        links::insert_history(&conn, row)
    }

    /// Lists recent download history rows.
    pub fn list_download_history(
        &self,
        limit: usize,
    ) -> Result<Vec<DownloadHistoryRow>, StoreError> {
        let conn = self.lock_conn();
        links::list_history(&conn, limit)
    }

    // crawled

    /// Inserts or updates a crawled package.
    pub fn upsert_crawled_package(&self, pkg: &CrawledPackage) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        crawled::upsert_package(&conn, pkg)
    }

    /// Deletes a crawled package; child links cascade.
    pub fn delete_crawled_package(&self, id: PackageId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        crawled::delete_package(&conn, id)
    }

    /// Lists crawled packages ordered by `position`.
    pub fn list_crawled_packages(&self) -> Result<Vec<CrawledPackage>, StoreError> {
        let conn = self.lock_conn();
        crawled::list_packages(&conn)
    }

    /// Inserts or updates a crawled link.
    pub fn upsert_crawled_link(&self, link: &CrawledLink) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        crawled::upsert_link(&conn, link)
    }

    /// Deletes a crawled link.
    pub fn delete_crawled_link(&self, id: LinkId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        crawled::delete_link(&conn, id)
    }

    /// Lists crawled links of one package ordered by `position`.
    pub fn list_crawled_links_by_package(
        &self,
        package_id: PackageId,
    ) -> Result<Vec<CrawledLink>, StoreError> {
        let conn = self.lock_conn();
        crawled::list_links_by_package(&conn, package_id)
    }

    /// Lists all crawled links ordered by package then position.
    pub fn list_crawled_links(&self) -> Result<Vec<CrawledLink>, StoreError> {
        let conn = self.lock_conn();
        crawled::list_links(&conn)
    }

    // accounts

    /// Inserts or updates an account, sealing secrets.
    pub fn upsert_account(&self, record: &AccountRecord) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        accounts::upsert(&conn, &self.key, record)
    }

    /// Reads an account by id.
    pub fn get_account(&self, id: AccountId) -> Result<Option<AccountRecord>, StoreError> {
        let conn = self.lock_conn();
        accounts::get(&conn, &self.key, id)
    }

    /// Finds an account by `(hoster, username)`.
    pub fn get_account_by_login(
        &self,
        hoster: &str,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError> {
        let conn = self.lock_conn();
        accounts::find_by_login(&conn, &self.key, hoster, username)
    }

    /// Lists accounts.
    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        let conn = self.lock_conn();
        accounts::list(&conn, &self.key)
    }

    /// Deletes an account.
    pub fn delete_account(&self, id: AccountId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        accounts::delete(&conn, id)
    }

    // rules

    /// Upserts a packagizer rule.
    pub fn upsert_packagizer_rule(&self, rule: &PackagizerRule) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::upsert_packagizer(&conn, rule)
    }

    /// Reads a packagizer rule.
    pub fn get_packagizer_rule(&self, id: &RuleId) -> Result<Option<PackagizerRule>, StoreError> {
        let conn = self.lock_conn();
        rules::get_packagizer(&conn, id)
    }

    /// Lists packagizer rules.
    pub fn list_packagizer_rules(&self) -> Result<Vec<PackagizerRule>, StoreError> {
        let conn = self.lock_conn();
        rules::list_packagizer(&conn)
    }

    /// Deletes a packagizer rule.
    pub fn delete_packagizer_rule(&self, id: &RuleId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::delete_packagizer(&conn, id)
    }

    /// Upserts a link filter rule.
    pub fn upsert_link_filter_rule(&self, rule: &LinkFilterRule) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::upsert_link_filter(&conn, rule)
    }

    /// Reads a link filter rule.
    pub fn get_link_filter_rule(&self, id: &RuleId) -> Result<Option<LinkFilterRule>, StoreError> {
        let conn = self.lock_conn();
        rules::get_link_filter(&conn, id)
    }

    /// Lists link filter rules.
    pub fn list_link_filter_rules(&self) -> Result<Vec<LinkFilterRule>, StoreError> {
        let conn = self.lock_conn();
        rules::list_link_filters(&conn)
    }

    /// Deletes a link filter rule.
    pub fn delete_link_filter_rule(&self, id: &RuleId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::delete_link_filter(&conn, id)
    }

    /// Upserts a crawler rule at an explicit position.
    pub fn upsert_crawler_rule(
        &self,
        rule: &LinkCrawlerRule,
        position: u32,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::upsert_crawler_rule(&conn, rule, position)
    }

    /// Reads a crawler rule.
    pub fn get_crawler_rule(&self, id: &RuleId) -> Result<Option<LinkCrawlerRule>, StoreError> {
        let conn = self.lock_conn();
        rules::get_crawler_rule(&conn, id)
    }

    /// Lists crawler rules.
    pub fn list_crawler_rules(&self) -> Result<Vec<LinkCrawlerRule>, StoreError> {
        let conn = self.lock_conn();
        rules::list_crawler_rules(&conn)
    }

    /// Deletes a crawler rule.
    pub fn delete_crawler_rule(&self, id: &RuleId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::delete_crawler_rule(&conn, id)
    }

    /// Upserts a domain rule.
    pub fn upsert_domain_rule(&self, rule: &DomainRule) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::upsert_domain_rule(&conn, rule)
    }

    /// Reads a domain rule.
    pub fn get_domain_rule(&self, id: &RuleId) -> Result<Option<DomainRule>, StoreError> {
        let conn = self.lock_conn();
        rules::get_domain_rule(&conn, id)
    }

    /// Lists domain rules.
    pub fn list_domain_rules(&self) -> Result<Vec<DomainRule>, StoreError> {
        let conn = self.lock_conn();
        rules::list_domain_rules(&conn)
    }

    /// Deletes a domain rule.
    pub fn delete_domain_rule(&self, id: &RuleId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::delete_domain_rule(&conn, id)
    }

    /// Upserts a hoster rule.
    pub fn upsert_hoster_rule(&self, rule: &HosterRule) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::upsert_hoster_rule(&conn, rule)
    }

    /// Reads a hoster rule.
    pub fn get_hoster_rule(&self, id: &RuleId) -> Result<Option<HosterRule>, StoreError> {
        let conn = self.lock_conn();
        rules::get_hoster_rule(&conn, id)
    }

    /// Lists hoster rules.
    pub fn list_hoster_rules(&self) -> Result<Vec<HosterRule>, StoreError> {
        let conn = self.lock_conn();
        rules::list_hoster_rules(&conn)
    }

    /// Deletes a hoster rule.
    pub fn delete_hoster_rule(&self, id: &RuleId) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        rules::delete_hoster_rule(&conn, id)
    }

    // captcha stats

    /// Records one captcha solver attempt outcome.
    pub fn record_captcha_attempt(
        &self,
        hoster: &str,
        solver: &str,
        outcome: CaptchaOutcome,
        duration_ms: i64,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        captcha_stats::record_attempt(&conn, hoster, solver, outcome, duration_ms, at_ms)
    }

    /// Adds raw counters to a captcha stats row.
    #[allow(clippy::too_many_arguments)]
    pub fn increment_captcha_stats(
        &self,
        hoster: &str,
        solver: &str,
        solved: i64,
        failed: i64,
        timed_out: i64,
        total_ms: i64,
        last_attempt: Option<i64>,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        captcha_stats::increment(
            &conn,
            hoster,
            solver,
            solved,
            failed,
            timed_out,
            total_ms,
            last_attempt,
        )
    }

    /// Lists captcha statistics.
    pub fn list_captcha_stats(&self) -> Result<Vec<CaptchaStat>, StoreError> {
        let conn = self.lock_conn();
        captcha_stats::list(&conn)
    }

    // search history

    /// Records a search query for a scope at the current time.
    pub fn record_search(&self, scope: &str, query: &str) -> Result<(), StoreError> {
        self.record_search_at(scope, query, now_ms())
    }

    /// Records a search query for a scope with an explicit timestamp.
    pub fn record_search_at(
        &self,
        scope: &str,
        query: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        search_history::record(&conn, scope, query, now_ms)
    }

    /// Lists recent queries in a scope, newest first.
    pub fn list_search_history(
        &self,
        scope: &str,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let conn = self.lock_conn();
        search_history::list(&conn, scope, limit)
    }
}

fn apply_pragmas(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(PRAGMAS)?;
    let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    Ok(())
}

fn quick_check(conn: &Connection) -> Result<bool, rusqlite::Error> {
    let result: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    Ok(result == "ok")
}

fn map_sqlite_error(err: rusqlite::Error) -> PrepareError {
    match &err {
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(
                inner.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ) =>
        {
            PrepareError::Corrupt(err.to_string())
        }
        _ => PrepareError::Fatal(StoreError::Sqlite(err)),
    }
}

fn read_user_version(conn: &Connection) -> Result<i64, rusqlite::Error> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
}

fn read_clean_shutdown(conn: &Connection) -> bool {
    match settings::get(conn, "clean_shutdown") {
        Ok(Some(Value::Bool(flag))) => flag,
        Ok(Some(Value::Number(num))) => num.as_i64() == Some(1),
        _ => false,
    }
}

fn migrate(conn: &mut Connection, from: i64, to: i64) -> Result<(), StoreError> {
    for step in from..to {
        let sql = MIGRATIONS[step as usize];
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.execute_batch(&format!("PRAGMA user_version = {};", step + 1))?;
        tx.commit()?;
    }
    Ok(())
}

fn prepare_existing(paths: &AppPaths, db_path: &Path) -> Result<Connection, PrepareError> {
    let mut conn = Connection::open(db_path).map_err(map_sqlite_error)?;
    apply_pragmas(&conn).map_err(map_sqlite_error)?;
    let version = read_user_version(&conn).map_err(map_sqlite_error)?;
    if version > SCHEMA_VERSION {
        return Err(PrepareError::Unsupported(version));
    }
    let clean = if version >= 1 {
        read_clean_shutdown(&conn)
    } else {
        false
    };
    if !clean {
        match quick_check(&conn) {
            Ok(true) => {}
            Ok(false) => return Err(PrepareError::Corrupt("quick_check failed".to_owned())),
            Err(err) => return Err(map_sqlite_error(err)),
        }
    }
    if version < SCHEMA_VERSION {
        if version > 0 {
            pre_migrate_backup(paths, &conn, version).map_err(PrepareError::Fatal)?;
        }
        migrate(&mut conn, version.max(0), SCHEMA_VERSION).map_err(PrepareError::Fatal)?;
    }
    Ok(conn)
}

fn open_fresh(db_path: &Path) -> Result<Connection, StoreError> {
    let mut conn = Connection::open(db_path)?;
    apply_pragmas(&conn)?;
    migrate(&mut conn, 0, SCHEMA_VERSION)?;
    Ok(conn)
}

fn finish_recovered(
    paths: &AppPaths,
    db_path: &Path,
    recovery: &mut Option<RecoveryReport>,
) -> Result<Connection, StoreError> {
    if db_path.exists() {
        match prepare_existing(paths, db_path) {
            Ok(conn) => return Ok(conn),
            Err(_) => {
                let _ = fs::remove_file(db_path);
                remove_sidecars(paths);
                if let Some(report) = recovery.as_mut() {
                    report.data_loss = true;
                    report.restored_from = None;
                }
            }
        }
    } else if let Some(report) = recovery.as_mut() {
        report.data_loss = true;
    }
    open_fresh(db_path)
}

fn remove_sidecars(paths: &AppPaths) {
    let _ = fs::remove_file(paths.home().join("state.db-wal"));
    let _ = fs::remove_file(paths.home().join("state.db-shm"));
}

fn recover_corrupt(paths: &AppPaths, db_path: &Path) -> Result<RecoveryReport, StoreError> {
    let home = paths.home();
    let mut ts = now_ms().max(0);
    while home.join(format!("state.db.corrupt-{ts}")).exists() {
        ts += 1;
    }
    let corrupt_main = home.join(format!("state.db.corrupt-{ts}"));
    let mut moved = Vec::new();
    if db_path.exists() {
        fs::rename(db_path, &corrupt_main)?;
        moved.push(corrupt_main);
    }
    for suffix in ["-wal", "-shm"] {
        let side = home.join(format!("state.db{suffix}"));
        if side.exists() {
            let dest = home.join(format!("state.db.corrupt-{ts}{suffix}"));
            if fs::rename(&side, &dest).is_ok() {
                moved.push(dest);
            }
        }
    }
    let mut report = RecoveryReport {
        corrupt_files: moved,
        restored_from: None,
        data_loss: false,
    };
    for backup in list_state_backups(paths) {
        if backup_readable(&backup) {
            fs::copy(&backup, db_path)?;
            tighten_mode(db_path)?;
            remove_sidecars(paths);
            report.restored_from = Some(backup);
            return Ok(report);
        }
    }
    report.data_loss = true;
    Ok(report)
}

fn backup_readable(path: &Path) -> bool {
    let Ok(conn) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return false;
    };
    let Ok(version) = read_user_version(&conn) else {
        return false;
    };
    if version > SCHEMA_VERSION {
        return false;
    }
    matches!(quick_check(&conn), Ok(true))
}

fn pre_migrate_backup(
    paths: &AppPaths,
    conn: &Connection,
    old_version: i64,
) -> Result<PathBuf, StoreError> {
    let dir = paths.backups_dir();
    fs::create_dir_all(&dir)?;
    let mut ts = now_ms().max(0);
    let mut target = dir.join(format!("pre-migrate-v{old_version}-{ts}.db"));
    while target.exists() {
        ts += 1;
        target = dir.join(format!("pre-migrate-v{old_version}-{ts}.db"));
    }
    vacuum_into(conn, &target)?;
    tighten_mode(&target)?;
    Ok(target)
}

fn vacuum_into(conn: &Connection, target: &Path) -> Result<(), StoreError> {
    let path_text = target.to_string_lossy().into_owned();
    conn.execute("VACUUM INTO ?1", params![path_text])?;
    Ok(())
}

fn high_water_id(conn: &Connection) -> Result<u64, StoreError> {
    let max_id: i64 = conn.query_row(
        "SELECT COALESCE(MAX(id), 0) FROM (\
         SELECT id FROM download_packages UNION ALL \
         SELECT id FROM download_links UNION ALL \
         SELECT id FROM crawled_packages UNION ALL \
         SELECT id FROM crawled_links UNION ALL \
         SELECT id FROM accounts)",
        [],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(max_id).unwrap_or(0))
}

fn backup_timestamp(path: &Path) -> Option<i64> {
    let name = path.file_name()?.to_str()?;
    let middle = name.strip_prefix("state-")?.strip_suffix(".db")?;
    middle.parse::<i64>().ok()
}

fn list_state_backups(paths: &AppPaths) -> Vec<PathBuf> {
    let dir = paths.backups_dir();
    let Ok(read) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut items: Vec<(i64, String, PathBuf)> = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("state-") || !name.ends_with(".db") {
            continue;
        }
        let ts = backup_timestamp(&path).unwrap_or(0);
        items.push((ts, name.to_owned(), path));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    items.into_iter().map(|(_, _, path)| path).collect()
}

fn tighten_mode(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
