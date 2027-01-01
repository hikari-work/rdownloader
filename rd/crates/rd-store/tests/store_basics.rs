use rd_config::AppPaths;
use rd_core::testkit::TempHome;
use rd_core::{
    CrawledPackage, CrawledPackageKind, DownloadLink, DownloadPackage, PackageId, PluginId,
};
use rd_store::{atomic_write, atomic_write_default, schema, Store, StoreError};
use serde_json::json;

fn paths(home: &TempHome) -> AppPaths {
    AppPaths::from_home(home.root())
}

fn open(home: &TempHome) -> Store {
    Store::open(&paths(home)).expect("open store")
}

fn sample_link(package_id: PackageId, id: u64) -> DownloadLink {
    let mut link = DownloadLink::new(
        rd_core::LinkId(id),
        package_id,
        "https://example.com/file.bin",
        PluginId::hoster("example.com"),
        1000,
    );
    link.name = "file.bin".to_owned();
    link
}

#[test]
fn empty_store_migrates_and_reopen_preserves_data() {
    let home = TempHome::new().expect("home");
    {
        let store = open(&home);
        assert_eq!(store.get_setting("clean_shutdown").unwrap(), Some(json!(0)));
        let pkg = DownloadPackage::new(PackageId(10), "Pkg", "/downloads", 0, 100);
        store.upsert_package(&pkg).unwrap();
        let link = sample_link(PackageId(10), 20);
        store.upsert_link(&link).unwrap();
        store
            .set_setting("ui.custom", &json!({"width": 300}))
            .unwrap();
        store.clean_shutdown().unwrap();
    }
    let db = home.state_db();
    assert!(db.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, schema::SCHEMA_VERSION);
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal.to_ascii_lowercase(), "wal");
    let table_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(table_count, 16);
    drop(conn);

    let store = open(&home);
    assert!(store.recovery_report().is_none());
    let packages = store.list_packages().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "Pkg");
    let links = store.list_links_by_package(PackageId(10)).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].id, rd_core::LinkId(20));
    assert_eq!(
        store.get_setting("ui.custom").unwrap(),
        Some(json!({"width": 300}))
    );
    // Reopen set the dirty marker again.
    assert_eq!(store.get_setting("clean_shutdown").unwrap(), Some(json!(0)));
}

#[test]
fn unknown_settings_roundtrip_and_delete() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let value = json!({"nested": [1, true, "text", null], "n": -3});
    store.set_setting("custom.unknown.key", &value).unwrap();
    assert_eq!(
        store.get_setting("custom.unknown.key").unwrap(),
        Some(value)
    );
    store.delete_setting("custom.unknown.key").unwrap();
    assert_eq!(store.get_setting("custom.unknown.key").unwrap(), None);
    store.delete_setting("never.existed").unwrap();
}

#[test]
fn corrupt_db_restores_newest_readable_backup() {
    let home = TempHome::new().expect("home");
    let backup = {
        let store = open(&home);
        let pkg = DownloadPackage::new(PackageId(1), "Recovered", "/tmp", 0, 10);
        store.upsert_package(&pkg).unwrap();
        let link = sample_link(PackageId(1), 2);
        store.upsert_link(&link).unwrap();
        let backup = store.snapshot().unwrap();
        assert!(backup.exists());
        assert!(backup
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("state-"));
        backup
    };
    // Store dropped; clobber the database with garbage.
    std::fs::write(
        home.state_db(),
        b"this is definitely not a sqlite database file",
    )
    .unwrap();

    let store = open(&home);
    let report = store.recovery_report().expect("recovery report");
    assert!(!report.data_loss);
    assert_eq!(report.restored_from.as_deref(), Some(backup.as_path()));
    assert_eq!(report.corrupt_files.len(), 1);
    assert!(report.corrupt_files[0].exists());
    assert!(report.corrupt_files[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("state.db.corrupt-"));
    let packages = store.list_packages().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "Recovered");
    assert_eq!(store.list_links_by_package(PackageId(1)).unwrap().len(), 1);
}

#[test]
fn corrupt_db_without_backups_starts_fresh_with_data_loss_report() {
    let home = TempHome::new().expect("home");
    {
        let store = open(&home);
        let pkg = DownloadPackage::new(PackageId(1), "Lost", "/tmp", 0, 10);
        store.upsert_package(&pkg).unwrap();
    }
    std::fs::write(home.state_db(), b"garbage database bytes").unwrap();
    let store = open(&home);
    let report = store.recovery_report().expect("recovery report");
    assert!(report.data_loss);
    assert!(report.restored_from.is_none());
    assert!(report.corrupt_files.iter().all(|p| p.exists()));
    assert!(store.list_packages().unwrap().is_empty());
    // Fresh schema is usable.
    store
        .upsert_package(&DownloadPackage::new(PackageId(9), "New", "/tmp", 0, 20))
        .unwrap();
    assert_eq!(store.list_packages().unwrap().len(), 1);
}

#[test]
fn newer_schema_version_refuses_to_open() {
    let home = TempHome::new().expect("home");
    {
        let _store = open(&home);
    }
    {
        let conn = rusqlite::Connection::open(home.state_db()).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    let err = Store::open(&paths(&home)).err().expect("must refuse");
    assert!(matches!(
        err,
        StoreError::UnsupportedSchema {
            found: 99,
            supported: 1
        }
    ));
    // The newer file was not quarantined.
    let conn = rusqlite::Connection::open(home.state_db()).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 99);
}

#[test]
fn snapshot_retention_keeps_newest() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let first = store.snapshot_backup(2).unwrap();
    let second = store.snapshot_backup(2).unwrap();
    let third = store.snapshot_backup(2).unwrap();
    assert_ne!(first, second);
    assert_ne!(second, third);
    assert_ne!(first, third);
    let mut files: Vec<_> = std::fs::read_dir(home.path("backups"))
        .unwrap()
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("state-") && name.ends_with(".db")
        })
        .map(|e| e.path())
        .collect();
    files.sort();
    assert_eq!(files.len(), 2);
    assert!(!files.contains(&first));
    assert!(files.contains(&second));
    assert!(files.contains(&third));
    // A single retained snapshot survives even with keep 0.
    let only = store.snapshot_backup(0).unwrap();
    let count = std::fs::read_dir(home.path("backups"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("state-"))
        .count();
    assert_eq!(count, 1);
    assert!(only.exists());
}

#[test]
fn atomic_write_replaces_and_clears_tmp() {
    let home = TempHome::new().expect("home");
    let path = home.path("tmp/out.bin");
    atomic_write(&path, b"first version").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"first version");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    atomic_write(&path, b"short").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"short");
    let dir = path.parent().unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());
    let other = home.path("tmp/plain.txt");
    atomic_write_default(&other, b"default mode").unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"default mode");
}

#[test]
fn pragmas_and_foreign_key_cascade_work() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let pkg = DownloadPackage::new(PackageId(1), "Cascade", "/tmp", 0, 1);
    store.upsert_package(&pkg).unwrap();
    store.upsert_link(&sample_link(PackageId(1), 2)).unwrap();
    store.delete_package(PackageId(1)).unwrap();
    assert!(store.get_link(rd_core::LinkId(2)).unwrap().is_none());
    // Crawled cascade as well.
    let cpkg = CrawledPackage::new(PackageId(5), "Crawl", CrawledPackageKind::Normal, 0, 1);
    store.upsert_crawled_package(&cpkg).unwrap();
    let mut clink = rd_core::CrawledLink::new(
        rd_core::LinkId(6),
        "https://example.com/x",
        PluginId::decrypter("x"),
        1,
    );
    clink.package_id = Some(PackageId(5));
    store.upsert_crawled_link(&clink).unwrap();
    store.delete_crawled_package(PackageId(5)).unwrap();
    assert!(store.list_crawled_links().unwrap().is_empty());
}
