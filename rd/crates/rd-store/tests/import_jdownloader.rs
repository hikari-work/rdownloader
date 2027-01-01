use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockEncryptMut, KeyIvInit};
use base64::Engine as _;
use rd_config::AppPaths;
use rd_core::testkit::TempHome;
use rd_core::{FinalLinkState, HashKind, LinkOrigin, Priority, UrlProtection};
use rd_store::{import_dir, ImportCounts, ImportReport, IssueCode, Severity, Store};
use serde_json::{json, Value};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const LINK_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const ACCOUNT_KEY: [u8; 16] = [1, 6, 4, 5, 2, 7, 4, 3, 12, 61, 14, 75, 254, 249, 212, 33];

type Encryptor = cbc::Encryptor<aes::Aes128>;

fn encrypt_cbc(plaintext: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let enc = Encryptor::new_from_slices(key, key).expect("valid key");
    enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

fn crypted_url(plaintext: &str) -> String {
    let cipher = encrypt_cbc(plaintext.as_bytes(), &LINK_KEY);
    format!(
        "CRYPTED:{}",
        base64::engine::general_purpose::STANDARD.encode(cipher)
    )
}

fn write_zip(path: &Path, entries: &[(&str, String)]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let file = fs::File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, body) in entries {
        zip.start_file(*name, options).unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    zip.finish().unwrap();
}

fn open_store(home: &TempHome) -> Store {
    Store::open(&AppPaths::from_home(home.root())).expect("open store")
}

fn write_download_fixture(legacy: &TempHome) {
    let secret = crypted_url("https://example.com/secret.bin");
    let entries = [
        (
            "extraInfo",
            json!({"rootPath": "/tmp/jdroot", "timeStamp": 1234}).to_string(),
        ),
        (
            "00",
            json!({
                "UID": 111,
                "name": "Pkg One",
                "downloadFolder": "relative/dir",
                "created": 1000,
                "modified": 2000,
                "sorterId": "SORT_ASC.name",
                "properties": {"COMMENT": "pkg comment", "PRIORITY": 2},
                "links": []
            })
            .to_string(),
        ),
        (
            "00_00",
            json!({
                "UID": 222,
                "name": "file one.bin",
                "host": "example.com",
                "url": "https://example.com/file.bin",
                "urlProtection": "UNSET",
                "enabled": true,
                "size": 1000,
                "current": 250,
                "availablestatus": "TRUE",
                "created": 1100,
                "finalLinkState": "FINISHED",
                "properties": {
                    "CHUNKS": 4,
                    "SPEED_LIMIT": 2048,
                    "COMMENT": "hello",
                    "PRIORITY": -1,
                    "RESUMABLE": true,
                    "URL_CONTAINER": "https://container.example/c",
                    "URL_ORIGIN": "https://origin.example/o",
                    "URL_REFERRER": "https://ref.example/",
                    "URL_CONTENT": "https://content.example/",
                    "CUSTOM_PLUGIN_KEY": "keep-me"
                }
            })
            .to_string(),
        ),
        (
            "00_01",
            json!({
                "UID": 223,
                "name": "file two.bin",
                "host": "example.com",
                "url": secret,
                "urlProtection": "PROTECTED_CONTAINER",
                "enabled": false,
                "size": 2000,
                "current": 0,
                "availablestatus": "FALSE",
                "created": 1200,
                "finalLinkState": "FAILED_SHA256",
                "properties": {"PRIORITY": "HIGH"}
            })
            .to_string(),
        ),
        (
            "01",
            json!({
                "UID": 112,
                "name": "Pkg Two",
                "downloadFolder": "/abs/dir",
                "created": 3000,
                "modified": 3100,
                "properties": {}
            })
            .to_string(),
        ),
        (
            "01_00",
            json!({
                "UID": 224,
                "name": "third.bin",
                "host": "other.com",
                "url": "https://other.com/third.bin",
                "urlProtection": "UNSET",
                "enabled": true,
                "size": 10,
                "current": 0,
                "availablestatus": "UNCHECKED",
                "created": 3200,
                "linkStatus": {"status": 32},
                "properties": {"PRIORITY": "LOWEST"}
            })
            .to_string(),
        ),
    ];
    write_zip(
        &legacy.cfg_dir().join("downloadList0.zip"),
        &entries
            .iter()
            .map(|(n, b)| (*n, b.clone()))
            .collect::<Vec<_>>(),
    );
}

fn snapshot_dir(root: &Path) -> Vec<(String, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let cfg = root.join("cfg");
    if !cfg.exists() {
        return out;
    }
    let mut stack = vec![cfg];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let modified = fs::metadata(&path)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;
                let bytes = fs::read(&path).unwrap();
                out.push((rel, modified, bytes));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn count_import_logs(home: &TempHome) -> usize {
    let logs = home.path("logs");
    let Ok(read) = fs::read_dir(logs) else {
        return 0;
    };
    read.flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("legacy-import-") && name.ends_with(".json")
        })
        .count()
}

#[test]
fn import_download_list_maps_fields_and_is_idempotent() {
    let legacy = TempHome::new().expect("legacy");
    write_download_fixture(&legacy);
    let before = snapshot_dir(legacy.root());

    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), false);
    assert_eq!(report.counts.packages, 2);
    assert_eq!(report.counts.links, 3);
    assert!(report
        .issues
        .iter()
        .any(|i| i.code == IssueCode::PluginUnmapped));
    assert!(!report.issues.iter().any(|i| i.severity == Severity::Error));
    assert_eq!(count_import_logs(&home), 1);
    let log_path = fs::read_dir(home.path("logs"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("legacy-import-")
        })
        .unwrap();
    let logged: ImportReport = serde_json::from_slice(&fs::read(&log_path).unwrap()).unwrap();
    assert_eq!(logged.fingerprint, report.fingerprint);
    assert_eq!(logged.counts, report.counts);

    let packages = store.list_packages().unwrap();
    assert_eq!(packages.len(), 2);
    let pkg_one = &packages[0];
    assert_eq!(pkg_one.name, "Pkg One");
    assert_eq!(pkg_one.download_folder, "/tmp/jdroot/relative/dir");
    assert_eq!(pkg_one.comment.as_deref(), Some("pkg comment"));
    assert_eq!(pkg_one.priority, Priority::High);
    assert_eq!(pkg_one.created, 1000);
    assert_eq!(pkg_one.modified, 2000);
    assert_eq!(pkg_one.sorter_id.as_deref(), Some("SORT_ASC.name"));
    assert_eq!(pkg_one.order, 0);
    let pkg_two = &packages[1];
    assert_eq!(pkg_two.name, "Pkg Two");
    assert_eq!(pkg_two.download_folder, "/abs/dir");
    assert_eq!(pkg_two.order, 1);

    let links = store.list_links_by_package(pkg_one.id).unwrap();
    assert_eq!(links.len(), 2);
    let first = &links[0];
    assert_eq!(first.url, "https://example.com/file.bin");
    assert_eq!(first.name, "file one.bin");
    assert_eq!(first.hoster, "example.com");
    assert_eq!(first.size, Some(1000));
    assert_eq!(first.bytes_loaded, 250);
    assert_eq!(first.availability, rd_core::Availability::Online);
    assert_eq!(first.priority, Priority::Lower);
    assert_eq!(first.chunks, 4);
    assert_eq!(first.speed_limit, 2048);
    assert_eq!(first.comment.as_deref(), Some("hello"));
    assert_eq!(first.resumeable, Some(true));
    assert!(first.enabled);
    assert_eq!(first.url_protection, UrlProtection::Unset);
    assert_eq!(first.final_state, Some(FinalLinkState::Finished));
    assert_eq!(
        first.url_origin.as_deref(),
        Some("https://origin.example/o")
    );
    assert_eq!(
        first.url_container.as_deref(),
        Some("https://container.example/c")
    );
    assert_eq!(first.url_referrer.as_deref(), Some("https://ref.example/"));
    assert_eq!(
        first.url_content.as_deref(),
        Some("https://content.example/")
    );
    assert_eq!(first.plugin_id.as_str(), "hoster:unmapped");
    assert_eq!(first.properties.get("legacy.uid"), Some(&json!(222)));
    assert_eq!(
        first.properties.get("legacy.host"),
        Some(&json!("example.com"))
    );
    assert_eq!(
        first.properties.get("CUSTOM_PLUGIN_KEY"),
        Some(&json!("keep-me"))
    );
    assert_eq!(
        first.properties.get("urlReferrer"),
        Some(&json!("https://ref.example/"))
    );
    assert_eq!(
        first.properties.get("urlContent"),
        Some(&json!("https://content.example/"))
    );

    let second = &links[1];
    assert_eq!(second.url, "https://example.com/secret.bin");
    assert_eq!(second.url_protection, UrlProtection::ProtectedContainer);
    assert_eq!(second.name, "file two.bin");
    assert!(!second.enabled);
    assert_eq!(second.size, Some(2000));
    assert_eq!(second.availability, rd_core::Availability::Offline);
    assert_eq!(second.priority, Priority::High);
    assert_eq!(
        second.final_state,
        Some(FinalLinkState::FailedChecksum(HashKind::Sha256))
    );
    assert_eq!(second.properties.get("legacy.uid"), Some(&json!(223)));
    // Protected URLs are sealed at rest.
    let raw = rusqlite::Connection::open(home.state_db()).unwrap();
    let raw_url: String = raw
        .query_row(
            "SELECT url FROM download_links WHERE id = ?1",
            [second.id.0 as i64],
            |row| row.get(0),
        )
        .unwrap();
    assert!(raw_url.starts_with("rdsec1:"));
    assert!(!raw_url.contains("secret.bin"));

    let links_two = store.list_links_by_package(pkg_two.id).unwrap();
    assert_eq!(links_two.len(), 1);
    assert_eq!(links_two[0].url, "https://other.com/third.bin");
    assert_eq!(links_two[0].priority, Priority::Lowest);
    assert_eq!(links_two[0].final_state, Some(FinalLinkState::Offline));
    assert_eq!(links_two[0].properties.get("legacy.uid"), Some(&json!(224)));

    // Legacy directory is untouched.
    assert_eq!(snapshot_dir(legacy.root()), before);

    // Second import is a no-op.
    let report2 = import_dir(&store, legacy.root(), false);
    assert_eq!(report2.counts, ImportCounts::default());
    assert!(report2
        .issues
        .iter()
        .any(|i| i.code == IssueCode::ImportAlreadyDone));
    assert_eq!(store.list_packages().unwrap().len(), 2);
    assert_eq!(store.list_all_links().unwrap().len(), 3);
    assert_eq!(count_import_logs(&home), 1);
    assert_eq!(snapshot_dir(legacy.root()), before);
}

#[test]
fn dry_run_writes_nothing() {
    let legacy = TempHome::new().expect("legacy");
    write_download_fixture(&legacy);
    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), true);
    assert_eq!(report.counts.packages, 2);
    assert_eq!(report.counts.links, 3);
    assert!(store.list_packages().unwrap().is_empty());
    assert!(store.list_all_links().unwrap().is_empty());
    assert!(store.get_setting("import.legacy.last").unwrap().is_none());
    assert_eq!(count_import_logs(&home), 0);
}

#[test]
fn corrupt_newest_list_falls_back_to_older_counter() {
    let legacy = TempHome::new().expect("legacy");
    fs::create_dir_all(legacy.cfg_dir()).unwrap();
    write_zip(
        &legacy.cfg_dir().join("downloadList2.zip"),
        &[("00", "not valid json".to_owned())],
    );
    // Completely corrupt bytes.
    fs::write(legacy.cfg_dir().join("downloadList2.zip"), b"PK broken").unwrap();
    let pkg = json!({
        "UID": 1,
        "name": "CounterZero",
        "downloadFolder": "/d",
        "created": 1,
        "modified": 2,
        "properties": {}
    });
    let link = json!({
        "UID": 2,
        "name": "f.bin",
        "host": "example.com",
        "url": "https://example.com/f.bin",
        "urlProtection": "UNSET",
        "enabled": true,
        "size": 5,
        "current": 0,
        "availablestatus": "UNCHECKED",
        "created": 3,
        "properties": {}
    });
    write_zip(
        &legacy.cfg_dir().join("downloadList0.zip"),
        &[("00", pkg.to_string()), ("00_00", link.to_string())],
    );
    // Plain lower-priority file with a different package name.
    let plain_pkg = json!({
        "UID": 9,
        "name": "PlainFallback",
        "downloadFolder": "/d",
        "created": 1,
        "modified": 2,
        "properties": {}
    });
    write_zip(
        &legacy.cfg_dir().join("downloadList.zip"),
        &[("00", plain_pkg.to_string())],
    );

    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), false);
    assert!(report
        .issues
        .iter()
        .any(|i| i.code == IssueCode::ZipCorrupt && i.path.ends_with("downloadList2.zip")));
    let packages = store.list_packages().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "CounterZero");
    assert_eq!(store.list_all_links().unwrap().len(), 1);
}

#[test]
fn bad_crypted_url_is_reported_and_skipped() {
    let legacy = TempHome::new().expect("legacy");
    let pkg = json!({
        "UID": 1,
        "name": "BadCrypted",
        "downloadFolder": "/d",
        "created": 1,
        "modified": 2,
        "properties": {}
    });
    let link = json!({
        "UID": 2,
        "name": "bad.bin",
        "host": "example.com",
        "url": "CRYPTED:!!!!notbase64!!!!",
        "urlProtection": "PROTECTED_CONTAINER",
        "enabled": true,
        "size": 5,
        "current": 0,
        "availablestatus": "UNCHECKED",
        "created": 3,
        "properties": {}
    });
    write_zip(
        &legacy.cfg_dir().join("downloadList0.zip"),
        &[("00", pkg.to_string()), ("00_00", link.to_string())],
    );
    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), false);
    assert!(report
        .issues
        .iter()
        .any(|i| i.code == IssueCode::UrlDecryptFailed && i.entry.as_deref() == Some("00_00")));
    assert_eq!(report.counts.links, 0);
    assert_eq!(report.counts.packages, 0);
    assert!(store.list_all_links().unwrap().is_empty());
}

#[test]
fn account_settings_ejs_decrypts_and_seals() {
    let legacy = TempHome::new().expect("legacy");
    let doc = json!({
        "accounts": {
            "example.com": [{
                "hoster": "example.com",
                "user": "alice",
                "password": "s3cret-pass",
                "enabled": true,
                "trafficLeft": 500,
                "trafficMax": 1000,
                "trafficRefill": true,
                "validUntil": 999999,
                "concurrentUsePossible": true,
                "maxSimultanDownloads": 2,
                "createTime": 12345,
                "id": 77,
                "properties": {"ACCOUNT_TYPE": "PREMIUM"}
            }]
        }
    })
    .to_string();
    let cipher = encrypt_cbc(doc.as_bytes(), &ACCOUNT_KEY);
    fs::write(
        legacy
            .cfg_dir()
            .join("org.jdownloader.settings.AccountSettings.ejs"),
        cipher,
    )
    .unwrap();
    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), false);
    assert_eq!(report.counts.accounts, 1);
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains("s3cret-pass"));
    assert!(!serialized.contains("alice"));

    let accounts = store.list_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    let record = &accounts[0];
    assert_eq!(record.account.hoster, "example.com");
    assert_eq!(record.account.username, "alice");
    assert_eq!(record.password.expose_secret(), "s3cret-pass");
    assert!(record.cookies.is_none());
    assert_eq!(
        record.account.info.account_type,
        rd_core::AccountType::Premium
    );
    assert_eq!(record.account.info.traffic_left, Some(500));
    assert_eq!(record.account.info.traffic_max, Some(1000));
    assert_eq!(record.account.info.max_simultaneous_downloads, Some(2));
    assert_eq!(record.account.properties.get("legacy.id"), Some(&json!(77)));

    let raw = rusqlite::Connection::open(home.state_db()).unwrap();
    let raw_pw: String = raw
        .query_row("SELECT password FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert!(raw_pw.starts_with("rdsec1:"));
    assert!(!raw_pw.contains("s3cret-pass"));

    let again = import_dir(&store, legacy.root(), false);
    assert_eq!(again.counts, ImportCounts::default());
    assert!(again
        .issues
        .iter()
        .any(|i| i.code == IssueCode::ImportAlreadyDone));
    assert_eq!(store.list_accounts().unwrap().len(), 1);
}

#[test]
fn linkcollector_zip_imports_crawled_tree() {
    let legacy = TempHome::new().expect("legacy");
    let entries = [
        (
            "extraInfo",
            json!({"rootPath": "/tmp/jd", "timeStamp": 1}).to_string(),
        ),
        (
            "00",
            json!({
                "type": "NORMAL",
                "UID": 50,
                "name": "Crawl Pkg",
                "created": 10,
                "modified": 20,
                "downloadFolder": "/dl",
                "expanded": true
            })
            .to_string(),
        ),
        (
            "00_00",
            json!({
                "UID": 51,
                "name": "crawled.bin",
                "enabled": true,
                "created": 30,
                "originDetails": {"id": "CLIPBOARD", "details": "src"},
                "sourceUrls": ["https://example.com", "https://example.com/a"],
                "downloadLink": {
                    "UID": 52,
                    "name": "crawled.bin",
                    "host": "example.com",
                    "url": "https://example.com/crawled.bin",
                    "urlProtection": "UNSET",
                    "size": 55,
                    "current": 0,
                    "availablestatus": "TRUE",
                    "created": 31,
                    "properties": {"PLUGIN_KEY": 1}
                },
                "archiveInfo": {"autoExtract": "TRUE", "extractionPasswords": ["pw1"]}
            })
            .to_string(),
        ),
    ];
    write_zip(
        &legacy.cfg_dir().join("linkcollector0.zip"),
        &entries
            .iter()
            .map(|(n, b)| (*n, b.clone()))
            .collect::<Vec<_>>(),
    );
    let before = snapshot_dir(legacy.root());
    let home = TempHome::new().expect("home");
    let store = open_store(&home);
    let report = import_dir(&store, legacy.root(), false);
    assert_eq!(report.counts.crawled_packages, 1);
    assert_eq!(report.counts.crawled_links, 1);
    let packages = store.list_crawled_packages().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "Crawl Pkg");
    assert_eq!(packages[0].download_folder.as_deref(), Some("/dl"));
    assert_eq!(packages[0].kind, rd_core::CrawledPackageKind::Normal);
    let links = store.list_crawled_links_by_package(packages[0].id).unwrap();
    assert_eq!(links.len(), 1);
    let link = &links[0];
    assert_eq!(link.url, "https://example.com/crawled.bin");
    assert_eq!(link.name, "crawled.bin");
    assert_eq!(link.hoster, "example.com");
    assert_eq!(link.availability, rd_core::Availability::Online);
    assert_eq!(link.size, Some(55));
    assert_eq!(link.origin, Some(LinkOrigin::Clipboard));
    assert_eq!(link.origin_details, Some(json!("src")));
    assert_eq!(
        link.archive
            .as_ref()
            .map(|a| (a.auto_extract, a.passwords.clone())),
        Some((true, vec!["pw1".to_owned()]))
    );
    assert_eq!(link.properties.get("legacy.uid"), Some(&json!(51)));
    assert_eq!(link.properties.get("PLUGIN_KEY"), Some(&json!(1)));
    let sources = link
        .properties
        .get("sourceUrls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(sources.len(), 2);
    assert_eq!(snapshot_dir(legacy.root()), before);
    let _ = BTreeMap::<String, Value>::new();
    let _: Option<PathBuf> = None;
}
