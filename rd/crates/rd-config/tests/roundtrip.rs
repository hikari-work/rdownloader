//! Round-trip, validation, deferred flush, corrupt-file, advanced-settings,
//! plugin config, and path resolution tests for rd-config.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rd_config::advanced;
use rd_config::{AppPaths, ConfigError, ConfigService, PluginConfigStore};
use rd_core::testkit::TempHome;
use serde_json::{json, Value};

fn paths_for(home: &TempHome) -> AppPaths {
    AppPaths::from_home(home.root())
}

fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("read json")).expect("parse json")
}

fn fast_delays() -> (Duration, Duration) {
    (Duration::from_millis(30), Duration::from_millis(150))
}

#[test]
fn defaults_and_typed_access() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let cfg = ConfigService::open(paths.clone()).expect("open");

    use rd_config::general;
    assert_eq!(cfg.get_key(&general::MAX_SIMULTANE_DOWNLOADS), 3);
    assert_eq!(cfg.get_key(&general::MAX_FORCED_DOWNLOADS), 5);
    assert_eq!(cfg.get_key(&general::MAX_SIMULTANE_DOWNLOADS_PER_HOST), 1);
    assert_eq!(cfg.get_key(&general::MAX_CHUNKS_PER_FILE), 1);
    assert_eq!(cfg.get_key(&general::MAX_PLUGIN_RETRIES), 3);
    assert_eq!(cfg.get_key(&general::FORCED_FREE_SPACE_ON_DISK), 128);
    assert_eq!(cfg.get_key(&general::DOWNLOAD_SPEED_LIMIT), 51200);
    assert_eq!(cfg.get_key(&general::PAUSE_SPEED), 10240);
    assert_eq!(cfg.get_key(&general::LINK_CHECK_THREADS), 4);
    assert_eq!(cfg.get_key(&general::CRAWLER_THREADS), 12);
    assert_eq!(
        cfg.get_key(&general::IF_FILE_EXISTS_ACTION),
        rd_core::IfFileExistsAction::AskForEachFile
    );
    assert_eq!(cfg.get_key(&general::DEFAULT_DOWNLOAD_FOLDER), "");

    assert_eq!(
        cfg.get("general", "IfFileExistsAction"),
        Some(json!("ASK_FOR_EACH_FILE"))
    );
    assert_eq!(
        cfg.get_typed::<rd_core::IfFileExistsAction>("general", "IfFileExistsAction")
            .expect("typed"),
        Some(rd_core::IfFileExistsAction::AskForEachFile)
    );
    assert_eq!(cfg.get("general", "NotRegistered"), None);

    let snapshot = cfg.snapshot();
    assert_eq!(snapshot.version, 0);
    assert_eq!(
        snapshot.namespaces["general"].values["MaxChunksPerFile"],
        json!(1)
    );
    assert!(
        !paths.cfg_dir().join("general.json").exists(),
        "load must not write defaults"
    );
}

#[test]
fn unknown_keys_preserved_roundtrip() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    home.write(
        "cfg/general.json",
        r#"{"MaxSimultaneDownloads":5,"LegacyJdKey":{"nested":[1,2,3]},"Another":true}"#,
    )
    .expect("write legacy flat");

    let cfg = ConfigService::open(paths.clone()).expect("open");
    assert_eq!(cfg.get("general", "MaxSimultaneDownloads"), Some(json!(5)));

    assert_eq!(
        cfg.set("general", "DefaultDownloadFolder", json!("/data/dl"))
            .expect("set"),
        rd_config::ChangeOutcome::Changed
    );
    // Setting the exact same value reports Unchanged.
    assert_eq!(
        cfg.set("general", "DefaultDownloadFolder", json!("/data/dl"))
            .expect("set again"),
        rd_config::ChangeOutcome::Unchanged
    );
    cfg.flush().expect("flush");

    let file_path = paths.cfg_dir().join("general.json");
    let file = read_json(&file_path);
    assert_eq!(file["schema_version"], json!(1));
    assert_eq!(file["values"]["MaxSimultaneDownloads"], json!(5));
    assert_eq!(file["values"]["DefaultDownloadFolder"], json!("/data/dl"));
    assert_eq!(file["unknown"]["LegacyJdKey"], json!({"nested": [1, 2, 3]}));
    assert_eq!(file["unknown"]["Another"], json!(true));
    drop(cfg);

    let cfg = ConfigService::open(paths.clone()).expect("reopen");
    assert_eq!(cfg.get("general", "MaxSimultaneDownloads"), Some(json!(5)));
    assert_eq!(
        cfg.raw_namespace("general")
            .expect("ns")
            .unknown
            .get("LegacyJdKey"),
        Some(&json!({"nested": [1, 2, 3]}))
    );

    // Resetting a known key back to default omits it from values, keeps unknown.
    cfg.set("general", "MaxSimultaneDownloads", json!(3))
        .expect("reset to default");
    cfg.flush().expect("flush");
    let file = read_json(&file_path);
    assert!(file["values"].get("MaxSimultaneDownloads").is_none());
    assert_eq!(file["unknown"]["LegacyJdKey"], json!({"nested": [1, 2, 3]}));
    assert_eq!(file["values"]["DefaultDownloadFolder"], json!("/data/dl"));
}

#[test]
fn envelope_extra_top_level_keys_and_envelope_unknown_preserved() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    home.write(
        "cfg/general.json",
        r#"{"schema_version":1,"values":{"MaxChunksPerFile":4},"unknown":{"Kept":1},"FutureTop":"x"}"#,
    )
    .expect("write envelope");

    let cfg = ConfigService::open(paths.clone()).expect("open");
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(4)));
    cfg.set("general", "PauseSpeed", json!(2048)).expect("set");
    cfg.flush().expect("flush");

    let file = read_json(&paths.cfg_dir().join("general.json"));
    assert_eq!(file["values"]["MaxChunksPerFile"], json!(4));
    assert_eq!(file["values"]["PauseSpeed"], json!(2048));
    assert_eq!(file["unknown"]["Kept"], json!(1));
    assert_eq!(file["unknown"]["FutureTop"], json!("x"));
}

#[test]
fn invalid_stored_value_is_kept_unknown_and_default_used() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    home.write("cfg/general.json", r#"{"MaxChunksPerFile":999}"#)
        .expect("write");

    let cfg = ConfigService::open(paths.clone()).expect("open");
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(1)));
    assert_eq!(
        cfg.raw_namespace("general")
            .expect("ns")
            .unknown
            .get("MaxChunksPerFile"),
        Some(&json!(999))
    );
    cfg.set("general", "MaxChunksPerFile", json!(4))
        .expect("set");
    cfg.flush().expect("flush");
    let file = read_json(&paths.cfg_dir().join("general.json"));
    assert_eq!(file["values"]["MaxChunksPerFile"], json!(4));
    assert!(file["unknown"].get("MaxChunksPerFile").is_none());
}

#[test]
fn validator_rejections_do_not_write() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let cfg = ConfigService::open(paths.clone()).expect("open");

    let invalid = |key: &str, value: Value| -> ConfigError {
        match cfg.set("general", key, value) {
            Err(err @ ConfigError::Invalid { .. }) => err,
            other => panic!("expected Invalid for {key}, got {other:?}"),
        }
    };

    invalid("MaxChunksPerFile", json!(0));
    invalid("MaxChunksPerFile", json!(21));
    invalid("MaxSimultaneDownloads", json!(0));
    invalid("MaxSimultaneDownloads", json!(21));
    invalid("MaxSimultaneDownloadsPerHost", json!(41));
    invalid("MaxForcedDownloads", json!(41));
    invalid("MaxPluginRetries", json!(21));
    invalid("ForcedFreeSpaceOnDisk", json!(-1));
    invalid("DownloadSpeedLimit", json!(0));
    invalid("IfFileExistsAction", json!("BOGUS_ACTION"));
    invalid("DefaultDownloadFolder", json!(12));

    assert_eq!(
        cfg.set("general", "MaxChunksPerFile", json!(20))
            .expect("max ok"),
        rd_config::ChangeOutcome::Changed
    );
    assert_eq!(
        cfg.set("general", "PauseSpeed", json!(0)).expect("zero ok"),
        rd_config::ChangeOutcome::Changed
    );
    assert_eq!(
        cfg.set("general", "ForcedFreeSpaceOnDisk", json!(0))
            .expect("zero ok"),
        rd_config::ChangeOutcome::Changed
    );

    assert!(matches!(
        cfg.set("general", "NoSuchKey", json!(1)),
        Err(ConfigError::UnknownKey(_))
    ));
    assert!(matches!(
        cfg.set("no_such_namespace", "Key", json!(1)),
        Err(ConfigError::Namespace(_))
    ));
    assert!(matches!(
        cfg.reset("general", "NoSuchKey"),
        Err(ConfigError::UnknownKey(_))
    ));

    // Rejected values left the stored value unchanged (still default 1).
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(20)));
    cfg.flush().expect("flush");
    let file = read_json(&paths.cfg_dir().join("general.json"));
    assert_eq!(file["values"]["MaxChunksPerFile"], json!(20));
    assert_eq!(file["values"]["PauseSpeed"], json!(0));
    // Defaults are omitted on disk.
    assert!(file["values"].get("MaxSimultaneDownloads").is_none());
    assert!(file["values"].get("CrawlerThreads").is_none());
}

#[test]
fn deferred_flush_on_flush_drop_and_shutdown() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let file = paths.cfg_dir().join("general.json");

    let cfg = ConfigService::open_with_delays(
        paths.clone(),
        Duration::from_secs(60),
        Duration::from_secs(120),
    )
    .expect("open");
    cfg.set("general", "MaxChunksPerFile", json!(7))
        .expect("set");
    assert!(!file.exists(), "write must be deferred");
    cfg.flush().expect("flush");
    assert_eq!(read_json(&file)["values"]["MaxChunksPerFile"], json!(7));

    cfg.set("general", "MaxChunksPerFile", json!(9))
        .expect("set");
    assert_eq!(read_json(&file)["values"]["MaxChunksPerFile"], json!(7));
    drop(cfg);
    assert_eq!(read_json(&file)["values"]["MaxChunksPerFile"], json!(9));

    let mut cfg = ConfigService::open_with_delays(
        paths.clone(),
        Duration::from_secs(60),
        Duration::from_secs(120),
    )
    .expect("reopen");
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(9)));
    cfg.set("general", "MaxChunksPerFile", json!(11))
        .expect("set");
    cfg.shutdown().expect("shutdown");
    assert_eq!(read_json(&file)["values"]["MaxChunksPerFile"], json!(11));
}

#[test]
fn deferred_writer_coalesces_and_flushes_automatically() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let file = paths.cfg_dir().join("general.json");
    let (min, max) = fast_delays();

    let mut cfg = ConfigService::open_with_delays(paths.clone(), min, max).expect("open");
    for value in 2..=20 {
        cfg.set("general", "MaxChunksPerFile", json!(value))
            .expect("set");
    }
    assert!(
        !file.exists(),
        "rapid changes must coalesce before min delay"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while !file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        file.exists(),
        "deferred writer must flush without explicit flush()"
    );
    cfg.flush().expect("flush");
    assert_eq!(read_json(&file)["values"]["MaxChunksPerFile"], json!(20));
    cfg.shutdown().expect("shutdown");
}

#[test]
fn corrupt_file_quarantined_and_defaults_used() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let original = br#"{"schema_version":1,"values":{"MaxSimultaneDownloads":"#;
    home.write("cfg/general.json", original)
        .expect("write corrupt");

    let cfg = ConfigService::open(paths.clone()).expect("open");
    assert_eq!(cfg.get("general", "MaxSimultaneDownloads"), Some(json!(3)));

    let corrupt_path = paths.cfg_dir().join("general.json");
    assert!(
        !corrupt_path.exists(),
        "corrupt file must be renamed, not overwritten"
    );
    let quarantined: Vec<PathBuf> = fs::read_dir(paths.cfg_dir())
        .expect("read cfg dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("general.json.corrupt."))
        })
        .collect();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(
        fs::read(&quarantined[0]).expect("read quarantined"),
        original
    );

    cfg.set("general", "MaxChunksPerFile", json!(4))
        .expect("set");
    cfg.flush().expect("flush");
    let file = read_json(&corrupt_path);
    assert_eq!(file["values"]["MaxChunksPerFile"], json!(4));
    assert_eq!(
        fs::read(&quarantined[0]).expect("read quarantined"),
        original
    );
}

#[test]
fn restart_flag_watch_and_snapshot() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let mut cfg = ConfigService::open(paths).expect("open");
    let mut rx = cfg.watch();
    assert_eq!(*rx.borrow_and_update(), 0);
    assert!(!rx.has_changed().expect("has_changed"));

    let outcome = cfg
        .set("general", "MaxPluginRetries", json!(7))
        .expect("set restart key");
    assert_eq!(outcome, rd_config::ChangeOutcome::RequiresRestart);
    assert!(rx.has_changed().expect("has_changed"));
    assert_eq!(*rx.borrow_and_update(), 1);
    assert_eq!(cfg.version(), 1);
    assert_eq!(
        cfg.set("general", "MaxPluginRetries", json!(7))
            .expect("same"),
        rd_config::ChangeOutcome::Unchanged
    );
    assert_eq!(cfg.version(), 1);

    let snapshot = cfg.snapshot();
    assert_eq!(snapshot.version, 1);
    assert_eq!(
        snapshot.namespaces["general"].values["MaxPluginRetries"],
        json!(7)
    );

    cfg.reset("general", "MaxPluginRetries").expect("reset");
    assert_eq!(cfg.get("general", "MaxPluginRetries"), Some(json!(3)));
    assert_eq!(cfg.version(), 2);
    cfg.shutdown().expect("shutdown");
}

#[test]
fn advanced_metadata_search_and_set() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let cfg = ConfigService::open(paths).expect("open");

    let entries = advanced::list(&cfg);
    let max_dl = entries
        .iter()
        .find(|e| e.id == "general.MaxSimultaneDownloads")
        .expect("general key listed");
    assert_eq!(max_dl.display_key, "GeneralSettings.MaxSimultaneDownloads");
    assert_eq!(max_dl.default, json!(3));
    assert_eq!(max_dl.current, json!(3));
    assert_eq!(max_dl.bounds, Some(rd_config::Bounds::range(1, 20)));
    assert_eq!(max_dl.type_tag, rd_config::TypeTag::Int);
    assert_eq!(max_dl.owner, advanced::EntryOwner::Base);
    assert!(entries
        .iter()
        .any(|e| e.id == "general.IfFileExistsAction" && e.type_tag == rd_config::TypeTag::Enum));

    let colour = advanced::search(&cfg, "colour");
    assert!(
        colour.iter().any(|e| e.id == "laf.ColorAccent"),
        "colour->color normalization must find laf.ColorAccent"
    );
    let directory = advanced::search(&cfg, "directory");
    assert!(
        directory
            .iter()
            .any(|e| e.id == "general.DefaultDownloadFolder"),
        "directory->folder normalization must find DefaultDownloadFolder"
    );
    let multi = advanced::search(&cfg, "downloads host");
    assert!(multi
        .iter()
        .any(|e| e.id == "general.MaxSimultaneDownloadsPerHost"));

    let entry = advanced::get(&cfg, "GeneralSettings", "MaxChunksPerFile").expect("legacy alias");
    assert_eq!(entry.id, "general.MaxChunksPerFile");
    let fqcn = advanced::get(
        &cfg,
        "org.jdownloader.settings.GeneralSettings",
        "MaxChunksPerFile",
    )
    .expect("fqcn alias");
    assert_eq!(fqcn.id, "general.MaxChunksPerFile");
    assert!(matches!(
        advanced::get(&cfg, "NopeSettings", "MaxChunksPerFile"),
        Err(ConfigError::Namespace(_))
    ));
    assert!(matches!(
        advanced::get(&cfg, "GeneralSettings", "Nope"),
        Err(ConfigError::UnknownKey(_))
    ));

    let outcome =
        advanced::set(&cfg, "GeneralSettings", "MaxChunksPerFile", json!(6)).expect("set");
    assert_eq!(outcome, rd_config::ChangeOutcome::Changed);
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(6)));
    assert_eq!(
        advanced::get(&cfg, "general", "MaxChunksPerFile")
            .expect("get")
            .current,
        json!(6)
    );
    assert!(matches!(
        advanced::set(&cfg, "GeneralSettings", "MaxChunksPerFile", json!(21)),
        Err(ConfigError::Invalid { .. })
    ));
    let outcome = advanced::reset(&cfg, "GeneralSettings", "MaxChunksPerFile").expect("reset");
    assert_eq!(outcome, rd_config::ChangeOutcome::Changed);
    assert_eq!(cfg.get("general", "MaxChunksPerFile"), Some(json!(1)));
}

#[test]
fn plugin_config_store_encodes_id_and_preserves_unknown() {
    let home = TempHome::new().expect("home");
    let paths = paths_for(&home);
    let file = paths.plugin_config_dir().join("hoster%3Aexample.com.json");

    home.write(
        "cfg/plugins/hoster%3Aexample.com.json",
        r#"{"schema_version":1,"values":{"api_key_hint":"v1"},"unknown":{"legacy":"keep"},"extra_top":42}"#,
    )
    .expect("write plugin file");

    let mut store = PluginConfigStore::load(&paths, "hoster:example.com").expect("load");
    assert_eq!(store.path(), file.as_path());
    assert_eq!(store.get("api_key_hint"), Some(&json!("v1")));
    assert_eq!(store.unknown().get("legacy"), Some(&json!("keep")));
    store
        .set("mirror", json!("https://mirror.example"))
        .expect("set");
    assert!(store.is_dirty());
    store.flush().expect("flush");
    assert!(!store.is_dirty());

    let file_json = read_json(&file);
    assert_eq!(file_json["values"]["api_key_hint"], json!("v1"));
    assert_eq!(
        file_json["values"]["mirror"],
        json!("https://mirror.example")
    );
    assert_eq!(file_json["unknown"]["legacy"], json!("keep"));
    assert_eq!(file_json["unknown"]["extra_top"], json!(42));

    // Derived Drop flush persists without explicit flush.
    {
        let mut store = PluginConfigStore::load(&paths, "hoster:example.com").expect("reload");
        assert_eq!(store.get("mirror"), Some(&json!("https://mirror.example")));
        store
            .set("mirror", json!("https://mirror2.example"))
            .expect("set");
    }
    let file_json = read_json(&file);
    assert_eq!(
        file_json["values"]["mirror"],
        json!("https://mirror2.example")
    );
    assert_eq!(file_json["unknown"]["legacy"], json!("keep"));

    // Flat legacy plugin config is readable.
    home.write("cfg/plugins/decrypter%3Aplain.json", r#"{"old":"value"}"#)
        .expect("write flat");
    let flat = PluginConfigStore::load(&paths, "decrypter:plain").expect("load flat");
    assert_eq!(flat.get("old"), Some(&json!("value")));

    assert!(rd_config::plugin_config_file_name("bad/id").is_err());
    assert_eq!(
        rd_config::plugin_config_file_name("hoster:example.com").expect("name"),
        "hoster%3Aexample.com.json"
    );
}

#[test]
fn app_paths_resolution_and_layout() {
    let home = TempHome::new().expect("home");
    let explicit = home.path("explicit-home");
    let paths = AppPaths::resolve(Some(&explicit)).expect("resolve explicit");
    assert_eq!(paths.home(), explicit.as_path());

    let direct = AppPaths::from_home(home.root());
    assert_eq!(direct.state_db(), home.root().join("state.db"));
    assert_eq!(direct.cfg_dir(), home.root().join("cfg"));
    assert_eq!(direct.plugin_config_dir(), home.root().join("cfg/plugins"));
    assert_eq!(direct.logs_dir(), home.root().join("logs"));
    assert_eq!(direct.tmp_dir(), home.root().join("tmp"));
    assert_eq!(direct.cache_dir(), home.root().join("cache"));
    assert_eq!(direct.backups_dir(), home.root().join("backups"));
    assert_eq!(direct.plugins_dir(), home.root().join("plugins"));
    assert_eq!(direct.themes_dir(), home.root().join("themes"));
    assert_eq!(direct.translations_dir(), home.root().join("translations"));
    assert_eq!(direct.lock_file(), home.root().join("rd.lock"));
    assert!(!direct.default_download_dir().as_os_str().is_empty());

    let fresh = TempHome::new().expect("home");
    let fresh_paths = paths_for(&fresh);
    fs::remove_dir_all(fresh_paths.cfg_dir()).expect("remove cfg");
    fresh_paths.ensure_dirs().expect("ensure dirs");
    assert!(fresh_paths.cfg_dir().is_dir());
    assert!(fresh_paths.plugin_config_dir().is_dir());
    assert!(fresh_paths.logs_dir().is_dir());
}

#[test]
fn app_paths_env_override() {
    let home = TempHome::new().expect("home");
    let env_home = home.path("env-home");
    std::env::set_var(AppPaths::HOME_ENV, &env_home);
    let resolved = AppPaths::resolve(None).expect("resolve env");
    std::env::remove_var(AppPaths::HOME_ENV);
    assert_eq!(resolved.home(), env_home.as_path());
}
