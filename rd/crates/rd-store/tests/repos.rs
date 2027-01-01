use std::collections::BTreeMap;

use rd_config::AppPaths;
use rd_core::testkit::TempHome;
use rd_core::{
    Account, AccountError, AccountGroup, AccountId, AccountInfo, AccountReference, AccountType,
    ArchiveInfo, Availability, ConditionalSkipReason, CrawledLink, CrawledPackage,
    CrawledPackageKind, DomainRule, DownloadLink, DownloadPackage, ExtractionStatus,
    FinalLinkState, HashInfo, HashKind, HosterRule, HosterRuleMode, LinkCrawlerRule,
    LinkFilterRule, LinkId, LinkOrigin, LinkStatus, LinkStatusInfo, PackageId, PackagizerRule,
    PluginId, Priority, RuleId, SkipReason, UrlProtection, WaitingCause,
};
use rd_store::{AccountRecord, CaptchaOutcome, DownloadHistoryRow, LinkRecord, Store};
use serde_json::{json, Value};

fn open(home: &TempHome) -> Store {
    Store::open(&AppPaths::from_home(home.root())).expect("open store")
}

#[test]
fn download_link_full_field_roundtrip_and_ranges() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let pkg = DownloadPackage::new(PackageId(100), "Full", "/data", 0, 50);
    store.upsert_package(&pkg).unwrap();

    let mut props = BTreeMap::new();
    props.insert(
        "requestHeaders".to_owned(),
        json!({"User-Agent": "rd-test"}),
    );
    props.insert("plugin:demo:flag".to_owned(), json!(true));
    let mut link = DownloadLink::new(
        LinkId(200),
        PackageId(100),
        "https://example.com/protected/file.zip",
        PluginId::hoster("example.com"),
        111,
    );
    link.url_origin = Some("https://origin.example/".to_owned());
    link.url_container = Some("https://container.example/".to_owned());
    link.url_content = Some("https://content.example/".to_owned());
    link.url_referrer = Some("https://ref.example/".to_owned());
    link.url_custom = Some("custom-value".to_owned());
    link.url_protection = UrlProtection::ProtectedContainer;
    link.name = "file.zip".to_owned();
    link.forced_filename = Some("forced.zip".to_owned());
    link.final_filename = Some("final.zip".to_owned());
    link.hoster = "example.com".to_owned();
    link.size = Some(10_000);
    link.verified_size = Some(10_000);
    link.bytes_loaded = 4_000;
    link.status = LinkStatus::ERROR_RETRY | LinkStatus::ERROR_CAPTCHA;
    link.status_info = LinkStatusInfo {
        value: 2,
        retry_count: 3,
        status_text: Some("waiting".to_owned()),
        error_message: Some("temporary".to_owned()),
    };
    link.final_state = Some(FinalLinkState::FinishedChecksum(HashKind::Sha256));
    link.availability = Availability::Online;
    link.priority = Priority::High;
    link.enabled = false;
    link.resumeable = Some(false);
    link.chunks = 4;
    link.chunks_progress = vec![100, 200, 0, 400];
    link.speed_limit = 2048;
    link.hash_info = Some(HashInfo {
        kind: HashKind::Sha256,
        hex: "abc123".to_owned(),
        trustworthy: true,
        forced: true,
    });
    link.archive = Some(ArchiveInfo {
        id: Some(7),
        auto_extract: true,
        passwords: vec!["pw".to_owned(), "pw2".to_owned()],
    });
    link.extraction_status = Some(ExtractionStatus::Successful);
    link.comment = Some("a comment".to_owned());
    link.download_password = Some("download-secret".to_owned());
    link.properties = props;
    link.created = 222;
    link.modified = 333;
    link.finished_at = Some(444);
    link.skip_reason = Some(SkipReason::Captcha);
    link.conditional_skip = Some(ConditionalSkipReason::Waiting {
        cause: WaitingCause::IpBlocked,
        timeout_ts: 999,
        message: Some("blocked".to_owned()),
    });

    let record = LinkRecord {
        link: link.clone(),
        resume_ranges: Some(vec![(0, 100), (200, 300)]),
        position: 0,
    };
    store.upsert_link_record(&record).unwrap();

    let got = store.get_link_record(LinkId(200)).unwrap().expect("link");
    assert_eq!(got.position, 0);
    assert_eq!(got.resume_ranges, Some(vec![(0, 100), (200, 300)]));
    let got_link = &got.link;
    assert_eq!(got_link.id, link.id);
    assert_eq!(got_link.package_id, link.package_id);
    assert_eq!(got_link.url, link.url);
    assert_eq!(got_link.url_origin, link.url_origin);
    assert_eq!(got_link.url_container, link.url_container);
    assert_eq!(got_link.url_content, link.url_content);
    assert_eq!(got_link.url_referrer, link.url_referrer);
    assert_eq!(got_link.url_custom, link.url_custom);
    assert_eq!(got_link.url_protection, link.url_protection);
    assert_eq!(got_link.name, link.name);
    assert_eq!(got_link.forced_filename, link.forced_filename);
    assert_eq!(got_link.final_filename, link.final_filename);
    assert_eq!(got_link.hoster, link.hoster);
    assert_eq!(got_link.plugin_id, link.plugin_id);
    assert_eq!(got_link.size, link.size);
    assert_eq!(got_link.verified_size, link.verified_size);
    assert_eq!(got_link.bytes_loaded, link.bytes_loaded);
    assert_eq!(got_link.status, link.status);
    assert_eq!(got_link.status_info, link.status_info);
    assert_eq!(got_link.final_state, link.final_state);
    assert_eq!(got_link.availability, link.availability);
    assert_eq!(got_link.priority, link.priority);
    assert_eq!(got_link.enabled, link.enabled);
    assert_eq!(got_link.resumeable, link.resumeable);
    assert_eq!(got_link.chunks, link.chunks);
    assert_eq!(got_link.chunks_progress, link.chunks_progress);
    assert_eq!(got_link.speed_limit, link.speed_limit);
    assert_eq!(got_link.hash_info, link.hash_info);
    assert_eq!(got_link.archive, link.archive);
    assert_eq!(got_link.extraction_status, link.extraction_status);
    assert_eq!(got_link.comment, link.comment);
    assert_eq!(got_link.download_password, link.download_password);
    assert_eq!(got_link.properties, link.properties);
    assert_eq!(got_link.created, link.created);
    assert_eq!(got_link.modified, link.modified);
    assert_eq!(got_link.finished_at, link.finished_at);
    assert_eq!(got_link.skip_reason, link.skip_reason);
    assert_eq!(got_link.conditional_skip, link.conditional_skip);

    // Secrets are sealed at rest.
    let raw = rusqlite::Connection::open(home.state_db()).unwrap();
    let (raw_url, raw_pw): (String, String) = raw
        .query_row(
            "SELECT url, download_password FROM download_links WHERE id = 200",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(raw_url.starts_with("rdsec1:"));
    assert!(!raw_url.contains("protected"));
    assert!(raw_pw.starts_with("rdsec1:"));
    assert!(!raw_pw.contains("download-secret"));

    // Plain `upsert_link` update preserves position and ranges.
    let mut updated = link.clone();
    updated.comment = Some("updated".to_owned());
    updated.resumeable = None;
    store.upsert_link(&updated).unwrap();
    let got = store.get_link_record(LinkId(200)).unwrap().expect("link");
    assert_eq!(got.link.comment.as_deref(), Some("updated"));
    assert_eq!(got.link.resumeable, None);
    assert_eq!(got.resume_ranges, Some(vec![(0, 100), (200, 300)]));
    assert_eq!(got.position, 0);

    // Progress update normalizes ranges and updates fields.
    store
        .update_link_progress(
            LinkId(200),
            350,
            LinkStatus::ERROR_DOWNLOAD_INCOMPLETE,
            Some(&[(200, 300), (0, 50), (50, 100), (100, 150)]),
        )
        .unwrap();
    let got = store.get_link_record(LinkId(200)).unwrap().expect("link");
    assert_eq!(got.link.bytes_loaded, 350);
    assert_eq!(got.link.status, LinkStatus::ERROR_DOWNLOAD_INCOMPLETE);
    assert_eq!(got.resume_ranges, Some(vec![(0, 150), (200, 300)]));
    assert_eq!(
        store.get_link_resume_ranges(LinkId(200)).unwrap(),
        Some(vec![(0, 150), (200, 300)])
    );

    // Second link appends and reorder rewrites dense positions.
    let mut second = DownloadLink::new(
        LinkId(201),
        PackageId(100),
        "https://example.com/second",
        PluginId::hoster("example.com"),
        555,
    );
    second.name = "second".to_owned();
    store.upsert_link(&second).unwrap();
    let mut listed = store.list_links_by_package(PackageId(100)).unwrap();
    assert_eq!(
        listed.iter().map(|l| l.id).collect::<Vec<_>>(),
        vec![LinkId(200), LinkId(201)]
    );
    store
        .reorder_links(PackageId(100), &[LinkId(201), LinkId(200)])
        .unwrap();
    listed = store.list_links_by_package(PackageId(100)).unwrap();
    assert_eq!(
        listed.iter().map(|l| l.id).collect::<Vec<_>>(),
        vec![LinkId(201), LinkId(200)]
    );
    let rec = store.get_link_record(LinkId(201)).unwrap().unwrap();
    assert_eq!(rec.position, 0);
    assert_eq!(store.list_all_links().unwrap().len(), 2);

    store.delete_link(LinkId(201)).unwrap();
    assert!(store.get_link(LinkId(201)).unwrap().is_none());
    store.delete_package(PackageId(100)).unwrap();
    assert!(store.get_link(LinkId(200)).unwrap().is_none());
}

#[test]
fn packages_roundtrip_order_and_reorder() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let mut a = DownloadPackage::new(PackageId(1), "A", "/a", 0, 10);
    a.comment = Some("first".to_owned());
    a.priority = Priority::Highest;
    a.expanded = false;
    a.enabled = false;
    a.sorter_id = Some("SORT_ASC.name".to_owned());
    let b = DownloadPackage::new(PackageId(2), "B", "/b", 1, 20);
    let c = DownloadPackage::new(PackageId(3), "C", "/c", 2, 30);
    store.upsert_package(&c).unwrap();
    store.upsert_package(&a).unwrap();
    store.upsert_package(&b).unwrap();
    let listed = store.list_packages().unwrap();
    assert_eq!(
        listed.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![PackageId(1), PackageId(2), PackageId(3)]
    );
    assert_eq!(listed[0].name, "A");
    assert_eq!(listed[0].comment.as_deref(), Some("first"));
    assert_eq!(listed[0].priority, Priority::Highest);
    assert!(!listed[0].expanded);
    assert!(!listed[0].enabled);
    assert_eq!(listed[0].sorter_id.as_deref(), Some("SORT_ASC.name"));
    assert_eq!(listed[0].order, 0);
    store
        .reorder_packages(&[PackageId(3), PackageId(1), PackageId(2)])
        .unwrap();
    let listed = store.list_packages().unwrap();
    assert_eq!(
        listed.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![PackageId(3), PackageId(1), PackageId(2)]
    );
    assert_eq!(
        listed.iter().map(|p| p.order).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
}

#[test]
fn crawled_roundtrip_and_crud() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let mut pkg = CrawledPackage::new(
        PackageId(10),
        "Crawl Pkg",
        CrawledPackageKind::Various,
        2,
        100,
    );
    pkg.comment = Some("c".to_owned());
    pkg.download_folder = Some("/dl".to_owned());
    pkg.priority = Priority::Low;
    pkg.expanded = false;
    pkg.enabled = false;
    pkg.sorter_id = Some("SORT_DESC.name".to_owned());
    pkg.modified = 150;
    pkg.properties.insert("key".to_owned(), json!("value"));
    store.upsert_crawled_package(&pkg).unwrap();

    let mut props = BTreeMap::new();
    props.insert("legacy.uid".to_owned(), json!(42));
    let mut link = CrawledLink::new(
        LinkId(20),
        "https://example.com/crawled.bin",
        PluginId::decrypter("example"),
        200,
    );
    link.package_id = Some(PackageId(10));
    link.url_origin = Some("https://origin.example/".to_owned());
    link.url_container = Some("https://container.example/".to_owned());
    link.name = "crawled.bin".to_owned();
    link.hoster = "example.com".to_owned();
    link.availability = Availability::Online;
    link.size = Some(4096);
    link.enabled = false;
    link.origin = Some(LinkOrigin::Clipboard);
    link.origin_details = Some(json!({"source": "clip"}));
    link.archive = Some(ArchiveInfo {
        id: None,
        auto_extract: true,
        passwords: vec!["pw".to_owned()],
    });
    link.properties = props;
    link.created = 201;
    link.modified = 202;
    store.upsert_crawled_link(&link).unwrap();

    let pkgs = store.list_crawled_packages().unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "Crawl Pkg");
    assert_eq!(pkgs[0].kind, CrawledPackageKind::Various);
    assert_eq!(pkgs[0].comment.as_deref(), Some("c"));
    assert_eq!(pkgs[0].download_folder.as_deref(), Some("/dl"));
    assert_eq!(pkgs[0].priority, Priority::Low);
    assert!(!pkgs[0].expanded);
    assert!(!pkgs[0].enabled);
    assert_eq!(pkgs[0].order, 2);
    assert_eq!(pkgs[0].sorter_id.as_deref(), Some("SORT_DESC.name"));
    assert_eq!(pkgs[0].properties.get("key"), Some(&json!("value")));
    assert_eq!(pkgs[0].created, 100);
    assert_eq!(pkgs[0].modified, 150);

    let links = store.list_crawled_links_by_package(PackageId(10)).unwrap();
    assert_eq!(links.len(), 1);
    let got = &links[0];
    assert_eq!(got.id, LinkId(20));
    assert_eq!(got.package_id, Some(PackageId(10)));
    assert_eq!(got.url, link.url);
    assert_eq!(got.url_origin, link.url_origin);
    assert_eq!(got.url_container, link.url_container);
    assert_eq!(got.name, link.name);
    assert_eq!(got.hoster, link.hoster);
    assert_eq!(got.plugin_id, link.plugin_id);
    assert_eq!(got.availability, link.availability);
    assert_eq!(got.size, link.size);
    assert_eq!(got.enabled, link.enabled);
    assert_eq!(got.origin, link.origin);
    assert_eq!(got.origin_details, link.origin_details);
    assert_eq!(got.archive, link.archive);
    assert_eq!(got.properties, link.properties);
    assert_eq!(got.created, link.created);
    assert_eq!(got.modified, link.modified);
    assert_eq!(store.list_crawled_links().unwrap().len(), 1);

    store.delete_crawled_link(LinkId(20)).unwrap();
    assert!(store.list_crawled_links().unwrap().is_empty());
    store.delete_crawled_package(PackageId(10)).unwrap();
    assert!(store.list_crawled_packages().unwrap().is_empty());
}

#[test]
fn accounts_roundtrip_with_sealed_secrets() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    let account = Account {
        id: AccountId(300),
        hoster: "example.com".to_owned(),
        username: "alice".to_owned(),
        enabled: true,
        info: AccountInfo {
            hoster: "example.com".to_owned(),
            account_type: AccountType::Premium,
            valid: true,
            error: AccountError::TempDisabled,
            error_string: Some("wait".to_owned()),
            status_string: Some("ok".to_owned()),
            traffic_left: Some(1234),
            traffic_max: Some(50_000),
            traffic_refill: true,
            traffic_reset_time: Some(9_999),
            valid_until: Some(8_888),
            tmp_disabled_until: Some(7_777),
            max_simultaneous_downloads: Some(3),
            concurrent_use_possible: false,
            account_balance: Some(1.5),
            balance_currency: Some("EUR".to_owned()),
            supported_hosts: vec!["example.com".to_owned(), "mirror.example.com".to_owned()],
            last_checked: Some(6_666),
        },
        properties: BTreeMap::from([("legacy.id".to_owned(), json!(5))]),
        created: 100,
        modified: 200,
    };
    let record = AccountRecord::new(account.clone(), "p@ssw0rd", Some("cookie=1"));
    store.upsert_account(&record).unwrap();

    let got = store.get_account(AccountId(300)).unwrap().expect("account");
    assert_eq!(got.account.id, account.id);
    assert_eq!(got.account.hoster, account.hoster);
    assert_eq!(got.account.username, account.username);
    assert!(got.account.enabled);
    assert_eq!(
        serde_json::to_value(&got.account.info).unwrap(),
        serde_json::to_value(&account.info).unwrap()
    );
    assert_eq!(got.account.properties, account.properties);
    assert_eq!(got.account.created, account.created);
    assert_eq!(got.account.modified, account.modified);
    assert_eq!(got.password.expose_secret(), "p@ssw0rd");
    assert_eq!(
        got.cookies.as_ref().map(|c| c.expose_secret().to_owned()),
        Some("cookie=1".to_owned())
    );

    let raw = rusqlite::Connection::open(home.state_db()).unwrap();
    let (raw_pw, raw_cookies): (String, String) = raw
        .query_row(
            "SELECT password, cookies FROM accounts WHERE id = 300",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(raw_pw.starts_with("rdsec1:"));
    assert!(!raw_pw.contains("p@ssw0rd"));
    assert!(raw_cookies.starts_with("rdsec1:"));
    assert!(!raw_cookies.contains("cookie=1"));

    // Unlimited traffic roundtrip.
    let mut unlimited = account.clone();
    unlimited.id = AccountId(301);
    unlimited.username = "bob".to_owned();
    unlimited.info.traffic_left = None;
    unlimited.info.error = AccountError::None;
    store
        .upsert_account(&AccountRecord::new(
            unlimited.clone(),
            "pw2",
            None::<String>,
        ))
        .unwrap();
    let got_unlimited = store.get_account(AccountId(301)).unwrap().unwrap();
    assert_eq!(got_unlimited.account.info.traffic_left, None);
    assert_eq!(got_unlimited.account.info.error, AccountError::None);
    assert!(got_unlimited.cookies.is_none());

    assert_eq!(store.list_accounts().unwrap().len(), 2);
    let by_login = store
        .get_account_by_login("example.com", "alice")
        .unwrap()
        .expect("login lookup");
    assert_eq!(by_login.account.id, AccountId(300));
    store.delete_account(AccountId(300)).unwrap();
    assert!(store.get_account(AccountId(300)).unwrap().is_none());
}

#[test]
fn rules_crud_for_all_rule_tables() {
    let home = TempHome::new().expect("home");
    let store = open(&home);

    // Packagizer
    let pkg_rule = PackagizerRule {
        id: RuleId("pack-1".to_owned()),
        name: "Rule One".to_owned(),
        enabled: true,
        order: 2,
        conditions: vec![json!({"type": "HOSTER", "value": "example.com"})],
        actions: BTreeMap::from([("packageName".to_owned(), json!("Pkg"))]),
        stop_after_this_rule: true,
    };
    store.upsert_packagizer_rule(&pkg_rule).unwrap();
    let got = store
        .get_packagizer_rule(&RuleId("pack-1".to_owned()))
        .unwrap()
        .expect("packagizer");
    assert_eq!(
        serde_json::to_value(&got).unwrap(),
        serde_json::to_value(&pkg_rule).unwrap()
    );
    assert_eq!(store.list_packagizer_rules().unwrap().len(), 1);
    store
        .delete_packagizer_rule(&RuleId("pack-1".to_owned()))
        .unwrap();
    assert!(store.list_packagizer_rules().unwrap().is_empty());

    // Link filter
    let filter = LinkFilterRule {
        id: RuleId("filter-1".to_owned()),
        name: "Filter".to_owned(),
        enabled: true,
        accept: false,
        conditions: vec![json!({"type": "REGEX", "regex": ".*\\.tmp$"})],
        order: 1,
    };
    store.upsert_link_filter_rule(&filter).unwrap();
    let got_filter = store
        .get_link_filter_rule(&RuleId("filter-1".to_owned()))
        .unwrap()
        .expect("filter");
    assert_eq!(
        serde_json::to_value(&got_filter).unwrap(),
        serde_json::to_value(&filter).unwrap()
    );
    assert_eq!(store.list_link_filter_rules().unwrap().len(), 1);
    store
        .delete_link_filter_rule(&RuleId("filter-1".to_owned()))
        .unwrap();
    assert!(store.list_link_filter_rules().unwrap().is_empty());

    // Crawler rules ordered by position
    let mut crawler_a = LinkCrawlerRule {
        id: RuleId("crawl-b".to_owned()),
        name: "Crawler B".to_owned(),
        rule_type: "DEEPDECRYPT".to_owned(),
        pattern: "https?://example\\.com/.*".to_owned(),
        package_name_pattern: None,
        password_pattern: None,
        form_pattern: None,
        cookies: vec![],
        headers: BTreeMap::new(),
        property_patterns: BTreeMap::new(),
        max_decrypt_depth: 2,
        enabled: true,
        logging: false,
        update_cookies: false,
        submit_form: false,
    };
    let mut crawler_c = crawler_a.clone();
    crawler_c.id = RuleId("crawl-c".to_owned());
    crawler_c.name = "Crawler C".to_owned();
    crawler_a.enabled = false;
    store.upsert_crawler_rule(&crawler_c, 0).unwrap();
    store.upsert_crawler_rule(&crawler_a, 1).unwrap();
    let listed = store.list_crawler_rules().unwrap();
    assert_eq!(
        listed.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        vec!["Crawler C", "Crawler B"]
    );
    assert_eq!(
        serde_json::to_value(&listed[1]).unwrap(),
        serde_json::to_value(&crawler_a).unwrap()
    );
    let got_crawler = store
        .get_crawler_rule(&RuleId("crawl-c".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&got_crawler).unwrap(),
        serde_json::to_value(&crawler_c).unwrap()
    );
    store
        .delete_crawler_rule(&RuleId("crawl-b".to_owned()))
        .unwrap();
    assert_eq!(store.list_crawler_rules().unwrap().len(), 1);

    // Domain rules
    let mut domain = DomainRule {
        id: RuleId("15".to_owned()),
        domain_pattern: ".*example\\.com".to_owned(),
        account_pattern: Some(".*".to_owned()),
        plugin_pattern: None,
        filename_pattern: Some(".*\\.zip".to_owned()),
        enabled: true,
        max_simultaneous_downloads: 4,
        max_chunks: Some(8),
        allow_exceed_global_limit: true,
        position: 3,
    };
    store.upsert_domain_rule(&domain).unwrap();
    let got = store
        .get_domain_rule(&RuleId("15".to_owned()))
        .unwrap()
        .expect("domain");
    assert_eq!(
        serde_json::to_value(&got).unwrap(),
        serde_json::to_value(&domain).unwrap()
    );
    domain.enabled = false;
    store.upsert_domain_rule(&domain).unwrap();
    assert!(
        !store
            .get_domain_rule(&RuleId("15".to_owned()))
            .unwrap()
            .unwrap()
            .enabled
    );
    assert_eq!(store.list_domain_rules().unwrap().len(), 1);
    store.delete_domain_rule(&RuleId("15".to_owned())).unwrap();
    assert!(store.list_domain_rules().unwrap().is_empty());

    // Hoster rules with groups JSON
    let mut hoster = HosterRule {
        id: RuleId("21".to_owned()),
        hoster: "example.com".to_owned(),
        enabled: true,
        groups: vec![AccountGroup {
            name: "Premium".to_owned(),
            mode: HosterRuleMode::Order,
            refs: vec![AccountReference {
                enabled: true,
                account_id: Some(AccountId(300)),
                is_free: false,
            }],
        }],
        modified: 1234,
    };
    store.upsert_hoster_rule(&hoster).unwrap();
    let got = store
        .get_hoster_rule(&RuleId("21".to_owned()))
        .unwrap()
        .expect("hoster");
    assert_eq!(
        serde_json::to_value(&got).unwrap(),
        serde_json::to_value(&hoster).unwrap()
    );
    hoster.enabled = false;
    store.upsert_hoster_rule(&hoster).unwrap();
    assert!(
        !store
            .get_hoster_rule(&RuleId("21".to_owned()))
            .unwrap()
            .unwrap()
            .enabled
    );
    assert_eq!(store.list_hoster_rules().unwrap().len(), 1);
    store.delete_hoster_rule(&RuleId("21".to_owned())).unwrap();
    assert!(store.list_hoster_rules().unwrap().is_empty());
}

#[test]
fn captcha_stats_search_history_and_history_rows() {
    let home = TempHome::new().expect("home");
    let store = open(&home);
    store
        .record_captcha_attempt("example.com", "jac", CaptchaOutcome::Solved, 1200, 1000)
        .unwrap();
    store
        .record_captcha_attempt("example.com", "jac", CaptchaOutcome::Solved, 800, 2000)
        .unwrap();
    store
        .record_captcha_attempt("example.com", "jac", CaptchaOutcome::TimedOut, 30_000, 3000)
        .unwrap();
    store
        .record_captcha_attempt("other.com", "dialog", CaptchaOutcome::Failed, 500, 4000)
        .unwrap();
    store
        .increment_captcha_stats("example.com", "jac", 1, 2, 0, 100, Some(5000))
        .unwrap();
    let stats = store.list_captcha_stats().unwrap();
    assert_eq!(stats.len(), 2);
    let jac = stats
        .iter()
        .find(|s| s.hoster == "example.com" && s.solver == "jac")
        .unwrap();
    assert_eq!(jac.solved, 3);
    assert_eq!(jac.failed, 2);
    assert_eq!(jac.timed_out, 1);
    assert_eq!(jac.total_ms, 1200 + 800 + 30_000 + 100);
    assert_eq!(jac.last_attempt, Some(5000));
    let dialog = stats
        .iter()
        .find(|s| s.hoster == "other.com" && s.solver == "dialog")
        .unwrap();
    assert_eq!(dialog.failed, 1);

    store.record_search_at("downloads", "report", 100).unwrap();
    store.record_search_at("downloads", "movie", 200).unwrap();
    store.record_search_at("downloads", "report", 300).unwrap();
    store.record_search_at("linkgrabber", "x", 400).unwrap();
    store.record_search("downloads", "fresh").unwrap();
    let list = store.list_search_history("downloads", 10).unwrap();
    assert_eq!(list[0], "fresh");
    assert_eq!(&list[1..3], &["report".to_owned(), "movie".to_owned()]);
    assert_eq!(
        store.list_search_history("downloads", 1).unwrap(),
        vec!["fresh".to_owned()]
    );
    assert!(store
        .list_search_history("downloads", 0)
        .unwrap()
        .is_empty());
    assert_eq!(
        store.list_search_history("linkgrabber", 10).unwrap(),
        vec!["x".to_owned()]
    );

    let row = DownloadHistoryRow {
        link_id: Some(LinkId(7)),
        package_name: Some("Pkg".to_owned()),
        name: "done.bin".to_owned(),
        url: Some("https://example.com/done.bin".to_owned()),
        hoster: Some("example.com".to_owned()),
        size: Some(100),
        bytes_loaded: Some(100),
        final_state: "finished".to_owned(),
        duration_ms: Some(2500),
        finished_at: 999,
    };
    store.insert_download_history(&row).unwrap();
    let history = store.list_download_history(10).unwrap();
    assert_eq!(history, vec![row]);
    assert!(history[0].link_id.is_some());
    let _ = Value::Null;
}
