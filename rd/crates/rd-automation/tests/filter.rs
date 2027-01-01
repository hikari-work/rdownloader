use rd_automation::filter::rule::{quick_filter_counts, seed_filter_defaults};
use rd_automation::{
    BooleanMatchType, BooleanStatusFilter, FilterMatchType, LinkFilterEngine, LinkFilterRule,
    MatchType, OnlineStatus, OnlineStatusFilter, RegexFilter, RuleCondition,
};
use rd_core::{Availability, CrawledLink, LinkFilterHook, LinkId, PluginId, RuleId};
use serde_json::json;

fn link(name: &str, url: &str, host: &str) -> CrawledLink {
    let mut l = CrawledLink::new(LinkId(1), url, PluginId::hoster(host), 0);
    l.name = name.to_owned();
    l.hoster = host.to_owned();
    l
}

fn regex_cond(field: &str, pattern: &str) -> RuleCondition {
    let filter = RegexFilter {
        enabled: true,
        match_type: MatchType::Contains,
        regex: pattern.to_owned(),
        use_regex: false,
    };
    let mut cond = RuleCondition::default();
    match field {
        "filename" => cond.filename = filter,
        _ => panic!("unknown field"),
    }
    cond
}

fn filter_rule(id: &str, name: &str, accept: bool, conditions: RuleCondition) -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(id.into()),
        name: name.into(),
        accept,
        conditions,
        ..LinkFilterRule::default()
    }
}

#[test]
fn deny_rule_drops_by_url_and_file() {
    let engine = LinkFilterEngine::from_raw(vec![filter_rule(
        "deny-ads",
        "Block ads",
        false,
        regex_cond("filename", "ads"),
    )]);
    let ads = link("ads.pdf", "https://example.com/ads.pdf", "example.com");
    let ok = link(
        "report.pdf",
        "https://example.com/report.pdf",
        "example.com",
    );
    let decision = engine.drop_by_url(&ads).expect("denied");
    assert_eq!(decision.rule_id, RuleId("deny-ads".into()));
    assert_eq!(decision.rule_name, "Block ads");
    assert!(engine.drop_by_file(&ads).is_some());
    assert!(engine.drop_by_url(&ok).is_none());
    assert!(engine.drop_by_file(&ok).is_none());
}

#[test]
fn accept_exception_before_deny_stops_evaluation() {
    let engine = LinkFilterEngine::from_raw(vec![
        filter_rule("keep", "Keep", true, regex_cond("filename", "keep")),
        filter_rule("deny", "Deny all", false, RuleCondition::default()),
    ]);
    let keep = link("keep.pdf", "https://example.com/keep.pdf", "example.com");
    let other = link("other.pdf", "https://example.com/other.pdf", "example.com");
    assert!(engine.drop_by_url(&keep).is_none());
    assert!(engine.drop_by_file(&keep).is_none());
    assert!(engine.drop_by_url(&other).is_some());
    assert!(engine.drop_by_file(&other).is_some());
}

#[test]
fn post_linkcheck_conditions_only_drop_by_file() {
    let cond = RuleCondition {
        online_status: OnlineStatusFilter {
            enabled: true,
            match_type: FilterMatchType::Is,
            online_status: Some(OnlineStatus::Offline),
        },
        ..RuleCondition::default()
    };
    let engine = LinkFilterEngine::from_raw(vec![filter_rule("offline", "Offline", false, cond)]);
    let mut offline = link("x.bin", "https://example.com/x.bin", "example.com");
    offline.availability = Availability::Offline;
    assert!(engine.drop_by_url(&offline).is_none());
    assert_eq!(
        engine.drop_by_file(&offline).map(|d| d.rule_id),
        Some(RuleId("offline".into()))
    );
    let mut online = offline.clone();
    online.availability = Availability::Online;
    assert!(engine.drop_by_file(&online).is_none());
}

#[test]
fn negated_and_disabled_rules_never_drop_but_affect_views() {
    let mut negated = filter_rule("neg", "Negated", false, regex_cond("filename", "ads"));
    negated.negated = true;
    let negated_engine = LinkFilterEngine::from_raw(vec![negated]);
    let ads = link("ads.pdf", "https://example.com/ads.pdf", "example.com");
    assert!(negated_engine.drop_by_url(&ads).is_none());
    assert!(negated_engine.drop_by_file(&ads).is_none());
    // Negated view hides matching links: ads matches conditions, inverted => not visible.
    assert!(!negated_engine.view_matches("neg", &ads));
    let other = link("other.pdf", "https://example.com/other.pdf", "example.com");
    assert!(negated_engine.view_matches("neg", &other));

    let mut disabled = filter_rule("dis", "Disabled", false, RuleCondition::default());
    disabled.enabled = false;
    let engine = LinkFilterEngine::from_raw(vec![disabled]);
    assert!(engine.drop_by_url(&ads).is_none());
    assert!(engine.drop_by_file(&ads).is_none());
}

#[test]
fn broken_filter_rule_disabled_and_remaining_rules_run() {
    let bad = filter_rule(
        "bad",
        "Bad regex",
        false,
        RuleCondition {
            filename: RegexFilter {
                enabled: true,
                match_type: MatchType::Contains,
                regex: "[".into(),
                use_regex: true,
            },
            ..RuleCondition::default()
        },
    );
    let good = filter_rule("good", "Good", false, regex_cond("filename", "bad"));
    let engine = LinkFilterEngine::from_raw(vec![bad, good]);
    assert_eq!(engine.broken_rules().len(), 1);
    assert!(engine.rules()[0].broken);
    assert!(!engine.rules()[0].enabled);
    let bad_link = link("bad.pdf", "https://example.com/bad.pdf", "example.com");
    assert_eq!(
        engine.drop_by_url(&bad_link).map(|d| d.rule_id),
        Some(RuleId("good".into()))
    );
}

#[test]
fn manual_allow_marker_bypasses_drop_hooks() {
    let engine = LinkFilterEngine::from_raw(vec![filter_rule(
        "deny",
        "Deny all",
        false,
        RuleCondition::default(),
    )]);
    let mut allowed = link("a.pdf", "https://example.com/a.pdf", "example.com");
    allowed
        .properties
        .insert("matchingFilter".into(), json!("deny"));
    assert!(engine.drop_by_url(&allowed).is_none());
    assert!(engine.drop_by_file(&allowed).is_none());

    // Accept-rule marker does not stop post-check denies.
    let mut via_accept = allowed.clone();
    via_accept
        .properties
        .insert("matchingFilterAccept".into(), json!(true));
    assert!(engine.drop_by_file(&via_accept).is_some());
}

#[test]
fn builtin_views_exist_and_match_conditions() {
    let mut rules = Vec::new();
    assert!(seed_filter_defaults(&mut rules));
    let ids: Vec<&str> = rules.iter().map(|r| r.id.0.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "OfflineView",
            "DirectHTTPView",
            "DupesView",
            "LinkgrabberDupesView"
        ]
    );
    assert!(!seed_filter_defaults(&mut rules));
    let engine = LinkFilterEngine::new(Vec::new());
    assert!(engine.rule("OfflineView").is_some());
    assert!(engine.rule("DirectHTTPView").is_some());
    assert!(engine.rule("DupesView").is_some());
    assert!(engine.rule("LinkgrabberDupesView").is_some());

    let mut offline = link("x.bin", "https://example.com/x.bin", "example.com");
    offline.availability = Availability::Offline;
    assert!(engine.view_matches("OfflineView", &offline));
    let online = link("y.bin", "https://example.com/y.bin", "example.com");
    assert!(!engine.view_matches("OfflineView", &online));

    let mut dupe = link("z.bin", "https://example.com/z.bin", "example.com");
    dupe.properties
        .insert("dupe.downloadList".into(), json!(true));
    assert!(engine.view_matches("DupesView", &dupe));
    dupe.properties
        .insert("dupe.linkgrabber".into(), json!(true));
    assert!(engine.view_matches("LinkgrabberDupesView", &dupe));

    let mut rules = rd_automation::filter::rule::default_filter_rules();
    let direct = rules
        .iter_mut()
        .find(|r| r.id.0 == "DirectHTTPView")
        .expect("DirectHTTPView built-in");
    direct.enabled = true;
    let engine = LinkFilterEngine::from_raw(rules);
    let http = CrawledLink::new(
        LinkId(9),
        "https://direct.example/file.zip",
        PluginId::hoster("directhttp"),
        0,
    );
    assert!(engine.view_matches("DirectHTTPView", &http));
}

#[test]
fn quick_filter_counts_extensions_hosters_exceptions_and_filtered() {
    let engine = LinkFilterEngine::from_raw(vec![
        filter_rule("keep", "Keep", true, regex_cond("filename", "keep")),
        filter_rule("deny", "Block ads", false, regex_cond("filename", "ads")),
    ]);
    let links = vec![
        link("keep.pdf", "https://example.com/keep.pdf", "example.com"),
        link("ads.jpg", "https://example.com/ads.jpg", "example.com"),
        link("mystery", "https://other.com/mystery", "other.com"),
    ];
    let counts = quick_filter_counts(&engine, &links);
    assert_eq!(counts.total, 3);
    assert_eq!(counts.by_extension.get("pdf"), Some(&1));
    assert_eq!(counts.by_extension.get("jpg"), Some(&1));
    assert_eq!(counts.by_extension.get("others"), Some(&1));
    assert_eq!(counts.by_hoster.get("example.com"), Some(&2));
    assert_eq!(counts.by_hoster.get("other.com"), Some(&1));
    assert_eq!(counts.exceptions.get("Keep"), Some(&1));
    assert_eq!(counts.filtered_stuff, 1);
    assert_eq!(engine.filtered_stuff_count(&links), 1);
}

#[test]
fn traits_object_safe_and_dupes_filter() {
    let dyn_engine = LinkFilterEngine::from_raw(vec![filter_rule(
        "dup",
        "Dupes only",
        false,
        RuleCondition {
            dl_dupe: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsTrue,
            },
            ..RuleCondition::default()
        },
    )]);
    let hook: &dyn LinkFilterHook = &dyn_engine;
    let mut dupe = link("a.pdf", "https://example.com/a.pdf", "example.com");
    dupe.properties
        .insert("dupe.downloadList".into(), json!(true));
    let plain = link("b.pdf", "https://example.com/b.pdf", "example.com");
    assert!(hook.drop_by_url(&dupe).is_some());
    assert!(hook.drop_by_url(&plain).is_none());
}
