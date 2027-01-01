use std::sync::Arc;

use rd_automation::{
    BooleanFilter, LinkFilterRule, MatchType, PackagizerRule, RegexFilter, RuleCondition,
};
use rd_config::{AppPaths as ConfigPaths, ConfigService};
use rd_core::{
    CrawledLink, LinkFilterHook, LinkId, LinkOrigin, PackagizerContext, PackagizerHook,
    PackagizerOutcome, PluginId, RuleId,
};
use rd_store::Store;
use serde_json::json;

fn temp_store() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().unwrap();
    let paths = ConfigPaths::from_home(dir.path().to_path_buf());
    let store = Store::open(&paths).unwrap();
    (dir, Arc::new(store))
}

fn bad_packagizer_rule() -> PackagizerRule {
    PackagizerRule {
        id: RuleId("broken-rule".into()),
        name: "Broken".into(),
        conditions: RuleCondition {
            filename: RegexFilter {
                enabled: true,
                match_type: MatchType::Contains,
                regex: "(".into(),
                use_regex: true,
            },
            ..RuleCondition::default()
        },
        ..PackagizerRule::default()
    }
}

fn custom_rule(id: &str) -> PackagizerRule {
    PackagizerRule {
        id: RuleId(id.into()),
        name: id.into(),
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        ..PackagizerRule::default()
    }
}

fn deny_filter(id: &str) -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(id.into()),
        name: id.into(),
        accept: false,
        conditions: RuleCondition::default(),
        ..LinkFilterRule::default()
    }
}

#[test]
fn in_memory_seeds_defaults_and_is_idempotent() {
    let handle = rd_automation::PackagizerHandle::in_memory();
    let rules = handle.packagizer_rules();
    let pack_ids: Vec<&str> = rules.iter().map(|r| r.id.0.as_str()).collect();
    assert_eq!(
        pack_ids,
        vec![
            "DisableRevFilesPackageRule",
            "DisableParFilesPackageRule",
            "SubFolderByPackageRule",
            "SubFolderByPluginRule"
        ]
    );
    assert_eq!(handle.link_filter_rules().len(), 4);
    assert!(!handle.seed_defaults().unwrap());
    assert!(handle.packagizer_enabled());
    assert!(handle.link_filter_enabled());
}

#[test]
fn store_roundtrip_preserves_rules_order_and_broken_flags() {
    let (_dir, store) = temp_store();
    let handle = rd_automation::PackagizerHandle::open(Arc::clone(&store)).unwrap();
    let mut rules = vec![custom_rule("first"), bad_packagizer_rule()];
    rules.extend(handle.packagizer_rules());
    handle.set_packagizer_rules(rules).unwrap();
    let mut filters = vec![deny_filter("deny-all")];
    filters.extend(handle.link_filter_rules());
    handle.set_link_filter_rules(filters).unwrap();

    // Reopen from the same store: array order and custom rules persist.
    let reopened = rd_automation::PackagizerHandle::open(Arc::clone(&store)).unwrap();
    let saved = reopened.packagizer_rules();
    assert_eq!(saved[0].id, RuleId("first".into()));
    assert_eq!(saved[1].id, RuleId("broken-rule".into()));
    assert!(saved[1].broken);
    assert!(!saved[1].enabled);
    assert!(saved.iter().any(|r| r.id.0 == "SubFolderByPackageRule"));
    let filters = reopened.link_filter_rules();
    assert_eq!(filters[0].id, RuleId("deny-all".into()));
    assert!(filters.iter().any(|r| r.id.0 == "OfflineView"));

    // Delete a rule and verify removal is persisted.
    let mut only_custom = reopened
        .packagizer_rules()
        .into_iter()
        .filter(|r| r.id.0 != "first")
        .collect::<Vec<_>>();
    only_custom.push(custom_rule("new-one"));
    reopened.set_packagizer_rules(only_custom).unwrap();
    let third = rd_automation::PackagizerHandle::open(Arc::clone(&store)).unwrap();
    let ids: Vec<String> = third
        .packagizer_rules()
        .into_iter()
        .map(|r| r.id.0)
        .collect();
    assert!(!ids.iter().any(|id| id == "first"));
    assert!(ids.iter().any(|id| id == "new-one"));
    assert_eq!(ids.last().map(String::as_str), Some("new-one"));
}

#[test]
fn empty_rule_ids_are_assigned_and_persisted() {
    let (_dir, store) = temp_store();
    let handle = rd_automation::PackagizerHandle::open(Arc::clone(&store)).unwrap();
    let mut rule = custom_rule("");
    rule.id = RuleId::default();
    handle
        .set_packagizer_rules(vec![rule, bad_packagizer_rule()])
        .unwrap();
    let reopened = rd_automation::PackagizerHandle::open(store).unwrap();
    let rules = reopened.packagizer_rules();
    assert!(rules.iter().all(|r| !r.id.0.is_empty()));
    assert!(rules.iter().any(|r| r.id.0.starts_with("rule-")));
}

#[test]
fn config_enable_flags_default_true_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let paths = ConfigPaths::from_home(dir.path().to_path_buf());
    let config = Arc::new(ConfigService::open(paths).unwrap());
    let handle = rd_automation::PackagizerHandle::in_memory().with_config(Arc::clone(&config));
    assert!(handle.packagizer_enabled());
    assert!(handle.link_filter_enabled());

    handle.set_packagizer_enabled(false).unwrap();
    handle.set_link_filter_enabled(false).unwrap();
    assert!(!handle.packagizer_enabled());
    assert!(!handle.link_filter_enabled());
    assert!(!config.get_key(&rd_config::keys::packagizer::PACKAGIZER_ENABLED));
    assert!(!config.get_key(&rd_config::keys::linkfilter::LINK_FILTER_ENABLED));

    let second = rd_automation::PackagizerHandle::in_memory().with_config(Arc::clone(&config));
    assert!(!second.packagizer_enabled());
    assert!(!second.link_filter_enabled());
}

#[test]
fn handle_hooks_forward_to_engines_and_respect_enable_flags() {
    let handle = rd_automation::PackagizerHandle::in_memory();
    let mut link = CrawledLink::new(
        LinkId(1),
        "https://example.com/a.bin",
        PluginId::hoster("example.com"),
        0,
    );
    link.name = "a.bin".into();
    let ctx = PackagizerContext {
        origin: Some(LinkOrigin::Clipboard),
        package_name: Some("Pkg".into()),
        ..PackagizerContext::default()
    };
    let hook: &dyn PackagizerHook = &handle;
    let outcome = hook.run_by_url(&mut link, &ctx);
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: false });
    let dpi = rd_automation::props::desired_package_info(&link);
    assert_eq!(dpi.download_folder.as_deref(), Some("Pkg"));
    assert_eq!(ctx.package_name.as_deref(), Some("Pkg"));

    let mut filtered = CrawledLink::new(
        LinkId(2),
        "https://example.com/deny.bin",
        PluginId::hoster("example.com"),
        0,
    );
    filtered.name = "deny.bin".into();
    let filter_hook: &dyn LinkFilterHook = &handle;
    assert!(filter_hook.drop_by_url(&filtered).is_none());
    handle
        .set_link_filter_rules(vec![deny_filter("deny-all")])
        .unwrap();
    assert!(filter_hook.drop_by_url(&filtered).is_some());

    handle.set_link_filter_enabled(false).unwrap();
    assert!(filter_hook.drop_by_url(&filtered).is_none());

    handle.set_packagizer_enabled(false).unwrap();
    let mut second = CrawledLink::new(
        LinkId(3),
        "https://example.com/b.bin",
        PluginId::hoster("example.com"),
        0,
    );
    second.name = "b.bin".into();
    assert_eq!(
        hook.run_by_url(&mut second, &ctx),
        PackagizerOutcome::Unmatched
    );
}

#[test]
fn default_download_folder_tag_skips_subfolder_rule() {
    let handle = rd_automation::PackagizerHandle::in_memory_with_default_folder(
        "/downloads/<jd:packagename>/",
    );
    assert!(!handle
        .packagizer_rules()
        .iter()
        .any(|r| r.id.0 == "SubFolderByPackageRule"));
    let mut link = CrawledLink::new(
        LinkId(1),
        "https://example.com/a.bin",
        PluginId::hoster("example.com"),
        0,
    );
    link.name = "a.bin".into();
    let mut ctx = PackagizerContext {
        package_name: Some("Pkg".into()),
        ..PackagizerContext::default()
    };
    handle
        .packagizer_engine()
        .apply_rules(&mut link, &mut ctx, false);
    assert!(rd_automation::props::desired_package_info(&link)
        .download_folder
        .is_none());
}

#[test]
fn events_through_handle_when_disabled_only_after() {
    let bus = rd_core::EventBus::shared_default();
    let mut rx = bus.subscribe();
    let handle = rd_automation::PackagizerHandle::in_memory()
        .with_event_bus(Arc::clone(&bus))
        .with_env(std::collections::BTreeMap::from([(
            "FOO".to_owned(),
            "bar".to_owned(),
        )]))
        .with_global_properties(std::collections::BTreeMap::from([(
            "g".to_owned(),
            json!("v"),
        )]));
    let rule = PackagizerRule {
        id: RuleId("env".into()),
        name: "env".into(),
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: rd_automation::PackagizerActions {
            comment: Some("<jd:env:foo/>-<jd:globprop:g/>".into()),
            ..rd_automation::PackagizerActions::default()
        },
        ..PackagizerRule::default()
    };
    handle.set_packagizer_rules(vec![rule]).unwrap();
    let mut link = CrawledLink::new(
        LinkId(1),
        "https://example.com/a.bin",
        PluginId::hoster("example.com"),
        0,
    );
    link.name = "a.bin".into();
    let ctx = PackagizerContext::default();
    let hook: &dyn PackagizerHook = &handle;
    hook.run_by_url(&mut link, &ctx);
    assert_eq!(
        rd_automation::props::string_prop(&link, rd_automation::props::COMMENT).as_deref(),
        Some("bar-v")
    );

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev.topic.clone());
    }
    assert_eq!(events, vec!["packagizer.before", "packagizer.after"]);

    handle.set_packagizer_enabled(false).unwrap();
    hook.run_by_url(&mut link, &ctx);
    let mut disabled_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        disabled_events.push(ev.topic.clone());
    }
    assert_eq!(disabled_events, vec!["packagizer.after"]);
}
