use std::collections::BTreeMap;
use std::sync::Arc;

use rd_automation::packagizer::engine::seed_packagizer_defaults;
use rd_automation::props;
use rd_automation::{
    expand_tags, expand_tags_for, BooleanFilter, BooleanMatchType, BooleanStatusFilter,
    FilesizeFilter, FiletypeFilter, FilterMatchType, MatchType, MoveToDownloadlistMode,
    OnlineStatus, OnlineStatusFilter, OriginFilter, PackagizerActions, PackagizerEngine,
    PackagizerRule, PluginStatus, PluginStatusFilter, RegexFilter, RuleCondition, SizeMatchType,
    TagContext, TagField, TypeMatchType,
};
use rd_core::{
    Availability, CrawledLink, EventBus, FixedClock, LinkId, LinkOrigin, PackagizerContext,
    PackagizerOutcome, PluginId, Priority, RuleId,
};
use serde_json::json;

fn base_link() -> CrawledLink {
    let mut link = CrawledLink::new(
        LinkId(1),
        "https://example.com/files/report.pdf",
        PluginId::hoster("example.com"),
        1000,
    );
    link.name = "report.pdf".to_owned();
    link.hoster = "example.com".to_owned();
    link.size = Some(1024);
    link.availability = Availability::Online;
    link.origin = Some(LinkOrigin::Clipboard);
    link
}

fn rule_with(conditions: RuleCondition) -> PackagizerRule {
    PackagizerRule {
        id: RuleId("test-rule".into()),
        name: "test rule".into(),
        actions: PackagizerActions {
            filename: Some("MATCHED".into()),
            ..PackagizerActions::default()
        },
        conditions,
        ..PackagizerRule::default()
    }
}

fn matches(
    conditions: RuleCondition,
    link: &CrawledLink,
    ctx: &PackagizerContext,
    after: bool,
) -> bool {
    let engine = PackagizerEngine::from_raw(vec![rule_with(conditions)]);
    let mut link = link.clone();
    let mut ctx = ctx.clone();
    engine.apply_rules(&mut link, &mut ctx, after);
    link.name == "MATCHED"
}

fn regex_filter(match_type: MatchType, regex: &str, use_regex: bool) -> RegexFilter {
    RegexFilter {
        enabled: true,
        match_type,
        regex: regex.to_owned(),
        use_regex,
    }
}

fn filename_rule(filter: RegexFilter) -> RuleCondition {
    RuleCondition {
        filename: filter,
        ..RuleCondition::default()
    }
}

#[test]
fn filename_matching_truth_table() {
    let link = base_link();
    let ctx = PackagizerContext::default();
    for (mt, pattern, use_regex, want) in [
        (MatchType::Contains, "report", false, true),
        (MatchType::Contains, "REPORT", false, true),
        (MatchType::Contains, "missing", false, false),
        (MatchType::ContainsNot, "report", false, false),
        (MatchType::ContainsNot, "missing", false, true),
        (MatchType::Equals, "report.pdf", false, true),
        (MatchType::Equals, "report", false, false),
        (MatchType::Equals, "*.pdf", false, true),
        (MatchType::Equals, "*.txt", false, false),
        (MatchType::Equals, "report.pd?", false, true),
        (MatchType::Equals, "report.p??", false, true),
        (MatchType::Equals, "a.b*", false, false),
        (MatchType::EqualsNot, "*.txt", false, true),
        (MatchType::EqualsNot, "*.pdf", false, false),
        (MatchType::Contains, r"^report\.pdf$", true, true),
        (MatchType::Equals, r"rep\w+\.pdf", true, true),
        (MatchType::Equals, r"(?-i)REPORT\.PDF", true, false),
        (MatchType::Contains, r"(?-i)report", true, true),
        (MatchType::Contains, r"report\.pdf", true, true),
        (MatchType::Contains, r"rep\w+\.pdf", true, true),
    ] {
        let cond = filename_rule(regex_filter(mt, pattern, use_regex));
        assert_eq!(
            matches(cond, &link, &ctx, false),
            want,
            "match type {mt:?} pattern {pattern:?} use_regex={use_regex}"
        );
    }
    // Disabled condition does not constrain.
    let mut disabled = regex_filter(MatchType::Contains, "nope", false);
    disabled.enabled = false;
    assert!(matches(filename_rule(disabled), &link, &ctx, false));
}

#[test]
fn filename_regex_inline_dotall_and_anchors() {
    let mut link = base_link();
    link.name = "a\nb.txt".to_owned();
    let ctx = PackagizerContext::default();
    assert!(matches(
        filename_rule(regex_filter(MatchType::Contains, "a.b", true)),
        &link,
        &ctx,
        false
    ));
    assert!(!matches(
        filename_rule(regex_filter(MatchType::Contains, "(?-s)a.b", true)),
        &link,
        &ctx,
        false
    ));
}

#[test]
fn package_comment_hoster_source_matching() {
    let link = base_link();
    let mut ctx = PackagizerContext {
        package_name: Some("My Package".into()),
        source_url: Some("https://origin.example/page/one".into()),
        origin: Some(LinkOrigin::Clipboard),
        ..PackagizerContext::default()
    };
    assert!(matches(
        RuleCondition {
            package_name: regex_filter(MatchType::Contains, "package", false),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    assert!(!matches(
        RuleCondition {
            package_name: regex_filter(MatchType::Contains, "other", false),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    let mut with_comment = link.clone();
    with_comment
        .properties
        .insert("comment".into(), json!("hello world"));
    assert!(matches(
        RuleCondition {
            comment: regex_filter(MatchType::Contains, "WORLD", false),
            ..RuleCondition::default()
        },
        &with_comment,
        &ctx,
        false
    ));
    assert!(matches(
        RuleCondition {
            hoster_url: regex_filter(MatchType::Contains, "example\\.com", true),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    assert!(!matches(
        RuleCondition {
            hoster_url: regex_filter(MatchType::Contains, "other", false),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    assert!(matches(
        RuleCondition {
            source_url: regex_filter(MatchType::Contains, "origin\\.example", true),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    // Hoster filter without host data fails pre-linkcheck (requiresHoster).
    let mut no_host = link.clone();
    no_host.hoster.clear();
    no_host.url = "file:///tmp/x".into();
    assert!(!matches(
        RuleCondition {
            hoster_url: regex_filter(MatchType::Contains, "example", false),
            ..RuleCondition::default()
        },
        &no_host,
        &ctx,
        false
    ));
    // Inverted hoster filter.
    assert!(matches(
        RuleCondition {
            hoster_url: regex_filter(MatchType::ContainsNot, "other", false),
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    ctx.package_name = None;
}

#[test]
fn size_filetype_online_origin_plugin_boolean_matching() {
    let link = base_link();
    let ctx = PackagizerContext::default();

    let size_between = RuleCondition {
        filesize: FilesizeFilter {
            enabled: true,
            from: 1000,
            to: 2000,
            match_type: SizeMatchType::Between,
        },
        ..RuleCondition::default()
    };
    assert!(matches(size_between.clone(), &link, &ctx, true));
    assert!(!matches(size_between, &link, &ctx, false));
    assert!(!matches(
        RuleCondition {
            filesize: FilesizeFilter {
                enabled: true,
                from: 0,
                to: 1000,
                match_type: SizeMatchType::Between,
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));
    assert!(matches(
        RuleCondition {
            filesize: FilesizeFilter {
                enabled: true,
                from: 0,
                to: 1000,
                match_type: SizeMatchType::NotBetween,
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));
    let mut unknown_size = link.clone();
    unknown_size.size = None;
    assert!(!matches(
        RuleCondition {
            filesize: FilesizeFilter {
                enabled: true,
                from: 0,
                to: i64::MAX,
                match_type: SizeMatchType::Between,
            },
            ..RuleCondition::default()
        },
        &unknown_size,
        &ctx,
        true
    ));

    let doc_filter = RuleCondition {
        filetype: FiletypeFilter {
            enabled: true,
            doc: true,
            match_type: TypeMatchType::Is,
            ..FiletypeFilter::default()
        },
        ..RuleCondition::default()
    };
    assert!(matches(doc_filter.clone(), &link, &ctx, true));
    assert!(!matches(doc_filter, &link, &ctx, false));
    assert!(matches(
        RuleCondition {
            filetype: FiletypeFilter {
                enabled: true,
                video: true,
                match_type: TypeMatchType::IsNot,
                ..FiletypeFilter::default()
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));
    assert!(matches(
        RuleCondition {
            filetype: FiletypeFilter {
                enabled: true,
                customs: "pdf,docx".into(),
                use_regex: false,
                ..FiletypeFilter::default()
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));
    assert!(matches(
        RuleCondition {
            filetype: FiletypeFilter {
                enabled: true,
                customs: "p(d|t)f".into(),
                use_regex: true,
                ..FiletypeFilter::default()
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));
    let mut no_ext = link.clone();
    no_ext.name = "README".into();
    assert!(!matches(
        RuleCondition {
            filetype: FiletypeFilter {
                enabled: true,
                video: true,
                match_type: TypeMatchType::IsNot,
                ..FiletypeFilter::default()
            },
            ..RuleCondition::default()
        },
        &no_ext,
        &ctx,
        true
    ));

    let online = RuleCondition {
        online_status: OnlineStatusFilter {
            enabled: true,
            match_type: FilterMatchType::Is,
            online_status: Some(OnlineStatus::Online),
        },
        ..RuleCondition::default()
    };
    assert!(matches(online.clone(), &link, &ctx, true));
    assert!(!matches(online, &link, &ctx, false));
    let offline = RuleCondition {
        online_status: OnlineStatusFilter {
            enabled: true,
            match_type: FilterMatchType::Is,
            online_status: Some(OnlineStatus::Offline),
        },
        ..RuleCondition::default()
    };
    assert!(!matches(offline.clone(), &link, &ctx, true));
    assert!(matches(
        RuleCondition {
            online_status: OnlineStatusFilter {
                enabled: true,
                match_type: FilterMatchType::IsNot,
                online_status: Some(OnlineStatus::Offline),
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        true
    ));

    let origin_is = RuleCondition {
        origin: OriginFilter {
            enabled: true,
            origins: vec![LinkOrigin::Clipboard],
            match_type: FilterMatchType::Is,
        },
        ..RuleCondition::default()
    };
    assert!(matches(origin_is.clone(), &link, &ctx, false));
    assert!(!matches(
        RuleCondition {
            origin: OriginFilter {
                enabled: true,
                origins: vec![LinkOrigin::Extension],
                match_type: FilterMatchType::Is,
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    assert!(matches(
        RuleCondition {
            origin: OriginFilter {
                enabled: true,
                origins: vec![LinkOrigin::Extension],
                match_type: FilterMatchType::IsNot,
            },
            ..RuleCondition::default()
        },
        &link,
        &ctx,
        false
    ));
    let mut no_origin = link.clone();
    no_origin.origin = None;
    assert!(!matches(
        RuleCondition {
            origin: OriginFilter {
                enabled: true,
                origins: vec![LinkOrigin::Extension],
                match_type: FilterMatchType::IsNot,
            },
            ..RuleCondition::default()
        },
        &no_origin,
        &PackagizerContext::default(),
        false
    ));

    // Plugin status flags from properties and plugin id.
    let plugin_rule = |status: PluginStatus, mt: FilterMatchType| RuleCondition {
        plugin_status: PluginStatusFilter {
            enabled: true,
            match_type: mt,
            plugin_status: Some(status),
        },
        ..RuleCondition::default()
    };
    assert!(!matches(
        plugin_rule(PluginStatus::Premium, FilterMatchType::Is),
        &link,
        &ctx,
        true
    ));
    let mut premium = link.clone();
    premium
        .properties
        .insert("plugin.premium".into(), json!(true));
    assert!(matches(
        plugin_rule(PluginStatus::Premium, FilterMatchType::Is),
        &premium,
        &ctx,
        true
    ));
    assert!(matches(
        plugin_rule(PluginStatus::Premium, FilterMatchType::IsNot),
        &link,
        &ctx,
        true
    ));

    let direct = CrawledLink::new(
        LinkId(2),
        "https://direct.example/file.zip",
        PluginId::hoster("directhttp"),
        0,
    );
    assert!(matches(
        plugin_rule(PluginStatus::NoDirectHttp, FilterMatchType::IsNot),
        &direct,
        &ctx,
        true
    ));
    assert!(!matches(
        plugin_rule(PluginStatus::NoDirectHttp, FilterMatchType::Is),
        &direct,
        &ctx,
        true
    ));
    assert!(matches(
        plugin_rule(PluginStatus::NoDirectHttp, FilterMatchType::Is),
        &link,
        &ctx,
        true
    ));

    // Boolean status filters.
    let enabled_true = RuleCondition {
        link_enabled: BooleanStatusFilter {
            enabled: true,
            match_type: BooleanMatchType::IsTrue,
        },
        ..RuleCondition::default()
    };
    assert!(matches(enabled_true.clone(), &link, &ctx, false));
    let mut disabled = link.clone();
    disabled.enabled = false;
    assert!(!matches(enabled_true, &disabled, &ctx, false));
    assert!(matches(
        RuleCondition {
            link_enabled: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsFalse,
            },
            ..RuleCondition::default()
        },
        &disabled,
        &ctx,
        false
    ));
    let mut dupe = link.clone();
    dupe.properties
        .insert("dupe.downloadList".into(), json!(true));
    assert!(matches(
        RuleCondition {
            dl_dupe: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsTrue,
            },
            ..RuleCondition::default()
        },
        &dupe,
        &ctx,
        true
    ));
    assert!(matches(
        RuleCondition {
            lg_dupe: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsFalse,
            },
            ..RuleCondition::default()
        },
        &dupe,
        &ctx,
        true
    ));
}

#[test]
fn match_always_bypasses_conditions() {
    let link = base_link();
    let ctx = PackagizerContext::default();
    let cond = RuleCondition {
        match_always: Some(BooleanFilter { enabled: true }),
        filename: regex_filter(MatchType::Contains, "does-not-match", false),
        ..RuleCondition::default()
    };
    assert!(matches(cond, &link, &ctx, false));
}

#[test]
fn broken_regex_rule_disabled_and_rest_still_runs() {
    let mut bad = rule_with(RuleCondition {
        filename: regex_filter(MatchType::Contains, "(", true),
        ..RuleCondition::default()
    });
    bad.id = RuleId("bad".into());
    bad.actions.filename = Some("BAD".into());
    let mut good = rule_with(RuleCondition {
        filename: regex_filter(MatchType::Contains, "report", false),
        ..RuleCondition::default()
    });
    good.id = RuleId("good".into());
    good.actions.filename = Some("GOOD".into());
    let engine = PackagizerEngine::from_raw(vec![bad, good]);
    assert_eq!(engine.broken_rules().len(), 1);
    assert_eq!(engine.rules()[0].id, RuleId("bad".into()));
    assert!(engine.rules()[0].broken);
    assert!(!engine.rules()[0].enabled);
    let mut link = base_link();
    let mut ctx = PackagizerContext::default();
    let outcome = engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: false });
    assert_eq!(link.name, "GOOD");
}

#[test]
fn dynamic_tags_expand_every_supported_tag() {
    let ctx = TagContext {
        package_name: "MyPkg".into(),
        original_package_name: "OrigPkg".into(),
        original_filename: "archive.part01.rar".into(),
        original_file_type: String::new(),
        hoster: "example.com".into(),
        hoster_url: "https://example.com/files/a".into(),
        source_urls: vec!["https://origin.example/page".into()],
        source_captures: vec!["cap1".into(), "cap2".into(), "cap3".into()],
        hoster_captures: vec!["h1".into(), "h2".into()],
        filename_captures: vec!["fn1".into(), "fn2".into()],
        package_captures: vec!["pk1".into()],
        now_ms: 1_700_000_000_000,
        env: BTreeMap::from([
            ("FOO".to_owned(), "bar".to_owned()),
            ("MixedCase".to_owned(), "Val".to_owned()),
        ]),
        properties: BTreeMap::from([
            ("key".to_owned(), json!("propval")),
            ("num".to_owned(), json!(42)),
        ]),
        global_properties: BTreeMap::from([("g".to_owned(), json!("glob"))]),
        default_download_path: "/downloads".into(),
        subfolder_by_plugin: "author/book".into(),
        job_id: Some(99),
        job_source: Some("CLIPBOARD".into()),
        index_of: Some(3),
        index_of_total: 10,
        comment: Some("nice".into()),
        append: Some("old".into()),
    };
    let cases = [
        ("<jd:packagename/>", "MyPkg"),
        ("<jd:orgpackagename/>", "OrigPkg"),
        ("<jd:orgpackagename:1/>", "pk1"),
        ("<jd:orgfilename/>", "archive.part01.rar"),
        ("<jd:orgfilename:2/>", "fn2"),
        ("<jd:orgfilenamewithoutext/>", "archive"),
        ("<jd:orgfiletype/>", "rar"),
        ("<jd:orgfiletype:1/>", "fn1"),
        ("<jd:hoster/>", "example.com"),
        ("<jd:hoster:-1/>", "example.com"),
        ("<jd:hoster:2/>", "h2"),
        ("<jd:hoster:9/>", ""),
        ("<jd:source/>", "cap1"),
        ("<jd:source:2/>", "cap2"),
        ("<jd:source:-2/>", "cap2"),
        ("<jd:source:9/>", ""),
        (
            "<jd:simpledate:yyyy-MM-dd HH:mm:ss/>",
            "2023-11-14 22:13:20",
        ),
        ("<jd:date:yyyy/MM/dd/>", "2023/11/14"),
        ("<jd:simpledate:yyyy-MM-dd'T'HH:mm/>", "2023-11-14T22:13"),
        ("<jd:env:FOO/>", "bar"),
        ("<jd:env:mixedcase/>", "Val"),
        ("<jd:env:MIXED/>", "Val"),
        ("<jd:env:MISSING_VAR_XYZ/>", ""),
        ("<jd:prop:key/>", "propval"),
        ("<jd:prop:num/>", "42"),
        ("<jd:prop:missing/>", ""),
        ("<jd:globprop:g/>", "glob"),
        ("<jd:globprop:missing/>", ""),
        ("<jd:default_download_path/>", "/downloads"),
        ("<jd:append/>", "old"),
        ("<jd:subfolderbyplugin/>", "author/book"),
        ("<jd:job.id/>", "99"),
        ("<jd:job.source/>", "CLIPBOARD"),
        ("<jd:indexof/>", "03"),
        ("<jd:indexof:pad=4/>", "0003"),
        ("<jd:comment/>", "nice"),
        ("<jd:unknown/>", ""),
        ("<jd:unknown:arg/>", ""),
        ("a<jd:unknown/>b", "ab"),
        ("<jd:packagename/>/<jd:hoster/>", "MyPkg/example.com"),
    ];
    for (input, want) in cases {
        assert_eq!(expand_tags(input, &ctx), want, "tag {input}");
    }
    let mut simple = ctx.clone();
    simple.original_filename = "movie.mkv".into();
    assert_eq!(expand_tags("<jd:orgfilenamewithoutext/>", &simple), "movie");
    assert_eq!(expand_tags("<jd:orgfiletype/>", &simple), "mkv");

    let mut no_index = ctx.clone();
    no_index.index_of = None;
    assert_eq!(expand_tags("<jd:indexof/>", &no_index), "");
    let mut no_job = ctx.clone();
    no_job.job_id = None;
    no_job.job_source = None;
    assert_eq!(expand_tags("<jd:job.id/>|<jd:job.source/>", &no_job), "|");
}

#[test]
fn dynamic_tags_sanitize_directory_values_and_subfolder() {
    let mut ctx = TagContext {
        package_name: "../evil".into(),
        subfolder_by_plugin: "/etc/passwd".into(),
        ..TagContext::default()
    };
    let expanded = expand_tags_for("sub\\<jd:packagename/>", &ctx, TagField::Directory);
    assert_eq!(expanded, "sub/_evil");
    assert!(!expanded.contains(".."));
    assert_eq!(
        expand_tags("<jd:subfolderbyplugin/>", &ctx),
        "",
        "absolute subfolder rejected"
    );
    ctx.subfolder_by_plugin = "author/../book".into();
    assert_eq!(
        expand_tags("<jd:subfolderbyplugin/>", &ctx),
        "author/_/book"
    );
    ctx.subfolder_by_plugin = "author/book".into();
    let dir = expand_tags_for("dl/<jd:subfolderbyplugin/>", &ctx, TagField::Directory);
    assert_eq!(dir, "dl/author/book");
    ctx.package_name = "Nice Package".into();
    assert_eq!(
        expand_tags_for("<jd:packagename/>", &ctx, TagField::Filename),
        "Nice Package"
    );
}

fn all_actions_rule() -> PackagizerRule {
    PackagizerRule {
        id: RuleId("all".into()),
        name: "all actions".into(),
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: PackagizerActions {
            download_destination: Some("dl/<jd:packagename/>".into()),
            filename: Some("new_<jd:orgfilename/>".into()),
            package_name: Some("Pkg <jd:orgfilenamewithoutext/>".into()),
            package_key: Some("key-<jd:hoster/>".into()),
            comment: Some("c:<jd:orgfiletype/>".into()),
            priority: Some(Priority::High),
            chunks: Some(4),
            link_enabled: Some(false),
            auto_extraction: Some(true),
            move_to_downloadlist_mode: Some(MoveToDownloadlistMode::ConfirmAndStartForced),
            stop_after_this_rule: true,
            ..PackagizerActions::default()
        },
        ..PackagizerRule::default()
    }
}

#[test]
fn engine_applies_actions_and_updates_context() {
    let engine = PackagizerEngine::from_raw(vec![all_actions_rule()]);
    let mut link = CrawledLink::new(
        LinkId(7),
        "https://example.com/files/file.zip",
        PluginId::hoster("example.com"),
        0,
    );
    link.name = "file.zip".into();
    link.hoster = "example.com".into();
    let mut ctx = PackagizerContext {
        package_name: Some("Start".into()),
        ..PackagizerContext::default()
    };
    let outcome = engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: true });
    assert_eq!(link.name, "new_file.zip");
    assert_eq!(ctx.package_name.as_deref(), Some("Pkg file"));
    assert_eq!(ctx.download_folder.as_deref(), Some("dl/Start"));
    let dpi = props::desired_package_info(&link);
    assert_eq!(dpi.name.as_deref(), Some("Pkg file"));
    assert_eq!(dpi.package_key.as_deref(), Some("key-example.com"));
    assert_eq!(dpi.download_folder.as_deref(), Some("dl/Start"));
    assert_eq!(dpi.priority, Some(Priority::High));
    assert_eq!(
        props::string_prop(&link, props::COMMENT).as_deref(),
        Some("c:zip")
    );
    assert_eq!(props::i64_prop(&link, props::CHUNKS), Some(4));
    assert!(!link.enabled);
    assert_eq!(link.archive.as_ref().map(|a| a.auto_extract), Some(true));
    assert_eq!(props::bool_prop(&link, props::AUTO_CONFIRM), Some(true));
    assert_eq!(props::bool_prop(&link, props::AUTO_START), Some(false));
    assert_eq!(
        props::bool_prop(&link, props::FORCED_AUTO_START),
        Some(true)
    );
    assert_eq!(props::link_priority(&link), Some(Priority::High));
    assert_eq!(props::matched_rules(&link), vec![RuleId("all".into())]);
}

#[test]
fn rule_order_uses_array_order_and_stop_after_this_rule() {
    let first = PackagizerRule {
        id: RuleId("first".into()),
        order: 99,
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: PackagizerActions {
            filename: Some("first".into()),
            ..PackagizerActions::default()
        },
        ..PackagizerRule::default()
    };
    let second = PackagizerRule {
        id: RuleId("second".into()),
        order: 0,
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: PackagizerActions {
            filename: Some("second".into()),
            ..PackagizerActions::default()
        },
        ..PackagizerRule::default()
    };
    let engine = PackagizerEngine::from_raw(vec![first.clone(), second.clone()]);
    let mut link = base_link();
    let mut ctx = PackagizerContext::default();
    engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(link.name, "second");

    let mut stopping = first.clone();
    stopping.actions.stop_after_this_rule = true;
    let engine = PackagizerEngine::from_raw(vec![stopping, second]);
    let mut link = base_link();
    let mut ctx = PackagizerContext::default();
    let outcome = engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: true });
    assert_eq!(link.name, "first");

    let mut disabled = first;
    disabled.enabled = false;
    let engine = PackagizerEngine::from_raw(vec![disabled]);
    let mut link = base_link();
    let outcome = engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(outcome, PackagizerOutcome::Unmatched);
    assert_eq!(link.name, "report.pdf");
}

#[test]
fn default_rules_seeded_reseeded_and_subfolder_skip() {
    let engine = PackagizerEngine::new(Vec::new());
    let ids: Vec<&str> = engine.rules().iter().map(|r| r.id.0.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "DisableRevFilesPackageRule",
            "DisableParFilesPackageRule",
            "SubFolderByPackageRule",
            "SubFolderByPluginRule"
        ]
    );
    // Par/rev default rules disable matching files post-linkcheck.
    let mut par = base_link();
    par.name = "movie.par2".into();
    let mut ctx = PackagizerContext::default();
    engine.apply_rules(&mut par, &mut ctx, true);
    assert!(!par.enabled);
    let mut rev = base_link();
    rev.name = "movie.rev".into();
    let engine = PackagizerEngine::new(Vec::new());
    engine.apply_rules(&mut rev, &mut ctx, true);
    assert!(!rev.enabled);

    let mut rules = Vec::new();
    assert!(seed_packagizer_defaults(
        &mut rules,
        "/downloads/<jd:packagename>/"
    ));
    assert!(!rules.iter().any(|r| r.id.0 == "SubFolderByPackageRule"));
    assert!(seed_packagizer_defaults(&mut rules, ""));
    assert!(rules.iter().any(|r| r.id.0 == "SubFolderByPackageRule"));
    assert!(!seed_packagizer_defaults(&mut rules, ""));

    // Runtime skip when folder contains the dynamic tag.
    let engine =
        PackagizerEngine::new_with_default_folder(Vec::new(), "/downloads/<jd:packagename>/");
    let mut link = base_link();
    let mut ctx = PackagizerContext {
        package_name: Some("Pkg".into()),
        ..PackagizerContext::default()
    };
    let outcome = engine.apply_rules(&mut link, &mut ctx, false);
    // SubFolderByPlugin also matches but expands to empty -> applied without changing folder.
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: false });
    assert!(props::desired_package_info(&link).download_folder.is_none());
}

#[test]
fn subfolder_by_package_default_rule_sets_folder() {
    let engine = PackagizerEngine::new(Vec::new());
    let mut link = base_link();
    let mut ctx = PackagizerContext {
        package_name: Some("My Pkg".into()),
        ..PackagizerContext::default()
    };
    engine.apply_rules(&mut link, &mut ctx, false);
    assert_eq!(
        props::desired_package_info(&link)
            .download_folder
            .as_deref(),
        Some("My Pkg")
    );
    assert_eq!(ctx.download_folder.as_deref(), Some("My Pkg"));
}

#[test]
fn filter_captures_feed_source_and_hoster_tags_one_based() {
    let rule = PackagizerRule {
        id: RuleId("captures".into()),
        name: "captures".into(),
        conditions: RuleCondition {
            source_url: regex_filter(
                MatchType::Contains,
                r"https://origin\.example/page/(\d+)",
                true,
            ),
            hoster_url: regex_filter(MatchType::Contains, r"(example)\.com", true),
            ..RuleCondition::default()
        },
        actions: PackagizerActions {
            filename: Some("s<jd:source:1/>-h<jd:hoster:1/>-x<jd:source:9/>".into()),
            ..PackagizerActions::default()
        },
        ..PackagizerRule::default()
    };
    let engine = PackagizerEngine::from_raw(vec![rule]);
    let mut link = base_link();
    let ctx = PackagizerContext {
        source_url: Some("https://origin.example/page/42".into()),
        ..PackagizerContext::default()
    };
    let outcome = engine.run_by_url(&mut link, &ctx);
    assert_eq!(outcome, PackagizerOutcome::Applied { stop: false });
    assert_eq!(link.name, "s42-hexample-x");
}

#[test]
fn preview_helper_evaluates_and_returns_matched_rules() {
    let engine = PackagizerEngine::from_raw(vec![all_actions_rule()]);
    let link = base_link();
    let preview = engine.evaluate_preview(&link);
    assert_eq!(preview.outcome, PackagizerOutcome::Applied { stop: true });
    assert_eq!(preview.matched_rules, vec![RuleId("all".into())]);
    assert_eq!(preview.link.name, "new_report.pdf");
    assert_eq!(preview.context.package_name.as_deref(), Some("Pkg report"));
}

#[test]
fn events_fire_before_after_and_only_after_when_disabled() {
    let bus = EventBus::shared_default();
    let mut rx = bus.subscribe();
    let clock = Arc::new(FixedClock::new(1000));
    let engine = PackagizerEngine::from_raw(Vec::new())
        .with_event_bus(Arc::clone(&bus))
        .with_clock(clock);
    let mut link = base_link();
    let ctx = PackagizerContext::default();
    engine.run_by_url(&mut link, &ctx);
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push((*ev).clone());
    }
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].topic, "packagizer.before");
    assert_eq!(events[1].topic, "packagizer.after");
    assert_eq!(events[0].payload["state"], "BEFORE");
    assert_eq!(events[0].payload["linkcheckDone"], false);
    assert_eq!(events[1].payload["state"], "AFTER");
    assert_eq!(events[0].ts_ms, 1000);

    let disabled = PackagizerEngine::from_raw(Vec::new())
        .with_enabled(false)
        .with_event_bus(Arc::clone(&bus))
        .with_clock(Arc::new(FixedClock::new(2000)));
    engine.run_by_file(&mut link, &ctx);
    let mut after_file = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        after_file.push((*ev).clone());
    }
    assert_eq!(after_file.len(), 2);
    assert_eq!(after_file[0].payload["linkcheckDone"], true);
    let mut rx2 = bus.subscribe();
    disabled.run_by_url(&mut link, &ctx);
    let mut only_after = Vec::new();
    while let Ok(ev) = rx2.try_recv() {
        only_after.push((*ev).clone());
    }
    assert_eq!(only_after.len(), 1);
    assert_eq!(only_after[0].topic, "packagizer.after");
    assert_eq!(only_after[0].payload["state"], "AFTER");
}
