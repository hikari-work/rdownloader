use rd_automation::crawljob::{
    parse_crawljob, parse_crawljobs, BooleanStatus, CrawlJobType, EventTrigger, MAX_CRAWLJOB_BYTES,
};
use rd_automation::props;
use rd_core::{CrawledLink, LinkId, PackagizerContext, PluginId, Priority};
use serde_json::json;
use std::str::FromStr;

#[test]
fn empty_and_comment_only_inputs_return_none() {
    assert!(parse_crawljob("").is_none());
    assert!(parse_crawljob("   \n\n").is_none());
    assert!(parse_crawljob("# just a comment\n\n").is_none());
    assert!(parse_crawljobs("").is_empty());
}

#[test]
fn parses_all_supported_keys_with_defaults_and_overrides() {
    let input = r#"
filename="my file.bin"
chunks=4
autoConfirm=TRUE
autoStart=false
forcedStart=UNSET
extractAfterDownload=null
enabled=true
addOfflineLink=false
packageName=MyPkg
packageKey=k1
priority=HIGHER
downloadFolder=/tmp/dl
extractPasswords=["a","b"]
downloadPassword=pw
comment="hi there"
overwritePackagizerEnabled=false
setBeforePackagizerEnabled=true
deepAnalyseEnabled=true
type=NORMAL
unknownKey=ignored
malformed line without equals
emptyValue=
"#;
    let job = parse_crawljob(input).expect("job parsed");
    assert_eq!(job.filename.as_deref(), Some("my file.bin"));
    assert_eq!(job.chunks, Some(4));
    assert_eq!(job.auto_confirm, BooleanStatus::True);
    assert_eq!(job.auto_start, BooleanStatus::False);
    assert_eq!(job.forced_start, BooleanStatus::Unset);
    assert_eq!(job.extract_after_download, BooleanStatus::Unset);
    assert_eq!(job.enabled, BooleanStatus::True);
    assert!(!job.add_offline_link);
    assert_eq!(job.package_name.as_deref(), Some("MyPkg"));
    assert_eq!(job.package_key.as_deref(), Some("k1"));
    // Legacy HIGHER maps to priority value 2.
    assert_eq!(job.priority, Some(Priority::High));
    assert_eq!(job.download_folder.as_deref(), Some("/tmp/dl"));
    assert_eq!(job.extract_passwords, vec!["a", "b"]);
    assert_eq!(job.download_password.as_deref(), Some("pw"));
    assert_eq!(job.comment.as_deref(), Some("hi there"));
    assert!(!job.overwrite_packagizer_enabled);
    assert!(job.set_before_packagizer_enabled);
    assert!(job.deep_analyse_enabled);
    assert_eq!(job.job_type, CrawlJobType::Normal);
    assert!(job.applies_before_packagizer());
    assert!(!job.applies_after_packagizer());
}

#[test]
fn defaults_and_pre_post_packagizer_selection() {
    let job = parse_crawljob("packageName=Pkg").unwrap();
    assert!(job.add_offline_link);
    assert!(job.overwrite_packagizer_enabled);
    assert!(!job.set_before_packagizer_enabled);
    assert!(!job.applies_before_packagizer());
    assert!(job.applies_after_packagizer());

    let both = parse_crawljob("setBeforePackagizerEnabled=true").unwrap();
    assert!(both.applies_before_packagizer());
    assert!(both.applies_after_packagizer());

    let pre_only =
        parse_crawljob("overwritePackagizerEnabled=false\nsetBeforePackagizerEnabled=false")
            .unwrap();
    assert!(pre_only.applies_before_packagizer());
    assert!(!pre_only.applies_after_packagizer());
}

#[test]
fn multiline_text_urls_and_resttext() {
    let input =
        "packageName=Pkg\nresttext=http://first\nsecond line\n\nthird line\nhttp://second\n";
    let job = parse_crawljob(input).unwrap();
    assert_eq!(job.package_name.as_deref(), Some("Pkg"));
    assert_eq!(
        job.text.as_deref(),
        Some("http://first\nsecond line\nthird line\nhttp://second")
    );

    let text_key = "text=line one\nline two\nline three";
    let job = parse_crawljob(text_key).unwrap();
    assert_eq!(job.text.as_deref(), Some("line one\nline two\nline three"));

    let urls_only = "http://a.example/1\nhttps://b.example/2\n";
    let job = parse_crawljob(urls_only).unwrap();
    assert_eq!(
        job.text.as_deref(),
        Some("http://a.example/1\nhttps://b.example/2")
    );
}

#[test]
fn duplicate_keys_delimit_entries() {
    let input = "packageName=One\nfilename=a.bin\npackageName=Two\nfilename=b.bin\n";
    let jobs = parse_crawljobs(input);
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].package_name.as_deref(), Some("One"));
    assert_eq!(jobs[0].filename.as_deref(), Some("a.bin"));
    assert_eq!(jobs[1].package_name.as_deref(), Some("Two"));
    assert_eq!(jobs[1].filename.as_deref(), Some("b.bin"));
    assert_eq!(
        parse_crawljob(input).unwrap().package_name.as_deref(),
        Some("One")
    );
}

#[test]
fn boolean_status_parsing_and_invalid_values_are_ignored() {
    for raw in ["TRUE", "true", "True"] {
        assert_eq!(BooleanStatus::parse(raw), Some(BooleanStatus::True));
    }
    for raw in ["FALSE", "false", "False"] {
        assert_eq!(BooleanStatus::parse(raw), Some(BooleanStatus::False));
    }
    for raw in ["UNSET", "null", "NULL", ""] {
        assert_eq!(BooleanStatus::parse(raw), Some(BooleanStatus::Unset));
    }
    assert_eq!(BooleanStatus::parse("maybe"), None);
    assert_eq!(BooleanStatus::True.as_bool(), Some(true));
    assert_eq!(BooleanStatus::Unset.as_bool(), None);
    assert!(!BooleanStatus::Unset.is_set());

    let job = parse_crawljob(
        "packageName=Pkg\nautoConfirm=maybe\naddOfflineLink=maybe\nchunks=xyz\npriority=NOPE",
    )
    .unwrap();
    assert_eq!(job.auto_confirm, BooleanStatus::Unset);
    assert!(job.add_offline_link);
    assert_eq!(job.chunks, None);
    assert_eq!(job.priority, None);
}

#[test]
fn extract_passwords_accept_comma_and_json_and_priority_numeric() {
    let job = parse_crawljob("extractPasswords=p1,p2\npriority=-1").unwrap();
    assert_eq!(job.extract_passwords, vec!["p1", "p2"]);
    assert_eq!(job.priority, Some(Priority::Lower));
    let job = parse_crawljob("priority=HIGHEST").unwrap();
    assert_eq!(job.priority, Some(Priority::Highest));
    let job = parse_crawljob("priority=LOWEST").unwrap();
    assert_eq!(job.priority, Some(Priority::Lowest));
}

#[test]
fn bounds_reject_oversized_input_and_ignore_oversized_fields() {
    let big = "a".repeat(MAX_CRAWLJOB_BYTES + 1);
    assert!(parse_crawljob(&big).is_none());
    let long_value = "x".repeat(70_000);
    let input = format!("packageName=Pkg\ncomment={long_value}\n");
    let job = parse_crawljob(&input).unwrap();
    assert_eq!(job.package_name.as_deref(), Some("Pkg"));
    assert!(job.comment.is_none());
}

#[test]
fn apply_to_updates_link_and_context() {
    let job = parse_crawljob(
        "filename=forced.bin\npackageName=MyPkg\npackageKey=key1\ndownloadFolder=/dl\n\
         priority=HIGH\nchunks=3\nenabled=false\ncomment=hello\nextractAfterDownload=true\n\
         autoConfirm=true\nautoStart=TRUE\nforcedStart=FALSE\nextractPasswords=secret\n\
         downloadPassword=pw",
    )
    .unwrap();
    let mut link = CrawledLink::new(
        LinkId(1),
        "https://example.com/a.bin",
        PluginId::hoster("example.com"),
        0,
    );
    let mut ctx = PackagizerContext::default();
    job.apply_to(&mut link, &mut ctx);
    assert_eq!(link.name, "forced.bin");
    assert!(!link.enabled);
    assert_eq!(ctx.package_name.as_deref(), Some("MyPkg"));
    assert_eq!(ctx.download_folder.as_deref(), Some("/dl"));
    let dpi = props::desired_package_info(&link);
    assert_eq!(dpi.package_key.as_deref(), Some("key1"));
    assert_eq!(dpi.priority, Some(Priority::Higher));
    assert_eq!(dpi.download_folder.as_deref(), Some("/dl"));
    assert_eq!(props::i64_prop(&link, props::CHUNKS), Some(3));
    assert_eq!(
        props::string_prop(&link, props::COMMENT).as_deref(),
        Some("hello")
    );
    assert_eq!(props::bool_prop(&link, props::AUTO_EXTRACT), Some(true));
    assert_eq!(props::bool_prop(&link, props::AUTO_CONFIRM), Some(true));
    assert_eq!(props::bool_prop(&link, props::AUTO_START), Some(true));
    assert_eq!(
        props::bool_prop(&link, props::FORCED_AUTO_START),
        Some(false)
    );
    let archive = link.archive.as_ref().unwrap();
    assert!(archive.auto_extract);
    assert_eq!(archive.passwords, vec!["secret"]);
    assert_eq!(link.properties.get("downloadPassword"), Some(&json!("pw")));
}

#[test]
fn event_trigger_has_28_values_and_roundtrips() {
    assert_eq!(EventTrigger::ALL.len(), 28);
    let mut names = std::collections::BTreeSet::new();
    for trigger in EventTrigger::ALL {
        let name = trigger.as_str();
        assert!(names.insert(name), "duplicate trigger name {name}");
        assert_eq!(EventTrigger::parse(name), Some(trigger));
        assert_eq!(
            EventTrigger::parse(&name.to_ascii_lowercase()),
            Some(trigger)
        );
        assert_eq!(EventTrigger::from_str(name).unwrap(), trigger);
        let json = serde_json::to_string(&trigger).unwrap();
        assert_eq!(json, format!("\"{name}\""));
        let back: EventTrigger = serde_json::from_str(&json).unwrap();
        assert_eq!(back, trigger);
    }
    assert_eq!(names.len(), 28);
    assert_eq!(EventTrigger::parse("NOT_A_TRIGGER"), None);
    assert!(EventTrigger::from_str("NOT_A_TRIGGER").is_err());
    assert!(EventTrigger::OnPackagizer.is_synchronous_supported());
    assert!(EventTrigger::OnPackagizer.is_default_synchronous());
    assert!(EventTrigger::OnNewLink.is_default_synchronous());
    assert!(!EventTrigger::None.is_synchronous_supported());
    assert!(!EventTrigger::ToolbarButton.is_synchronous_supported());
    assert!(!EventTrigger::Interval.is_default_synchronous());
}
