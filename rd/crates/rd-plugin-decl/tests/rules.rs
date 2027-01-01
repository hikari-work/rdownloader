mod common;

use rd_http::testkit::FixtureResponse;
use rd_http::BrowserProfile;
use rd_plugin_api::testkit::MockHttp;
use rd_plugin_decl::{
    extract_html_links, parse_html_form, parse_html_form_matching, CrawlRuleEngine, DeclError,
    LinkAttr, LinkCrawlerRule, LinkKind, RuleType,
};
use regex::Regex;
use url::Url;

fn url(raw: &str) -> Url {
    Url::parse(raw).expect("valid url")
}

#[test]
fn rewrite_replaces_url_and_fills_package_password_and_properties() {
    let mut rule =
        LinkCrawlerRule::new(1, RuleType::Rewrite, r"https://old\.test/p/(\d+)\?pw=(\w+)");
    rule.rewrite_replace_with = Some("https://new.test/file/$1?pw=$2".to_string());
    rule.package_name_pattern = Some(r"/p/(\d+)".to_string());
    rule.password_pattern = Some(r"pw=(\w+)".to_string());
    rule.property_patterns
        .insert("slug".to_string(), r"/p/(\d+)".to_string());
    let engine = CrawlRuleEngine::new(vec![rule.clone()]);
    let target = url("https://old.test/p/42?pw=secret");

    let matches = engine.evaluate(&target);
    assert_eq!(matches.len(), 1);
    let matched = &matches[0];
    assert_eq!(matched.rule_type, RuleType::Rewrite);
    assert!(matched.is_terminal());
    assert_eq!(
        matched.captures,
        vec!["https://old.test/p/42?pw=secret", "42", "secret"]
    );
    assert_eq!(matched.package_name.as_deref(), Some("42"));
    assert_eq!(matched.password.as_deref(), Some("secret"));
    assert_eq!(matched.next_depth(), 1);

    let outcome = engine
        .apply_rewrite(&rule, &target)
        .expect("apply")
        .expect("match");
    assert_eq!(outcome.url, "https://new.test/file/42?pw=secret");
    assert_eq!(outcome.package_name.as_deref(), Some("42"));
    assert_eq!(outcome.password.as_deref(), Some("secret"));
    assert_eq!(
        outcome.properties.get("slug").map(String::as_str),
        Some("42")
    );

    assert!(engine
        .apply_rewrite(&rule, &url("https://old.test/other"))
        .expect("apply")
        .is_none());

    let mut non_rewrite = LinkCrawlerRule::new(2, RuleType::DirectHttp, ".*");
    non_rewrite.rewrite_replace_with = Some("https://x.test/".to_string());
    assert!(engine
        .apply_rewrite(&non_rewrite, &target)
        .expect("apply")
        .is_none());

    let missing_replacement = LinkCrawlerRule::new(3, RuleType::Rewrite, "https://old\\.test/.*");
    assert!(matches!(
        engine.apply_rewrite(&missing_replacement, &target),
        Err(DeclError::InvalidRule(_))
    ));
}

#[test]
fn disabled_rules_are_skipped() {
    let mut rule = LinkCrawlerRule::new(1, RuleType::DirectHttp, r"https://site\.test/.*");
    rule.enabled = false;
    let engine = CrawlRuleEngine::new(vec![rule]);
    assert!(engine.evaluate(&url("https://site.test/file/1")).is_empty());
}

#[test]
fn first_terminal_rule_wins_in_configured_order() {
    let deep = LinkCrawlerRule::new(1, RuleType::DeepDecrypt, r"https://site\.test/.*");
    let direct = LinkCrawlerRule::new(2, RuleType::DirectHttp, r"https://site\.test/file/\d+");
    let rewrite = LinkCrawlerRule::new(3, RuleType::Rewrite, r"https://site\.test/.*");
    let engine = CrawlRuleEngine::new(vec![deep, direct, rewrite]);

    let terminal_target = engine.evaluate(&url("https://site.test/file/7"));
    assert_eq!(
        terminal_target
            .iter()
            .map(|m| m.rule_type)
            .collect::<Vec<_>>(),
        vec![RuleType::DeepDecrypt, RuleType::DirectHttp]
    );
    assert_eq!(terminal_target[1].rule_id, 2);

    let recursive_only = engine.evaluate(&url("https://site.test/page"));
    assert_eq!(
        recursive_only
            .iter()
            .map(|m| m.rule_type)
            .collect::<Vec<_>>(),
        vec![RuleType::DeepDecrypt, RuleType::Rewrite]
    );
    assert_eq!(recursive_only[1].rule_id, 3);
    assert!(recursive_only[1].is_terminal());

    let ordered = CrawlRuleEngine::new(vec![
        LinkCrawlerRule::new(1, RuleType::DirectHttp, r"https://site\.test/.*"),
        LinkCrawlerRule::new(2, RuleType::DirectHttp, r"https://site\.test/.*"),
    ]);
    let only_first = ordered.evaluate(&url("https://site.test/file/1"));
    assert_eq!(only_first.len(), 1);
    assert_eq!(only_first[0].rule_id, 1);
}

#[test]
fn max_decrypt_depth_bounds_recursive_rules() {
    let zero = CrawlRuleEngine::new(vec![{
        let mut rule = LinkCrawlerRule::new(1, RuleType::DeepDecrypt, r"https://deep\.test/.*");
        rule.max_decrypt_depth = 0;
        rule
    }]);
    let target = url("https://deep.test/page");
    assert_eq!(zero.evaluate(&target).len(), 1);
    assert_eq!(zero.evaluate_at_depth(&target, 0).len(), 1);
    assert!(zero.evaluate_at_depth(&target, 1).is_empty());

    let unlimited = CrawlRuleEngine::new(vec![{
        let mut rule = LinkCrawlerRule::new(2, RuleType::DeepDecrypt, r"https://deep\.test/.*");
        rule.max_decrypt_depth = -1;
        rule
    }]);
    assert_eq!(unlimited.evaluate_at_depth(&target, 500).len(), 1);

    let two = CrawlRuleEngine::new(vec![{
        let mut rule = LinkCrawlerRule::new(3, RuleType::DeepDecrypt, r"https://deep\.test/.*");
        rule.max_decrypt_depth = 2;
        rule
    }]);
    assert_eq!(two.evaluate_at_depth(&target, 2).len(), 1);
    assert_eq!(two.evaluate_at_depth(&target, 0)[0].next_depth(), 1);
    assert!(two.evaluate_at_depth(&target, 3).is_empty());

    let direct = CrawlRuleEngine::new(vec![{
        let mut rule = LinkCrawlerRule::new(4, RuleType::DirectHttp, r"https://deep\.test/.*");
        rule.max_decrypt_depth = 0;
        rule
    }]);
    assert_eq!(direct.evaluate_at_depth(&target, 9).len(), 1);
}

#[tokio::test]
async fn follow_redirect_walks_location_headers_manually() {
    let mock = MockHttp::new();
    mock.expect(
        "GET",
        "https://short.test/a",
        FixtureResponse::new(302).location("/b"),
    )
    .expect(
        "GET",
        "https://short.test/b",
        FixtureResponse::new(301).location("https://final.test/file"),
    )
    .expect(
        "GET",
        "https://final.test/file",
        FixtureResponse::ok().text("done"),
    );
    let engine = CrawlRuleEngine::new(Vec::new());
    let mut rule = LinkCrawlerRule::new(1, RuleType::FollowRedirect, ".*");
    rule.headers.insert("X-Rule".to_string(), "yes".to_string());
    rule.cookies.insert("sid".to_string(), "abc".to_string());
    let mut profile = BrowserProfile::default();
    let client = mock.client();
    let outcome = engine
        .follow_redirect(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://short.test/a"),
        )
        .await
        .expect("follow redirect");
    assert_eq!(outcome.final_url.as_str(), "https://final.test/file");
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.hops, 2);
    assert_eq!(mock.request_count(), 3);
    mock.assert_all_consumed();
    let recorded = mock.recorded();
    assert!(recorded
        .iter()
        .all(|r| r.header("x-rule") == Some("yes") && r.header("cookie") == Some("sid=abc")));
}

#[tokio::test]
async fn follow_redirect_detects_loops_and_hop_limits() {
    let mock = MockHttp::new();
    mock.expect(
        "GET",
        "https://loop.test/a",
        FixtureResponse::new(302).location("/b"),
    )
    .expect(
        "GET",
        "https://loop.test/b",
        FixtureResponse::new(302).location("/a"),
    );
    let engine = CrawlRuleEngine::new(Vec::new());
    let rule = LinkCrawlerRule::new(1, RuleType::FollowRedirect, ".*");
    let mut profile = BrowserProfile::default();
    let client = mock.client();
    let err = engine
        .follow_redirect(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://loop.test/a"),
        )
        .await
        .expect_err("loop");
    assert!(matches!(err, DeclError::RedirectLoop(_)));

    let chain = MockHttp::new();
    for i in 0..25 {
        chain.expect(
            "GET",
            format!("https://chain.test/{i}"),
            FixtureResponse::new(302).location(format!("/{}", i + 1)),
        );
    }
    let client = chain.client();
    let err = engine
        .follow_redirect(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://chain.test/0"),
        )
        .await
        .expect_err("too many hops");
    assert_eq!(
        err,
        DeclError::TooManyRedirects(rd_plugin_decl::MAX_REDIRECT_HOPS)
    );
}

#[tokio::test]
async fn deep_decrypt_fetches_page_and_extracts_links() {
    let html = r#"
      <html><body>
        <a href="next.html">next</a>
        <source src="/stream/index.m3u8">
        <video src="video.mpd"></video>
        <a href="javascript:void(0)">skip</a>
        <a href="mailto:user@example.test">mail</a>
        <img src="https://cdn.test/pic.png">
        <script src="/app.js"></script>
      </body></html>
    "#;
    let mock = MockHttp::new();
    mock.expect(
        "GET",
        "https://page.test/dir/",
        FixtureResponse::ok().text(html),
    );
    let engine = CrawlRuleEngine::new(Vec::new());
    let mut rule = LinkCrawlerRule::new(1, RuleType::DeepDecrypt, r"https://page\.test/.*");
    rule.headers
        .insert("Referer".to_string(), "https://page.test/".to_string());
    let mut profile = BrowserProfile::default();
    let client = mock.client();
    let outcome = engine
        .deep_decrypt(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://page.test/dir/"),
        )
        .await
        .expect("deep decrypt");
    assert_eq!(outcome.final_url.as_str(), "https://page.test/dir/");
    assert_eq!(outcome.status, 200);
    let found: Vec<(&str, LinkKind, LinkAttr)> = outcome
        .links
        .iter()
        .map(|link| (link.url.as_str(), link.kind, link.attr))
        .collect();
    assert_eq!(
        found,
        vec![
            (
                "https://page.test/dir/next.html",
                LinkKind::Generic,
                LinkAttr::Href
            ),
            (
                "https://page.test/stream/index.m3u8",
                LinkKind::M3u8,
                LinkAttr::Src
            ),
            (
                "https://page.test/dir/video.mpd",
                LinkKind::Mpd,
                LinkAttr::Src
            ),
            ("https://cdn.test/pic.png", LinkKind::Generic, LinkAttr::Src),
            ("https://page.test/app.js", LinkKind::Generic, LinkAttr::Src),
        ]
    );
    mock.assert_all_consumed();
    assert_eq!(
        mock.recorded()[0].header("referer"),
        Some("https://page.test/")
    );
}

#[tokio::test]
async fn submit_form_parses_inputs_and_posts_selected_form() {
    let page = r#"
      <html><body>
        <form action="/first" method="get"><input name="a" value="1"></form>
        <form id="target" action="/submit?x=1" method="post">
          <input type="hidden" name="token" value="t1">
          <input name="user" value="bob">
          <input type="checkbox" name="remember" value="on">
          <input type="checkbox" name="checked_box" value="y" checked>
          <input type="submit" name="go" value="1">
          <input name="disabled_field" value="d" disabled>
        </form>
      </body></html>
    "#;
    let mock = MockHttp::new();
    mock.expect(
        "GET",
        "https://form.test/page",
        FixtureResponse::ok().text(page),
    )
    .expect(
        "POST",
        "https://form.test/submit?x=1",
        FixtureResponse::ok().text(r#"<a href="https://cdn.test/final.zip">f</a>"#),
    );
    let engine = CrawlRuleEngine::new(Vec::new());
    let mut rule = LinkCrawlerRule::new(1, RuleType::SubmitForm, r"https://form\.test/.*");
    rule.form_pattern = Some(r#"id="target""#.to_string());
    let mut profile = BrowserProfile::default();
    let client = mock.client();
    let outcome = engine
        .submit_form(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://form.test/page"),
        )
        .await
        .expect("submit form");
    assert_eq!(outcome.form.action, "/submit?x=1");
    assert_eq!(outcome.form.method, "POST");
    assert_eq!(
        outcome.form.inputs,
        vec![
            ("token".to_string(), "t1".to_string()),
            ("user".to_string(), "bob".to_string()),
            ("checked_box".to_string(), "y".to_string()),
        ]
    );
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.final_url.as_str(), "https://form.test/submit?x=1");
    assert_eq!(outcome.links.len(), 1);
    assert_eq!(outcome.links[0].url, "https://cdn.test/final.zip");

    mock.assert_all_consumed();
    let recorded = mock.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[1].body.as_deref(),
        Some(&b"token=t1&user=bob&checked_box=y"[..])
    );
    assert_eq!(
        recorded[1].header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
}

#[tokio::test]
async fn submit_form_supports_get_forms_and_missing_form_errors() {
    let page = r#"<form action="/search" method="get"><input name="q" value="rust"></form>"#;
    let mock = MockHttp::new();
    mock.expect(
        "GET",
        "https://getform.test/page",
        FixtureResponse::ok().text(page),
    )
    .expect(
        "GET",
        "https://getform.test/search?q=rust",
        FixtureResponse::ok().text(r#"<a href="/result/1">r</a>"#),
    );
    let engine = CrawlRuleEngine::new(Vec::new());
    let rule = LinkCrawlerRule::new(1, RuleType::SubmitForm, r"https://getform\.test/.*");
    let mut profile = BrowserProfile::default();
    let client = mock.client();
    let outcome = engine
        .submit_form(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://getform.test/page"),
        )
        .await
        .expect("submit");
    assert_eq!(outcome.form.method, "GET");
    assert_eq!(outcome.links.len(), 1);
    assert_eq!(outcome.links[0].url, "https://getform.test/result/1");
    mock.assert_all_consumed();

    let no_form = MockHttp::new();
    no_form.expect(
        "GET",
        "https://none.test/page",
        FixtureResponse::ok().text("<html>no form here</html>"),
    );
    let client = no_form.client();
    let err = engine
        .submit_form(
            client.as_ref(),
            &mut profile,
            &rule,
            &url("https://none.test/page"),
        )
        .await
        .expect_err("no form");
    assert!(matches!(err, DeclError::FormNotFound(_)));
}

#[test]
fn html_helpers_parse_links_forms_and_media_kinds() {
    let base = url("https://site.test/dir/page.html");
    let html = r##"
      <a href='one.html'>1</a>
      <img src=two.png>
      <form action="/go"></form>
      <a href="#frag">frag</a>
      <a href="https://site.test/dir/one.html">dupe</a>
      <source src="/hls/playlist.M3U8?token=1">
      <source src="manifest.mpd">
    "##;
    let links = extract_html_links(html, &base);
    let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://site.test/dir/one.html",
            "https://site.test/dir/two.png",
            "https://site.test/go",
            "https://site.test/hls/playlist.M3U8?token=1",
            "https://site.test/dir/manifest.mpd",
        ]
    );
    assert_eq!(links[3].kind, LinkKind::M3u8);
    assert_eq!(links[4].kind, LinkKind::Mpd);
    assert_eq!(links[2].attr, LinkAttr::Action);

    let form = parse_html_form(
        r#"<form><input name="q" value="a&amp;b"><input type="text" name="empty"></form>"#,
    )
    .expect("form");
    assert_eq!(form.action, "");
    assert_eq!(form.method, "GET");
    assert_eq!(
        form.inputs,
        vec![
            ("q".to_string(), "a&b".to_string()),
            ("empty".to_string(), String::new()),
        ]
    );

    let two_forms = r#"
      <form id="a" action="/a" method="post"><input name="x" value="1"></form>
      <form id="b" action="/b" method="post"><input name="y" value="2"></form>
    "#;
    let second =
        parse_html_form_matching(two_forms, Some(&Regex::new(r#"id="b""#).expect("regex")))
            .expect("second form");
    assert_eq!(second.action, "/b");
    assert_eq!(second.inputs, vec![("y".to_string(), "2".to_string())]);
    assert!(parse_html_form("<div>no form</div>").is_none());
}
