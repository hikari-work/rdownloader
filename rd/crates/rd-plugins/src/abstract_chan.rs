//! Shared `AbstractChan` family engine and `UboachanNet` decrypter
//! (`jd/plugins/decrypter/AbstractChan.java`, `jd/plugins/decrypter/UboachanNet.java`).

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::{Availability, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::first_wave_cloud::{body_text, fetch, next_link};
use crate::html;
use crate::porn_embed::html_ext::{self, Form};

pub const UBOACHAN_NET_ID: &str = "decrypter:UboachanNet";
pub const UBOACHAN_NET_PATTERN: &str =
    r"https?://(www\.)?uboachan\.net/.+(/res/\d+\.html|/\d+\.html|/index\.html)";

static SINGLE_PAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^.+/res/\d+\.html$").expect("single page regex is valid"));
static MULTI_PAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^.+/\d+\.html$").expect("multi page regex is valid"));
static PAGE_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/\d+\.html$").expect("page suffix regex is valid"));
static HEADER_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<header>\s*<h\d+>\s*(.*?)</h").expect("header title regex is valid")
});
static TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title>\s*(.*?)\s*</title>").expect("title regex is valid"));
static BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<div class="(?:file|uploadDetails|[^"]*postContainer[^"]*)"[^>]*>(.*?)</div>"#,
    )
    .expect("post block regex is valid")
});
static SRC_HREF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)href\s*=\s*"([^"]*/src/\d+(?:-\d+)?\.[^"]*)""#)
        .expect("src href regex is valid")
});
static MEDIA_HREF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)href\s*=\s*"([^"]*/\.media/[^"]*)""#).expect("media href regex is valid")
});
static DELETED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)^.+post-image\s*deleted.+$").expect("deleted regex is valid")
});
static JUMP_HANDLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)^.+jumpHandle.+$").expect("jump handle regex is valid"));
static POSTFILENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)"postfilename"\s*>\s*(.*?)\s*<"#).expect("postfilename regex is valid")
});
static POSTFILENAME_FALLBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*"(?:post-filename|originalNameLink)".*?download\s*=\s*"(.*?)""#)
        .expect("postfilename fallback regex is valid")
});
static SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)>\s*\(\s*([0-9\.]+\s*[KGTBM]{1,2})").expect("size regex is valid")
});
static SIZE_FALLBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*"sizeLabel"\s*>\s*([0-9\.]+\s*[KGTBM]{1,2})"#)
        .expect("size fallback regex is valid")
});
static UPLOAD_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is).+/(.*?)\.[^/]*$").expect("upload id regex is valid"));
static CONTROL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(input|button)\b([^>]*)>").expect("submit control regex is valid")
});
static DOUBLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]+)[.,:]([0-9]+)").expect("double regex is valid"));
static NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]+)").expect("number regex is valid"));
static TB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)t((é|e)ra(-| )?)?(b|byte|ib|ig|o|octet)").expect("tb regex is valid")
});
static GB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)g(iga(-| )?)?(b|byte|ib|ig|o|octet)").expect("gb regex is valid")
});
static MB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)m((é|e)ga(-| )?)?(b|byte|ib|o|octet)").expect("mb regex is valid")
});
static KB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)k(ilo(-| )?)?(b|byte|ib|ig|o|octet)").expect("kb regex is valid")
});

/// Manifest for the registered `UboachanNet` decrypter.
pub fn manifest() -> PluginManifest {
    let mut manifest =
        crate::first_wave_cloud::decrypter_manifest(UBOACHAN_NET_ID, &[UBOACHAN_NET_PATTERN]);
    manifest.display_name = Some("UboachanNet".to_string());
    manifest
}

/// Built-in decrypters from this family engine (`AbstractChan` base is not registered alone).
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![(manifest(), Arc::new(AbstractChan::new("UboachanNet")))]
}

/// Shared post/thread decrypter engine behind `UboachanNet`.
pub struct AbstractChan {
    id: PluginId,
}

impl AbstractChan {
    pub fn new(id: &str) -> Self {
        Self {
            id: PluginId::decrypter(id),
        }
    }
}

fn defect(message: &'static str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

fn extract_title(body: &str) -> Option<String> {
    if let Some(caps) = HEADER_TITLE_RE.captures(body) {
        return Some(caps[1].to_string());
    }
    TITLE_RE.captures(body).map(|caps| caps[1].to_string())
}

fn next_form(body: &str) -> Option<Form> {
    let mut contains_match = None;
    for form in html_ext::extract_forms(body) {
        let mut exact = false;
        let mut contains = false;
        for caps in CONTROL_RE.captures_iter(&form.html) {
            let tag = caps[1].to_ascii_lowercase();
            let attrs = html_ext::parse_attrs(&caps[2]);
            let attr = |name: &str| {
                attrs
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.as_str())
            };
            let is_submit = tag == "button"
                || attr("type").is_some_and(|kind| {
                    kind.eq_ignore_ascii_case("submit") || kind.eq_ignore_ascii_case("button")
                });
            if !is_submit {
                continue;
            }
            let value = attr("value").unwrap_or("");
            if value.eq_ignore_ascii_case("Next") {
                exact = true;
                break;
            }
            if value.to_ascii_lowercase().contains("next") {
                contains = true;
            }
        }
        if exact {
            return Some(form);
        }
        if contains && contains_match.is_none() {
            contains_match = Some(form);
        }
    }
    contains_match
}

fn parse_size(token: &str) -> Option<i64> {
    let lower = token.to_ascii_lowercase();
    let kibi = lower.contains("ib") || lower.contains("ig");
    let exponent = if TB_RE.is_match(token) {
        4
    } else if GB_RE.is_match(token) {
        3
    } else if MB_RE.is_match(token) {
        2
    } else if KB_RE.is_match(token) {
        1
    } else {
        0
    };
    let base: i64 = if kibi { 1024 } else { 1000 };
    let unit = base.saturating_pow(exponent);
    let value = if let Some(caps) = DOUBLE_RE.captures(token) {
        let fraction = caps[2].parse::<i64>().ok()?;
        if fraction > 0 {
            format!("{}.{}", &caps[1], &caps[2]).parse::<f64>().ok()? * unit as f64
        } else {
            caps[1].parse::<i64>().ok()? as f64 * unit as f64
        }
    } else {
        NUMBER_RE.captures(token)?[1].parse::<i64>().ok()? as f64 * unit as f64
    };
    let rounded = value.round();
    if !rounded.is_finite() || rounded < 0.0 {
        return None;
    }
    Some(rounded as i64)
}

#[async_trait]
impl DecrypterPlugin for AbstractChan {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let raw_url = input.url.trim();
        let parsed = Url::parse(raw_url).map_err(|_| defect("invalid AbstractChan url"))?;
        let single_page;
        let mut current_url;
        if SINGLE_PAGE_RE.is_match(raw_url) {
            single_page = true;
            current_url = parsed;
        } else if MULTI_PAGE_RE.is_match(raw_url) {
            single_page = false;
            let rewritten = PAGE_SUFFIX_RE.replace(raw_url, "/index.html");
            current_url = Url::parse(&rewritten).map_err(|_| defect("invalid AbstractChan url"))?;
        } else {
            single_page = false;
            current_url = parsed;
        }

        let mut profile = BrowserProfile::new();
        let mut next_id = 1u64;
        let mut links = Vec::new();
        let mut pages = HashSet::new();
        let mut seen = HashSet::new();

        let response = fetch(cx, &mut profile, RequestSpec::get(current_url.clone())).await?;
        current_url = response.url.clone();
        let mut body = body_text(cx, response).await?;
        let title = extract_title(&body);

        loop {
            for caps in BLOCK_RE.captures_iter(&body) {
                let block = &caps[1];
                let href = SRC_HREF_RE
                    .captures(block)
                    .or_else(|| MEDIA_HREF_RE.captures(block))
                    .map(|caps| caps[1].to_string());
                let Some(href) = href else {
                    if DELETED_RE.is_match(block) || JUMP_HANDLE_RE.is_match(block) {
                        continue;
                    }
                    return Err(defect("missing file href in AbstractChan post block"));
                };
                let resolved = current_url
                    .join(&href)
                    .map_err(|_| defect("invalid AbstractChan file href"))?;
                let direct_url = format!("directhttp://{resolved}");
                if !seen.insert(direct_url.clone()) {
                    continue;
                }
                let postfilename = POSTFILENAME_RE
                    .captures(block)
                    .or_else(|| POSTFILENAME_FALLBACK_RE.captures(block))
                    .map(|caps| html::html_unescape(&caps[1]).trim().to_string());
                let size_token = SIZE_RE
                    .captures(block)
                    .or_else(|| SIZE_FALLBACK_RE.captures(block))
                    .map(|caps| caps[1].to_string());
                let mut link =
                    next_link(cx, &mut next_id, direct_url, PluginId::hoster("directhttp"));
                if let Some(token) = size_token {
                    if let Some(size) = parse_size(&token) {
                        link.size = Some(size);
                    }
                }
                if let Some(postfilename) = postfilename {
                    let upload_id = UPLOAD_ID_RE
                        .captures(&href)
                        .map(|caps| caps[1].to_string())
                        .unwrap_or_else(|| "null".to_string());
                    link.name = format!("{upload_id}_{postfilename}");
                }
                link.availability = Availability::Online;
                if !single_page {
                    link.url_container = Some(current_url.to_string());
                }
                if let Some(title) = title.as_deref().filter(|title| !title.is_empty()) {
                    link.properties
                        .insert("packageName".to_string(), Value::String(title.to_string()));
                }
                links.push(link);
            }
            if single_page {
                break;
            }
            let Some(form) = next_form(&body) else {
                break;
            };
            if form.action.trim().is_empty() || !pages.insert(form.action.clone()) {
                break;
            }
            let mut action = form
                .action_url(&current_url)
                .ok_or_else(|| defect("invalid AbstractChan Next form action"))?;
            let request = if form.is_post() {
                RequestSpec::post(action)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(form.serialize())
            } else {
                let query = form.serialize();
                if !query.is_empty() {
                    action.set_query(Some(&query));
                }
                RequestSpec::get(action)
            };
            let response = fetch(cx, &mut profile, request).await?;
            current_url = response.url.clone();
            body = body_text(cx, response).await?;
        }
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};

    use super::*;

    #[test]
    fn manifest_matches_legacy_url_fixture() {
        let plugins = builtin_decrypters();
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].0.id, UBOACHAN_NET_ID);
        assert_eq!(plugins[0].1.id().to_string(), UBOACHAN_NET_ID);
        let validated = assert_manifest_valid(&manifest());
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/plugin_urls/decrypter%3AUboachanNet.json"
        ))
        .expect("fixture json parses");
        for pattern in fixture["patterns"].as_array().expect("patterns array") {
            for valid in pattern["valid"].as_array().expect("valid array") {
                let raw = valid.as_str().expect("valid url");
                let url = Url::parse(raw).expect("valid url parses");
                assert!(validated.matches_url(&url), "valid url not matched: {raw}");
            }
            for invalid in pattern["invalid"].as_array().expect("invalid array") {
                let raw = invalid.as_str().expect("invalid url");
                let url = Url::parse(raw).expect("invalid url parses");
                assert!(!validated.matches_url(&url), "invalid url matched: {raw}");
            }
        }
    }

    #[tokio::test]
    async fn single_page_thread_extracts_src_and_media_links() {
        let page = r#"<html><head><title>Ignored</title></head><body>
<header><h1>Thread Title</h1></header>
<div class="file"><a href="/a/src/12345-0.png">x</a><span class="postfilename">Pic &amp; One.png</span> (1.5 MB)</div>
<div class="uploadDetails"><a href="/.media/abc.png">y</a><span class="post-filename" download="Fallback &amp; Name.png">z</span><span class="sizeLabel">2.5 MB</span></div>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("UboachanNet"));
        harness.expect(
            Method::Get,
            "http://uboachan.net/a/res/1.html",
            FixtureResponse::ok().text(page),
        );
        let plugin = AbstractChan::new("UboachanNet");
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("http://uboachan.net/a/res/1.html"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0].url,
            "directhttp://http://uboachan.net/a/src/12345-0.png"
        );
        assert_eq!(links[0].name, "12345-0_Pic & One.png");
        assert_eq!(links[0].size, Some(1_500_000));
        assert_eq!(
            links[1].url,
            "directhttp://http://uboachan.net/.media/abc.png"
        );
        assert_eq!(links[1].name, "abc_Fallback & Name.png");
        assert_eq!(links[1].size, Some(2_500_000));
        for link in &links {
            assert_eq!(link.availability, Availability::Online);
            assert_eq!(link.plugin_id, PluginId::hoster("directhttp"));
            assert_eq!(
                link.properties.get("packageName"),
                Some(&Value::String("Thread Title".to_string()))
            );
            assert_eq!(link.url_container, None);
        }
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(recorded[0].url.as_str(), "http://uboachan.net/a/res/1.html");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn multi_page_thread_follows_next_and_dedupes_action() {
        let page1 = r#"<html><head><title> Multi Page </title></head><body>
<div class="file"><a href="/a/src/10.png">x</a><span class="postfilename">p1.png</span></div>
<form action="/a/2.html" method="GET"><input type="hidden" name="page" value="2"><input type="submit" value="Next"></form>
</body></html>"#;
        let page2 = r#"<html><body>
<div class="file"><a href="/a/src/20.png">x</a><span class="postfilename">p2.png</span></div>
<form action="/a/2.html" method="GET"><input type="hidden" name="page" value="2"><input type="submit" value="Next"></form>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("UboachanNet"));
        harness.expect(
            Method::Get,
            "https://uboachan.net/a/index.html",
            FixtureResponse::ok().text(page1),
        );
        harness.expect(
            Method::Get,
            "https://uboachan.net/a/2.html?page=2",
            FixtureResponse::ok().text(page2),
        );
        let plugin = AbstractChan::new("UboachanNet");
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://uboachan.net/a/123.html"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "10_p1.png");
        assert_eq!(links[1].name, "20_p2.png");
        assert_eq!(
            links[0].url_container.as_deref(),
            Some("https://uboachan.net/a/index.html")
        );
        assert_eq!(
            links[1].url_container.as_deref(),
            Some("https://uboachan.net/a/2.html?page=2")
        );
        for link in &links {
            assert_eq!(
                link.properties.get("packageName"),
                Some(&Value::String("Multi Page".to_string()))
            );
        }
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, Method::Get);
        assert_eq!(
            recorded[0].url.as_str(),
            "https://uboachan.net/a/index.html"
        );
        assert_eq!(recorded[1].method, Method::Get);
        assert_eq!(
            recorded[1].url.as_str(),
            "https://uboachan.net/a/2.html?page=2"
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn deleted_post_and_jump_handle_blocks_are_skipped() {
        let page = r#"<html><body>
<header><h1>Deleted</h1></header>
<div class="file"><span>post-image deleted</span></div>
<div class="uploadDetails"><span>jumpHandle</span></div>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("UboachanNet"));
        harness.expect(
            Method::Get,
            "http://uboachan.net/a/res/2.html",
            FixtureResponse::ok().text(page),
        );
        let plugin = AbstractChan::new("UboachanNet");
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("http://uboachan.net/a/res/2.html"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        assert!(harness.links().is_empty());
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[test]
    fn parse_size_matches_legacy_units_and_separators() {
        assert_eq!(parse_size("1,5 KB"), Some(1_500));
        assert_eq!(parse_size("2 GiB"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("10 TB"), Some(10_000_000_000_000));
        assert_eq!(parse_size("512"), Some(512));
        assert_eq!(parse_size("bogus"), None);
    }
}
