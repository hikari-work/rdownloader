//! `ComicWalkerCom` port (`jd/plugins/decrypter/ComicWalkerCom.java`, revision 52090).

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::first_wave_cloud::{
    body_text, check_cancel, decrypter_error, decrypter_manifest, decrypter_profile, fetch,
    hoster_for, next_link,
};
use crate::html;

pub const COMIC_WALKER_ID: &str = "decrypter:ComicWalkerCom";
pub const COMIC_WALKER_PATTERN: &str =
    r"https?://(www\.)?comic-walker\.com/(viewer|contents/detail)/.+";

static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<title>([^<]+)\s+-\s+無料コミック\s+ComicWalker")
        .expect("comic walker title regex is valid")
});
static VIEWER_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<a[^>]+href\s*=\s*"([^"]*/viewer/[^"]+)""#)
        .expect("comic walker viewer link regex is valid")
});
static API_ENDPOINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"data-api-endpoint-urls?\s*=\s*'\{"nc":"(https?://[^"]+)""#)
        .expect("comic walker api endpoint regex is valid")
});
static SOURCE_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\s*"source_url"\s*:\s*"([^"]+)""#)
        .expect("comic walker source url regex is valid")
});

pub fn manifest() -> PluginManifest {
    decrypter_manifest(COMIC_WALKER_ID, &[COMIC_WALKER_PATTERN])
}

pub struct ComicWalkerCom {
    id: PluginId,
}

impl Default for ComicWalkerCom {
    fn default() -> Self {
        Self::new()
    }
}

impl ComicWalkerCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("ComicWalkerCom"),
        }
    }
}

/// Legacy `Encoding.htmlDecode`: percent/`+` decode then HTML unescape.
fn legacy_html_decode(raw: &str) -> String {
    html::html_unescape(&html::percent_decode(&raw.replace('+', " ")))
}

/// Legacy `PluginJSonUtils.unescape`.
fn legacy_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('f') => out.push('\u{000C}'),
            Some('b') => out.push('\u{0008}'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() == 4 {
                    if let Some(decoded) =
                        u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                    {
                        out.push(decoded);
                    }
                }
            }
            Some(other) => out.push(other),
        }
    }
    out
}

/// Legacy `PluginJSonUtils.getJson(source, key, true)`.
fn legacy_json_string(source: &str, key: &str) -> Option<String> {
    const PRIMITIVE: &str = r"(![01]|-?\d+(?:\.\d+)?|true|false|null)";
    const DOUBLE_STRING: &str = r#""((?:[^"\\]|\\.)*)""#;
    const SINGLE_STRING: &str = r"'((?:[^'\\]|\\.)*)'";
    let key = regex::escape(key);
    let double = format!("\"{key}\"[ \t]*:[ \t]*");
    let unquoted = format!("[^A-Za-z0-9_\\-]+{key}[ \t]*:[ \t]*");
    let single = format!("'{key}'[ \t]*:[ \t]*");
    let patterns = [
        format!("{double}{PRIMITIVE}"),
        format!("{double}{DOUBLE_STRING}"),
        format!("{unquoted}{PRIMITIVE}"),
        format!("{unquoted}{DOUBLE_STRING}"),
        format!("{single}{PRIMITIVE}"),
        format!("{single}{SINGLE_STRING}"),
    ];
    for pattern in patterns {
        let regex = Regex::new(&pattern).expect("comic walker json key regex is valid");
        if let Some(raw) = regex.captures(source).and_then(|caps| caps.get(1)) {
            return Some(legacy_unescape(raw.as_str()));
        }
    }
    None
}

/// Legacy `getFileNameExtensionFromURL(imageURL, ".jpg")`.
fn legacy_file_extension(image_url: &str, failover: &str) -> String {
    let end = image_url.find(['?', '#']).unwrap_or(image_url.len());
    let segment = image_url[..end]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    let decoded = legacy_html_decode(segment);
    match decoded.rfind('.') {
        Some(index) => decoded[index..].to_string(),
        None => failover.to_string(),
    }
}

/// Legacy `StringUtils.getPadLength`.
fn pad_length(count: usize) -> usize {
    count.to_string().len().max(1)
}

async fn decrypt_inner(
    cx: &CrawlContext,
    input: &CryptedLink,
) -> Result<Vec<CrawledLink>, PluginError> {
    let raw_url = input.url.trim();
    let url = Url::parse(raw_url)
        .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "invalid url"))?;
    let mut profile = decrypter_profile(false);
    let response = fetch(cx, &mut profile, RequestSpec::get(url)).await?;
    let status = response.status;
    let base = response.url.clone();
    if status == 404 {
        return Err(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "comic-walker page not found",
        ));
    }
    let body = body_text(cx, response).await?;
    let title = TITLE_RE
        .captures(&body)
        .and_then(|caps| caps.get(1))
        .map(|matched| matched.as_str().to_string());
    let mut links = Vec::new();
    let mut next_id = 1u64;

    if raw_url.contains("/contents/detail/") {
        let package = title.as_deref().map(|raw| legacy_html_decode(raw.trim()));
        for caps in VIEWER_LINK_RE.captures_iter(&body) {
            let Ok(resolved) = base.join(&legacy_html_decode(&caps[1])) else {
                continue;
            };
            let mut link = next_link(
                cx,
                &mut next_id,
                resolved.as_str(),
                hoster_for(resolved.as_str()),
            );
            if let Some(name) = &package {
                link.properties
                    .insert("packageName".to_string(), Value::String(name.clone()));
            }
            links.push(link);
        }
    } else if raw_url.contains("/viewer/") {
        let api_base = API_ENDPOINT_RE
            .captures(&body)
            .and_then(|caps| caps.get(1))
            .map(|matched| matched.as_str().to_string());
        let episode_id = legacy_json_string(&body, "episode_id");
        let (Some(api_base), Some(episode_id)) = (api_base, episode_id) else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "No images found",
            ));
        };
        let package_name = title.clone().unwrap_or_else(|| episode_id.clone());
        let api_raw = format!(
            "{api_base}/api/v1/comicwalker/episodes/{}/frames",
            legacy_html_decode(&episode_id)
        );
        let api_url = Url::parse(&api_raw).map_err(|_| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "invalid frames api url")
        })?;
        let api_response = fetch(cx, &mut profile, RequestSpec::get(api_url)).await?;
        let api_body = body_text(cx, api_response).await?;
        let images: Vec<String> = SOURCE_URL_RE
            .captures_iter(&api_body)
            .filter_map(|caps| caps.get(1))
            .map(|matched| matched.as_str().to_string())
            .collect();
        let pad = pad_length(images.len());
        let filename_base = legacy_html_decode(title.as_deref().unwrap_or(&episode_id).trim());
        let mut ext: Option<String> = None;
        for (index, image) in images.iter().enumerate() {
            let cleaned = image.replace('\\', "");
            let image_url = format!("directhttp://{cleaned}");
            let page = format!("{:0width$}", index + 1, width = pad);
            let extension = ext
                .get_or_insert_with(|| legacy_file_extension(&image_url, ".jpg"))
                .clone();
            let mut link = next_link(cx, &mut next_id, &image_url, PluginId::hoster("directhttp"));
            link.name = format!("{filename_base}_{page}{extension}");
            link.availability = Availability::Online;
            link.properties.insert(
                "packageName".to_string(),
                Value::String(package_name.clone()),
            );
            links.push(link);
        }
    }

    Ok(links)
}

#[async_trait]
impl DecrypterPlugin for ComicWalkerCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let links = decrypt_inner(cx, &input).await?;
        check_cancel(cx)?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    async fn decrypt(url: &str, harness: &CrawlHarness) -> Result<(), PluginError> {
        let plugin = ComicWalkerCom::new();
        let mut cx = harness.context();
        plugin.decrypt(CryptedLink::new(url), &mut cx).await
    }

    #[test]
    fn manifest_matches_legacy_urls() {
        let validated = assert_manifest_valid(&manifest());
        for url in [
            "http://comic-walker.com/viewer/a",
            "https://www.comic-walker.com/contents/detail/123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(url).expect("url")),
                "expected match: {url}"
            );
        }
        for url in [
            "https://comic-walker.com/viewer/",
            "https://example.test/viewer/a",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(url).expect("url")),
                "expected no match: {url}"
            );
        }
    }

    #[test]
    fn legacy_helpers_match_legacy_behavior() {
        assert_eq!(pad_length(0), 1);
        assert_eq!(pad_length(9), 1);
        assert_eq!(pad_length(10), 2);
        assert_eq!(pad_length(100), 3);

        assert_eq!(
            legacy_file_extension("directhttp://https://cdn.test/page1.png?x=1", ".jpg"),
            ".png"
        );
        assert_eq!(
            legacy_file_extension("directhttp://https://cdn.test/noextension", ".jpg"),
            ".jpg"
        );

        assert_eq!(
            legacy_json_string(r#"{"episode_id":"ep-1"}"#, "episode_id"),
            Some("ep-1".to_string())
        );
        assert_eq!(
            legacy_json_string(r#"{"episode_id":123}"#, "episode_id"),
            Some("123".to_string())
        );
        assert_eq!(
            legacy_json_string("{'episode_id':'abc'}", "episode_id"),
            Some("abc".to_string())
        );
        assert_eq!(
            legacy_json_string(r#"{x:1,episode_id:"xyz"}"#, "episode_id"),
            Some("xyz".to_string())
        );
        assert_eq!(
            legacy_json_string("x episode_id:7", "episode_id"),
            Some("7".to_string())
        );
        assert_eq!(legacy_json_string("{episode_id:'abc'}", "episode_id"), None);
        assert_eq!(legacy_json_string(r#"{"other":1}"#, "episode_id"), None);
        assert_eq!(
            legacy_json_string(r#"{"episode_id":null}"#, "episode_id"),
            Some("null".to_string())
        );
    }

    #[tokio::test]
    async fn detail_page_emits_viewer_links_with_decoded_package_name() {
        let harness = CrawlHarness::new(PluginId::decrypter("ComicWalkerCom"));
        harness.expect(
            Method::Get,
            "https://www.comic-walker.com/contents/detail/abc",
            FixtureResponse::ok().text(
                r#"<html><head><title>Series &amp; Title - 無料コミック ComicWalker</title></head>
                <body><a href="/viewer/ep1">1</a>
                <a href="/viewer/ep2?x=1&amp;y=2">2</a></body></html>"#,
            ),
        );
        decrypt("https://www.comic-walker.com/contents/detail/abc", &harness)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://www.comic-walker.com/viewer/ep1");
        assert_eq!(
            links[1].url,
            "https://www.comic-walker.com/viewer/ep2?x=1&y=2"
        );
        for link in &links {
            assert_eq!(link.plugin_id, PluginId::hoster("www.comic-walker.com"));
            assert_eq!(
                link.properties.get("packageName").and_then(Value::as_str),
                Some("Series & Title")
            );
        }
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn viewer_page_fetches_frames_and_names_images() {
        let harness = CrawlHarness::new(PluginId::decrypter("ComicWalkerCom"));
        harness.expect(
            Method::Get,
            "https://comic-walker.com/viewer/ep1",
            FixtureResponse::ok().text(
                r#"<html><head><title>Series Title - 無料コミック ComicWalker</title></head>
                <body><div data-api-endpoint-url='{"nc":"https://api.test"}'></div>
                <script>var data = {"episode_id":"ep-1"};</script></body></html>"#,
            ),
        );
        harness.expect(
            Method::Get,
            "https://api.test/api/v1/comicwalker/episodes/ep-1/frames",
            FixtureResponse::ok().text(
                r#"{"frames":[{"source_url":"https:\/\/cdn.test\/page1.png"},{"source_url":"https://cdn.test/page2.jpg"}]}"#,
            ),
        );
        decrypt("https://comic-walker.com/viewer/ep1", &harness)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "directhttp://https://cdn.test/page1.png");
        assert_eq!(links[1].url, "directhttp://https://cdn.test/page2.jpg");
        assert_eq!(links[0].name, "Series Title_1.png");
        assert_eq!(links[1].name, "Series Title_2.png");
        for link in &links {
            assert_eq!(link.availability, Availability::Online);
            assert_eq!(link.plugin_id, PluginId::hoster("directhttp"));
            assert_eq!(
                link.properties.get("packageName").and_then(Value::as_str),
                Some("Series Title")
            );
        }
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn viewer_errors_map_to_file_not_found_and_plugin_defect() {
        let not_found = CrawlHarness::new(PluginId::decrypter("ComicWalkerCom"));
        not_found.expect(
            Method::Get,
            "https://comic-walker.com/viewer/ep1",
            FixtureResponse::new(404).text("gone"),
        );
        let err = decrypt("https://comic-walker.com/viewer/ep1", &not_found)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        not_found.assert_all_consumed();

        for body in [
            r#"<div data-api-endpoint-url='{"nc":"https://api.test"}'></div>"#,
            r#"<script>var data = {"episode_id":"ep-1"};</script>"#,
        ] {
            let defective = CrawlHarness::new(PluginId::decrypter("ComicWalkerCom"));
            defective.expect(
                Method::Get,
                "https://comic-walker.com/viewer/ep1",
                FixtureResponse::ok().text(body),
            );
            let err = decrypt("https://comic-walker.com/viewer/ep1", &defective)
                .await
                .expect_err("missing marker");
            assert_eq!(
                err.kind,
                PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
            );
            assert_eq!(err.message, "No images found");
            defective.assert_all_consumed();
        }
    }
}
