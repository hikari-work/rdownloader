//! `OneFichierComFolder` port (`jd/plugins/decrypter/OneFichierComFolder.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use super::{
    body_text, check_cancel, decrypter_error, decrypter_manifest, decrypter_profile, fetch,
    hoster_for, next_link, parse_size_token, password_candidates, percent_encode,
};
use crate::html;

const ONE_FICHIER_FOLDER_PATTERN: &str = r"https?://(?:www\.)?(?:1fichier\.com|alterupload\.com|cjoint\.net|desfichiers\.net|desfichiers\.com|dfichiers\.com|megadl\.fr|mesfichiers\.org|piecejointe\.net|pjointe\.com|tenvoi\.com|dl4free\.com)/(?:(?:[a-z]{2})/)?dir/([A-Za-z0-9]+)";
const ONE_FICHIER_HOST: &str = "1fichier.com";

/// Manifest for `OneFichierComFolder`.
pub fn one_fichier_com_folder_manifest() -> PluginManifest {
    decrypter_manifest(
        "decrypter:OneFichierComFolder",
        &[ONE_FICHIER_FOLDER_PATTERN],
    )
}

static FOLDER_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)dir/([A-Za-z0-9]+)").expect("onefichier folder id regex is valid")
});
static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r">(?:Shared folder|Dossier partagé)\s*([^<]*)<")
        .expect("onefichier title regex is valid")
});
static PASSWORD_FORM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).expect("form regex is valid")
});
static ACTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).expect("form action regex is valid")
});
static LINK_INFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Legacy used a quote backreference (\1); rewritten with an explicit ["'] class.
    Regex::new(r#"(?is)<a\s+href=["'](https?://(?:www\.)?(?:1fichier\.com|alterupload\.com|cjoint\.net|desfichiers\.net|desfichiers\.com|dfichiers\.com|megadl\.fr|mesfichiers\.org|piecejointe\.net|pjointe\.com|tenvoi\.com|dl4free\.com)/\?[a-z0-9]{5,20})["'][^>]*>([^\r\n\t]+)</a>\s*</td>\s*<td[^>]*>([^\r\n\t]+)</td>"#)
        .expect("onefichier link info regex is valid")
});

fn has_password_form(page: &str) -> bool {
    for caps in PASSWORD_FORM_RE.captures_iter(page) {
        let attrs = &caps[1];
        let body = &caps[2];
        if !html::extract_inputs(body)
            .iter()
            .any(|(name, _)| name == "pass")
        {
            continue;
        }
        let action = ACTION_RE
            .captures(attrs)
            .map(|caps| caps[1].trim().to_string())
            .unwrap_or_default();
        if action.is_empty() || action.to_ascii_lowercase().contains("/dir/") {
            return true;
        }
    }
    false
}

fn parse_json_links(
    body: &str,
    title: Option<&str>,
    input: &CryptedLink,
    cx: &CrawlContext,
    next_id: &mut u64,
) -> Result<Vec<rd_core::CrawledLink>, PluginError> {
    let entries: Value = serde_json::from_str(body).map_err(|_| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "invalid onefichier folder json",
        )
    })?;
    let Some(entries) = entries.as_array() else {
        return Err(decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "invalid onefichier folder json",
        ));
    };
    let mut links = Vec::new();
    for entry in entries {
        let Some(file) = entry.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid onefichier folder entry",
            ));
        };
        let filename = file
            .get("filename")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing onefichier filename",
                )
            })?;
        let url = file.get("link").and_then(Value::as_str).ok_or_else(|| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "missing onefichier link",
            )
        })?;
        let size = file.get("size").and_then(super::value_as_i64);
        let password_protected = file
            .get("password")
            .and_then(super::value_as_i64)
            .is_some_and(|value| value == 1);
        let acl_limited = file
            .get("acl")
            .and_then(super::value_as_i64)
            .is_some_and(|value| value == 1);
        let mut link = next_link(cx, next_id, url, hoster_for(url));
        link.name = filename.to_string();
        link.size = size.filter(|value| *value >= 0);
        link.availability = Availability::Online;
        link.url_origin = Some(input.url.clone());
        if password_protected {
            link.properties
                .insert("passwordProtected".to_string(), Value::Bool(true));
        }
        if acl_limited {
            link.properties
                .insert("acl_access_control_limit".to_string(), Value::Bool(true));
        }
        if let Some(title) = title {
            link.properties
                .insert("packageName".to_string(), Value::String(title.to_string()));
        }
        links.push(link);
    }
    Ok(links)
}

fn parse_html_links(
    page: &str,
    title: Option<&str>,
    password: Option<&str>,
    input: &CryptedLink,
    cx: &CrawlContext,
    next_id: &mut u64,
) -> Vec<rd_core::CrawledLink> {
    let mut links = Vec::new();
    for caps in LINK_INFO_RE.captures_iter(page) {
        let url = caps[1].to_string();
        let filename = html::html_unescape(caps[2].trim());
        let size = parse_size_token(caps[3].trim());
        let mut link = next_link(cx, next_id, url, hoster_for(&caps[1]));
        link.name = filename;
        link.size = size.filter(|value| *value >= 0);
        link.availability = Availability::Online;
        link.url_origin = Some(input.url.clone());
        if let Some(title) = title {
            link.properties
                .insert("packageName".to_string(), Value::String(title.to_string()));
        }
        if let Some(password) = password {
            link.properties
                .insert("password".to_string(), Value::String(password.to_string()));
        }
        links.push(link);
    }
    links
}

/// Crawls 1fichier folder links through the public website/JSON endpoints.
pub struct OneFichierComFolder {
    id: PluginId,
}

impl Default for OneFichierComFolder {
    fn default() -> Self {
        Self::new()
    }
}

impl OneFichierComFolder {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("OneFichierComFolder"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for OneFichierComFolder {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let folder_id = FOLDER_ID_RE
            .captures(&input.url)
            .map(|caps| caps[1].to_string())
            .ok_or_else(|| {
                decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing onefichier folder id",
                )
            })?;
        let folder_url = format!("https://{ONE_FICHIER_HOST}/dir/{folder_id}?lg=en");
        let folder_json_url = format!("https://{ONE_FICHIER_HOST}/dir/{folder_id}?json=1");
        let mut profile = decrypter_profile(false);

        let json_response = fetch(
            cx,
            &mut profile,
            RequestSpec::get(Url::parse(&folder_json_url).map_err(|_| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "bad onefichier url")
            })?),
        )
        .await?;
        let json_status = json_response.status;
        let json_content_type = json_response
            .header("content-type")
            .unwrap_or_default()
            .to_string();
        let json_body = body_text(cx, json_response).await?;
        match json_status {
            404 | 410 => {
                return Err(decrypter_error(
                    DecrypterRetryReason::FileNotFound,
                    "onefichier folder not found",
                ));
            }
            200..=299 => {}
            status => {
                return Err(decrypter_error(
                    DecrypterRetryReason::Host,
                    format!("onefichier status {status}"),
                ));
            }
        }

        let html_response = fetch(
            cx,
            &mut profile,
            RequestSpec::get(Url::parse(&folder_url).map_err(|_| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "bad onefichier url")
            })?),
        )
        .await?;
        let html_status = html_response.status;
        let mut page = body_text(cx, html_response).await?;
        match html_status {
            404 | 410 => {
                return Err(decrypter_error(
                    DecrypterRetryReason::FileNotFound,
                    "onefichier folder not found",
                ));
            }
            200..=299 => {}
            status => {
                return Err(decrypter_error(
                    DecrypterRetryReason::Host,
                    format!("onefichier status {status}"),
                ));
            }
        }
        let title = TITLE_RE
            .captures(&page)
            .map(|caps| caps[1].trim().to_string())
            .filter(|title| !title.is_empty());

        let is_json_body = json_content_type
            .trim()
            .eq_ignore_ascii_case("application/json; charset=utf-8")
            && json_body.starts_with('[');
        let mut next_id = 1u64;
        if is_json_body {
            let links = parse_json_links(&json_body, title.as_deref(), &input, cx, &mut next_id)?;
            check_cancel(cx)?;
            if !links.is_empty() {
                cx.distribute(links);
            }
            return Ok(());
        }

        let mut used_password: Option<String> = None;
        if has_password_form(&page) {
            let candidates = password_candidates(&input, self.pre_set_passwords());
            if candidates.is_empty() {
                return Err(decrypter_error(
                    DecrypterRetryReason::Password,
                    "onefichier folder requires password",
                ));
            }
            let post_url = Url::parse(&format!("{folder_url}&json=1")).map_err(|_| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "bad onefichier url")
            })?;
            let mut unlocked = None;
            for candidate in candidates {
                check_cancel(cx)?;
                let spec = RequestSpec::post(post_url.clone())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(format!("pass={}", percent_encode(&candidate)));
                let response = fetch(cx, &mut profile, spec).await?;
                let status = response.status;
                let body = body_text(cx, response).await?;
                if !(200..=299).contains(&status) {
                    return Err(decrypter_error(
                        DecrypterRetryReason::Host,
                        format!("onefichier status {status}"),
                    ));
                }
                if !has_password_form(&body) {
                    unlocked = Some((body, candidate));
                    break;
                }
            }
            let Some((body, password)) = unlocked else {
                return Err(decrypter_error(
                    DecrypterRetryReason::Password,
                    "wrong onefichier folder password",
                ));
            };
            page = body;
            used_password = Some(password);
        }

        let links = parse_html_links(
            &page,
            title.as_deref(),
            used_password.as_deref(),
            &input,
            cx,
            &mut next_id,
        );
        if links.is_empty() {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "Plugin broken",
            ));
        }
        check_cancel(cx)?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::json;

    use super::*;

    #[test]
    fn manifest_validates_and_matches_folder_urls() {
        let validated = assert_manifest_valid(&one_fichier_com_folder_manifest());
        for raw in [
            "https://1fichier.com/dir/abc123",
            "http://www.1fichier.com/dir/AbC123",
            "https://alterupload.com/en/dir/abc123",
            "https://dl4free.com/fr/dir/abc123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        assert!(!validated.matches_url(&Url::parse("https://1fichier.com/?abc12345").expect("url")));
    }

    #[tokio::test]
    async fn json_folder_lists_files_with_properties() {
        let plugin = OneFichierComFolder::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER01?json=1",
            FixtureResponse::ok()
                .header("Content-Type", "application/json; charset=utf-8")
                .text(
                    &json!([
                        {"filename": "one.zip", "size": 1234, "link": "https://1fichier.com/?aaa111", "password": 0, "acl": 0},
                        {"filename": "two.zip", "size": 5678, "link": "https://1fichier.com/?bbb222", "password": 1, "acl": 1}
                    ])
                    .to_string(),
                ),
        );
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER01?lg=en",
            FixtureResponse::ok()
                .text("<html><body><div>Shared folder My Pack</div></body></html>"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://1fichier.com/dir/FOLDER01"),
                &mut cx,
            )
            .await
            .expect("json folder");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "one.zip");
        assert_eq!(links[0].size, Some(1234));
        assert_eq!(links[0].url, "https://1fichier.com/?aaa111");
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0]
                .properties
                .get("packageName")
                .and_then(Value::as_str),
            Some("My Pack")
        );
        assert!(!links[0].properties.contains_key("passwordProtected"));
        assert_eq!(
            links[1].properties.get("passwordProtected"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            links[1].properties.get("acl_access_control_limit"),
            Some(&Value::Bool(true))
        );
    }

    #[tokio::test]
    async fn html_folder_parses_links_name_and_size() {
        let plugin = OneFichierComFolder::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER02?json=1",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>not json</html>"),
        );
        let page = r#"<html><body>Shared folder Html Pack
            <table><tr>
              <td><a href="https://1fichier.com/?abc12345">file-one.zip</a></td>
              <td>12.5 MB</td>
            </tr></table>
            </body></html>"#;
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER02?lg=en",
            FixtureResponse::ok().text(page),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("http://1fichier.com/dir/FOLDER02"),
                &mut cx,
            )
            .await
            .expect("html folder");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "file-one.zip");
        assert_eq!(links[0].size, Some(13_107_200));
        assert_eq!(links[0].url, "https://1fichier.com/?abc12345");
        assert_eq!(
            links[0]
                .properties
                .get("packageName")
                .and_then(Value::as_str),
            Some("Html Pack")
        );
    }

    #[tokio::test]
    async fn password_protected_html_folder_and_wrong_password() {
        let plugin = OneFichierComFolder::new();
        let locked = r#"<html><body><form action="/dir/FOLDER03" method="post"><input name="pass" type="password"></form></body></html>"#;
        let unlocked = r#"<html><body><table><tr><td><a href="https://1fichier.com/?xyz98765">secret.bin</a></td><td>5 KB</td></tr></table></body></html>"#;

        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER03?json=1",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>locked</html>"),
        );
        harness.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER03?lg=en",
            FixtureResponse::ok().text(locked),
        );
        harness.expect(
            Method::Post,
            "https://1fichier.com/dir/FOLDER03?lg=en&json=1",
            FixtureResponse::ok().text(locked),
        );
        harness.expect(
            Method::Post,
            "https://1fichier.com/dir/FOLDER03?lg=en&json=1",
            FixtureResponse::ok().text(unlocked),
        );
        let mut link = CryptedLink::new("https://1fichier.com/dir/FOLDER03");
        link.properties.insert(
            "crawlPassword".to_string(),
            Value::String("wrong".to_string()),
        );
        link.properties
            .insert("password".to_string(), Value::String("correct".to_string()));
        let mut cx = harness.context();
        plugin.decrypt(link, &mut cx).await.expect("unlocked");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "secret.bin");
        assert_eq!(links[0].size, Some(5 * 1024));
        assert_eq!(
            links[0].properties.get("password").and_then(Value::as_str),
            Some("correct")
        );
        let recorded = harness.recorded();
        let body =
            String::from_utf8(recorded[2].body.clone().expect("body").to_vec()).expect("utf8");
        assert_eq!(body, "pass=wrong");
        assert_eq!(
            recorded[2].header("content-type"),
            Some("application/x-www-form-urlencoded")
        );

        // Wrong-only password maps to typed PASSWORD retry reason.
        let wrong = CrawlHarness::new(plugin.id().clone());
        wrong.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER03?json=1",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>locked</html>"),
        );
        wrong.expect(
            Method::Get,
            "https://1fichier.com/dir/FOLDER03?lg=en",
            FixtureResponse::ok().text(locked),
        );
        wrong.expect(
            Method::Post,
            "https://1fichier.com/dir/FOLDER03?lg=en&json=1",
            FixtureResponse::ok().text(locked),
        );
        let mut link = CryptedLink::new("https://1fichier.com/dir/FOLDER03");
        link.properties
            .insert("password".to_string(), Value::String("nope".to_string()));
        let mut cx = wrong.context();
        let error = plugin
            .decrypt(link, &mut cx)
            .await
            .expect_err("wrong password");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        ));
    }

    #[tokio::test]
    async fn maps_not_found_and_broken_html() {
        let plugin = OneFichierComFolder::new();
        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://1fichier.com/dir/MISSING1?json=1",
            FixtureResponse::new(404),
        );
        let mut cx = missing.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://1fichier.com/dir/MISSING1"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let broken = CrawlHarness::new(plugin.id().clone());
        broken.expect(
            Method::Get,
            "https://1fichier.com/dir/BROKEN01?json=1",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>nothing</html>"),
        );
        broken.expect(
            Method::Get,
            "https://1fichier.com/dir/BROKEN01?lg=en",
            FixtureResponse::ok().text("<html><body>no links here</body></html>"),
        );
        let mut cx = broken.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://1fichier.com/dir/BROKEN01"),
                &mut cx,
            )
            .await
            .expect_err("broken");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        ));
    }
}
