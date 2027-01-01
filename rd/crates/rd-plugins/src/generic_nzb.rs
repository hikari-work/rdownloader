//! `GenericNZBDecrypter`: detects remote NZB files and parses them into `nzb://` links
//! (`jd/plugins/decrypter/GenericNZBDecrypter.java`).

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{ArchiveInfo, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use super::generic_common::{
    auto_import_enabled, auto_import_schema, check_cancel, crawled_link, distribute_urls,
    percent_encode_component,
};
use crate::http_util::{map_http_error, plugin_profile};

/// Stable GenericNZBDecrypter plugin id.
pub const NZB_ID: &str = "decrypter:GenericNZBDecrypter";

/// Legacy URL pattern from the annotation.
const NZB_PATTERN: &str = r#"https?://.+/.*\.nzb($|(\?|&)[^\s<>"']*)"#;

static FORBIDDEN_XML_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<!(?:DOCTYPE|ENTITY)\b").expect("forbidden xml regex compiles")
});
static NZB_FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<file\b([^>]*)>"#).expect("nzb file regex compiles"));
static SUBJECT_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\bsubject\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("subject attr regex compiles")
});
static NZB_FILENAME_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^([^\{]+)\{\{(.*?)\}\}\.nzb$").expect("nzb filename scheme regex compiles")
});

/// Manifest for `GenericNZBDecrypter`.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: NZB_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericNZBDecrypter".to_string(),
        display_name: Some("GenericNZBDecrypter".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![NZB_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: Some(auto_import_schema()),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Extract NZB file subjects from XML without DTD/entity expansion.
pub fn parse_nzb_subjects(body: &str) -> Result<Vec<String>, PluginError> {
    if FORBIDDEN_XML_RE.is_match(body) {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "nzb dtd and entities are not allowed",
        ));
    }
    if !body.to_ascii_lowercase().contains("<nzb") {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "invalid nzb container",
        ));
    }
    let mut seen = HashSet::new();
    let mut subjects = Vec::new();
    for captures in NZB_FILE_RE.captures_iter(body) {
        let Some(attrs) = captures.get(1) else {
            continue;
        };
        let Some(subject_caps) = SUBJECT_ATTR_RE.captures(attrs.as_str()) else {
            continue;
        };
        let raw_subject = subject_caps
            .get(1)
            .or_else(|| subject_caps.get(2))
            .map_or("", |m| m.as_str());
        let subject = xml_unescape(raw_subject).trim().to_string();
        if subject.is_empty() || !seen.insert(subject.clone()) {
            continue;
        }
        subjects.push(subject);
    }
    if subjects.is_empty() {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "nzb container has no files",
        ));
    }
    Ok(subjects)
}

/// Extract an archive password from the legacy `Title{{password}}.nzb` filename scheme.
pub fn password_from_filename(filename: &str) -> Option<String> {
    let captures = NZB_FILENAME_SCHEME_RE.captures(filename.trim())?;
    let password = captures.get(2)?.as_str();
    (!password.is_empty()).then(|| password.to_string())
}

/// Decrypter that imports remote NZB files when container auto-import is enabled.
pub struct GenericNZBDecrypter {
    id: PluginId,
}

impl Default for GenericNZBDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericNZBDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericNZBDecrypter"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericNZBDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let original = input.url.trim().to_string();
        if !auto_import_enabled(cx) {
            // Forward to the next handler (DirectHTTP downloads the .nzb file).
            distribute_urls(cx, vec![original]);
            return Ok(());
        }
        let url = Url::parse(&original).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid nzb url")
        })?;
        let mut profile = plugin_profile();
        let request = RequestSpec::get(url).header("Accept-Encoding", "identity");
        let response = cx
            .http
            .request(&mut profile, request)
            .await
            .map_err(map_http_error)?;
        check_cancel(cx)?;
        let status = response.status;
        if matches!(status, 403 | 404 | 410) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                format!("nzb url returned status {status}"),
            ));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Host,
                format!("nzb url returned status {status}"),
            ));
        }
        let content_type = response
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let disposition = response.content_disposition_filename();
        let final_url = response.url.clone();
        let bytes = response.body.bytes().await.map_err(map_http_error)?;
        check_cancel(cx)?;
        let body = String::from_utf8_lossy(&bytes).into_owned();
        let lower = body.to_ascii_lowercase();
        let looks_nzb = content_type.contains("nzb")
            || body.trim_start().starts_with("<?xml")
            || lower.contains("<nzb");
        if !looks_nzb {
            // Non-NZB response: forward the original URL as fallback.
            distribute_urls(cx, vec![original]);
            return Ok(());
        }
        let subjects = parse_nzb_subjects(&body)?;
        let filename = disposition
            .or_else(|| rd_core::url_file_name(final_url.as_str()))
            .unwrap_or_default();
        let password = password_from_filename(&filename);
        let mut links = Vec::with_capacity(subjects.len());
        for (index, subject) in subjects.into_iter().enumerate() {
            let raw_url = format!("nzb://{}", percent_encode_component(&subject));
            let Some(mut link) = crawled_link(index, &raw_url, PluginId::hoster("nzb"), cx) else {
                continue;
            };
            link.name = subject;
            if let Some(password) = &password {
                link.archive = Some(ArchiveInfo {
                    id: None,
                    auto_extract: false,
                    passwords: vec![password.clone()],
                });
            }
            links.push(link);
        }
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse, Method};
    use rd_plugin_api::{MemoryPluginConfigStore, PluginConfigStore, PluginErrorKind};
    use std::sync::Arc;

    use super::*;

    const NZB_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b" date="1" subject="&quot;Movie.mkv&quot; yEnc (1/2)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="1" number="1">abc</segment></segments>
  </file>
  <file poster="a@b" date="1" subject="&quot;Movie.part2.rar&quot; yEnc (2/2)">
    <groups><group>alt.test</group></groups>
  </file>
</nzb>"#;

    #[test]
    fn manifest_covers_legacy_pattern_and_config() {
        let manifest = manifest();
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        assert!(manifest.config_schema.is_some());
        let validated = manifest.validate().expect("manifest validates");
        assert!(validated.matches_url(&Url::parse("http://a/.nzb").unwrap()));
        assert!(
            validated.matches_url(&Url::parse("https://host.test/release.nzb?token=abc").unwrap())
        );
        assert!(!validated.matches_url(&Url::parse("https://host.test/release.zip").unwrap()));
    }

    #[tokio::test]
    async fn parses_nzb_and_password_from_filename_scheme() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericNZBDecrypter"));
        harness.expect(
            Method::Get,
            "https://host.test/Movie%7B%7Bsecret%7D%7D.nzb",
            FixtureResponse::ok()
                .header("Content-Type", "application/x-nzb")
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"Movie{{secret}}.nzb\"",
                )
                .text(NZB_XML),
        );
        let plugin = GenericNZBDecrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://host.test/Movie{{secret}}.nzb"),
                &mut cx,
            )
            .await
            .expect("nzb");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert!(links[0].url.starts_with("nzb://"));
        assert_eq!(links[0].name, "\"Movie.mkv\" yEnc (1/2)");
        assert_eq!(links[0].plugin_id, PluginId::hoster("nzb"));
        let archive = links[0].archive.as_ref().expect("archive info");
        assert_eq!(archive.passwords, vec!["secret".to_string()]);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn forwards_when_config_disabled_or_response_is_not_nzb() {
        let plugin = GenericNZBDecrypter::new();
        let store = Arc::new(MemoryPluginConfigStore::new());
        store
            .set("auto_import_container", serde_json::Value::Bool(false))
            .unwrap();
        let harness = CrawlHarness::new(PluginId::decrypter("GenericNZBDecrypter")).config(store);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://host.test/release.nzb"), &mut cx)
            .await
            .expect("forward");
        assert_eq!(harness.links()[0].url, "https://host.test/release.nzb");
        assert!(harness.recorded().is_empty());

        let fallback = CrawlHarness::new(PluginId::decrypter("GenericNZBDecrypter"));
        fallback.expect(
            Method::Get,
            "https://host.test/plain.nzb",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>not an nzb</html>"),
        );
        let mut cx = fallback.context();
        plugin
            .decrypt(CryptedLink::new("https://host.test/plain.nzb"), &mut cx)
            .await
            .expect("non-nzb fallback");
        assert_eq!(fallback.links()[0].url, "https://host.test/plain.nzb");
        fallback.assert_all_consumed();
    }

    #[tokio::test]
    async fn rejects_dtd_and_maps_http_errors() {
        let plugin = GenericNZBDecrypter::new();
        let harness = CrawlHarness::new(PluginId::decrypter("GenericNZBDecrypter"));
        harness.expect(
            Method::Get,
            "https://host.test/evil.nzb",
            FixtureResponse::ok()
                .header("Content-Type", "application/x-nzb")
                .text("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY x \"y\">]><nzb/>"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://host.test/evil.nzb"), &mut cx)
            .await
            .expect_err("dtd rejected");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );

        let missing = CrawlHarness::new(PluginId::decrypter("GenericNZBDecrypter"));
        missing.expect(
            Method::Get,
            "https://host.test/gone.nzb",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://host.test/gone.nzb"), &mut cx)
            .await
            .expect_err("missing");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }
}
