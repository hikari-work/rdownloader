//! `GenericAutoContainer`: detects remote container URLs and drives container import
//! (`jd/plugins/decrypter/GenericAutoContainer.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::PluginId;
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use super::generic_common::{
    auto_import_enabled, auto_import_schema, check_cancel, distribute_urls,
};
use crate::http_util::{map_http_error, plugin_profile};

/// Stable GenericAutoContainer plugin id.
pub const AUTO_CONTAINER_ID: &str = "decrypter:GenericAutoContainer";

/// Legacy URL pattern from the annotation (`autoImportContainer` gates matching in `canHandle`).
const AUTO_CONTAINER_PATTERN: &str = r"https?://[\w\.\:\-@]*/.*\.(dlc|ccf|rsdf|nzb|sfdl)$";

static CONTAINER_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(AUTO_CONTAINER_PATTERN).expect("auto container URL pattern compiles")
});

/// Manifest for `GenericAutoContainer`.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: AUTO_CONTAINER_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericAutoContainer".to_string(),
        display_name: Some("GenericAutoContainer".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![AUTO_CONTAINER_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: Some(auto_import_schema()),
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Container extension captured from a matching URL, lowercased.
pub fn container_type(url: &str) -> Option<String> {
    let captures = CONTAINER_TYPE_RE.captures(url)?;
    Some(captures.get(1)?.as_str().to_ascii_lowercase())
}

fn forward_unchanged(cx: &CrawlContext, url: &str) {
    distribute_urls(cx, vec![url.to_string()]);
}

fn looks_like_container(
    content_type: Option<&str>,
    content_length: Option<u64>,
    disposition: Option<&str>,
    container: &str,
) -> bool {
    let content_type = content_type.map(str::to_ascii_lowercase);
    let disposition_matches =
        disposition.is_some_and(|name| name.to_ascii_lowercase().contains(container));
    let maybe_dlc = container == "dlc"
        && content_type
            .as_deref()
            .is_some_and(|ct| ct.contains("text"));
    let binary_or_dlc = content_type.is_none()
        || maybe_dlc
        || !content_type.as_deref().unwrap_or("").contains("text");
    disposition_matches || (content_length.is_some_and(|length| length > 100) && binary_or_dlc)
}

/// Decrypter auto-importing remote DLC/CCF/RSDF/NZB/SFDL containers.
pub struct GenericAutoContainer {
    id: PluginId,
}

impl Default for GenericAutoContainer {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericAutoContainer {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericAutoContainer"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericAutoContainer {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    fn can_handle(&self, url: &Url, cx: &CrawlContext) -> bool {
        auto_import_enabled(cx) && CONTAINER_TYPE_RE.is_match(url.as_str())
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let Some(container) = container_type(&input.url) else {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "url is not a container url",
            ));
        };
        if !auto_import_enabled(cx) {
            forward_unchanged(cx, &input.url);
            return Ok(());
        }
        // `.nzb` has a dedicated generic decrypter that parses the XML into `nzb://` links.
        if container == "nzb" {
            forward_unchanged(cx, &input.url);
            return Ok(());
        }
        let url = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid container url")
        })?;
        let mut profile = plugin_profile();
        let response = cx
            .http
            .request(&mut profile, RequestSpec::get(url))
            .await
            .map_err(map_http_error)?;
        check_cancel(cx)?;
        if !(200..=299).contains(&response.status) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                format!("container url returned status {}", response.status),
            ));
        }
        let content_type = response.header("content-type").map(str::to_string);
        let content_length = response.content_length();
        let disposition = response.content_disposition_filename();
        if !looks_like_container(
            content_type.as_deref(),
            content_length,
            disposition.as_deref(),
            &container,
        ) {
            forward_unchanged(cx, &input.url);
            return Ok(());
        }
        // The crawler pipeline currently imports containers only for local `file://` inputs;
        // it exposes no hook to import fetched remote container bytes. Report the gap with a
        // typed plugin error instead of faking an import.
        Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            format!("remote container auto-import hook unavailable for .{container} container"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse, Method};
    use rd_plugin_api::{MemoryPluginConfigStore, PluginConfigStore, PluginErrorKind};
    use std::sync::Arc;

    use super::*;

    #[test]
    fn manifest_and_extension_matching() {
        let manifest = manifest();
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        assert!(manifest.config_schema.is_some());
        manifest.validate().expect("manifest validates");
        assert_eq!(
            container_type("https://host.test/a.dlc").as_deref(),
            Some("dlc")
        );
        assert_eq!(
            container_type("https://host.test/a.ccf").as_deref(),
            Some("ccf")
        );
        assert_eq!(
            container_type("https://host.test/a.rsdf").as_deref(),
            Some("rsdf")
        );
        assert_eq!(
            container_type("https://host.test/a.nzb").as_deref(),
            Some("nzb")
        );
        assert_eq!(
            container_type("https://host.test/a.sfdl").as_deref(),
            Some("sfdl")
        );
        assert_eq!(container_type("https://host.test/a.txt"), None);
    }

    #[test]
    fn auto_import_config_gates_handling() {
        let plugin = GenericAutoContainer::new();
        let url = Url::parse("https://host.test/a.dlc").unwrap();
        let default_harness = CrawlHarness::new(PluginId::decrypter("GenericAutoContainer"));
        let cx = default_harness.context();
        assert!(plugin.can_handle(&url, &cx));

        let store = Arc::new(MemoryPluginConfigStore::new());
        store
            .set("auto_import_container", serde_json::Value::Bool(false))
            .unwrap();
        let disabled =
            CrawlHarness::new(PluginId::decrypter("GenericAutoContainer")).config(store.clone());
        let cx = disabled.context();
        assert!(!plugin.can_handle(&url, &cx));
    }

    #[tokio::test]
    async fn forwards_nzb_and_non_container_responses_without_importing() {
        let plugin = GenericAutoContainer::new();
        let nzb_harness = CrawlHarness::new(PluginId::decrypter("GenericAutoContainer"));
        let mut cx = nzb_harness.context();
        plugin
            .decrypt(CryptedLink::new("https://host.test/book.nzb"), &mut cx)
            .await
            .expect("nzb forward");
        assert_eq!(nzb_harness.links()[0].url, "https://host.test/book.nzb");
        assert!(nzb_harness.recorded().is_empty());

        let harness = CrawlHarness::new(PluginId::decrypter("GenericAutoContainer"));
        harness.expect(
            Method::Get,
            "https://host.test/page.dlc",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>not a container</html>"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://host.test/page.dlc"), &mut cx)
            .await
            .expect("forward");
        assert_eq!(harness.links()[0].url, "https://host.test/page.dlc");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn disabled_config_forwards_unchanged() {
        let plugin = GenericAutoContainer::new();
        let store = Arc::new(MemoryPluginConfigStore::new());
        store
            .set("auto_import_container", serde_json::Value::Bool(false))
            .unwrap();
        let harness = CrawlHarness::new(PluginId::decrypter("GenericAutoContainer")).config(store);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://host.test/a.dlc"), &mut cx)
            .await
            .expect("forward");
        assert_eq!(harness.links()[0].url, "https://host.test/a.dlc");
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn container_detection_reports_missing_crawler_hook() {
        let plugin = GenericAutoContainer::new();
        let harness = CrawlHarness::new(PluginId::decrypter("GenericAutoContainer"));
        harness.expect(
            Method::Get,
            "https://host.test/book.dlc",
            FixtureResponse::ok()
                .header("Content-Type", "application/octet-stream")
                .header("Content-Length", "200")
                .text("container-bytes"),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://host.test/book.dlc"), &mut cx)
            .await
            .expect_err("hook gap");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
        assert!(err.message.contains("auto-import hook unavailable"));
        harness.assert_all_consumed();
    }
}
