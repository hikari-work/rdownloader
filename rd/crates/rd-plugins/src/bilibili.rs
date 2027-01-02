//! `BilibiliCom` native hoster for synthetic `bilibilidecrypted.com/<digits>` links.
//!
//! Ported from `jd/plugins/hoster/BilibiliCom.java` (revision 39323). The
//! `BilibiliComDecrypter` emits these placeholder links with the real CDN URL in the `mainLink`
//! property; this hoster resolves that property directly with no HTTP probe.

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use serde_json::Value;

pub const BILIBILI_HOST_ID: &str = "bilibilidecrypted.com";
const REFERER: &str = "https://www.bilibili.com";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{BILIBILI_HOST_ID}"),
        kind: PluginKind::Host,
        name: "BilibiliCom".to_string(),
        display_name: Some("bilibili.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![BILIBILI_HOST_ID.to_string()],
        url_patterns: vec![r"^https://bilibilidecrypted\.com/\d+$".to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct BilibiliCom {
    id: PluginId,
}

impl Default for BilibiliCom {
    fn default() -> Self {
        Self::new()
    }
}

impl BilibiliCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(BILIBILI_HOST_ID),
        }
    }
}

#[async_trait]
impl HostPlugin for BilibiliCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let main_link = link
            .properties
            .get("mainLink")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| PluginError::defect("bilibili mainLink missing"))?;
        Ok(DownloadableSpec {
            url: main_link.to_string(),
            headers: vec![("Referer".to_string(), REFERER.to_string())],
            filename: (!link.name.is_empty()).then(|| link.name.clone()),
            size: link.size,
            resumeable: true,
            // Legacy FREE_MAXCHUNKS = 0: no plugin cap; the engine applies MaxChunksPerFile.
            max_chunks: 0,
            range_supported: None,
            hash_info: link.hash_info.clone(),
            traffic_required: None,
        })
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.handle_free(link, cx).await
    }
}

#[cfg(test)]
mod tests {
    use rd_core::AccountType;
    use rd_plugin_api::testkit::PluginTestHarness;
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};
    use serde_json::json;

    use super::*;

    const PLACEHOLDER_URL: &str = "https://bilibilidecrypted.com/170000000000000";

    fn harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(BILIBILI_HOST_ID), env)
    }

    #[tokio::test]
    async fn check_link_is_online_without_http_or_properties() {
        let plugin = BilibiliCom::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(PLACEHOLDER_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn handle_free_uses_main_link_with_bilibili_referer() {
        let plugin = BilibiliCom::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = harness.link(PLACEHOLDER_URL);
        link.name = "Demo.flv".to_string();
        link.size = Some(777);
        link.properties
            .insert("mainLink".to_string(), json!("https://cdn.test/video.flv"));
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/video.flv");
        assert_eq!(
            spec.headers,
            vec![(
                "Referer".to_string(),
                "https://www.bilibili.com".to_string()
            )]
        );
        assert_eq!(spec.filename, Some("Demo.flv".to_string()));
        assert_eq!(spec.size, Some(777));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn missing_or_blank_main_link_is_defect() {
        let plugin = BilibiliCom::new();
        for main_link in [None, Some(""), Some("   ")] {
            let harness = harness(PluginEnvironment::Download);
            let mut link = harness.link(PLACEHOLDER_URL);
            if let Some(value) = main_link {
                link.properties.insert("mainLink".to_string(), json!(value));
            }
            let err = harness
                .handle(&plugin, &mut link, None)
                .await
                .expect_err("defect");
            assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        }
    }

    #[tokio::test]
    async fn handle_premium_matches_free() {
        let plugin = BilibiliCom::new();
        let harness = harness(PluginEnvironment::Download);
        let account = harness.account(BILIBILI_HOST_ID, AccountType::Free);
        let mut link = harness.link(PLACEHOLDER_URL);
        link.name = "Demo.flv".to_string();
        link.size = Some(777);
        link.properties
            .insert("mainLink".to_string(), json!("https://cdn.test/video.flv"));
        let free = harness
            .handle(&plugin, &mut link.clone(), None)
            .await
            .expect("free");
        let premium = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium");
        assert_eq!(premium, free);
    }
}
