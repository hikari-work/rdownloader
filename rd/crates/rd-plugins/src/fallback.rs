//! Reserved fallback host plugins: `Offline` and `UpdateRequired`
//! (docs/rust-gpui/08-plugin-system.md §11).
//!
//! The legacy `Offline` dead-host table is not extracted yet; both plugins are registered under
//! reserved `.invalid` hosts and resolved by id (`hoster:offline`, `hoster:updaterequired`).

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};

/// Stable Offline plugin id.
pub const OFFLINE_ID: &str = "hoster:offline";
/// Stable UpdateRequired plugin id.
pub const UPDATE_REQUIRED_ID: &str = "hoster:updaterequired";
/// Reserved host for the Offline fallback until the generated dead-host table lands.
pub const OFFLINE_RESERVED_HOST: &str = "offline.invalid";
/// Reserved host for the UpdateRequired fallback.
pub const UPDATE_REQUIRED_RESERVED_HOST: &str = "updaterequired.invalid";

fn fallback_manifest(id: &str, name: &str, host: &str) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        kind: PluginKind::Host,
        name: name.to_string(),
        display_name: Some(name.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![host.to_string()],
        url_patterns: Vec::new(),
        extensions: Vec::new(),
        features: PluginFeatures::INTERNAL,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest for the `Offline` fallback.
pub fn offline_manifest() -> PluginManifest {
    fallback_manifest(OFFLINE_ID, "Offline", OFFLINE_RESERVED_HOST)
}

/// Manifest for the `UpdateRequired` fallback.
pub fn update_required_manifest() -> PluginManifest {
    fallback_manifest(
        UPDATE_REQUIRED_ID,
        "UpdateRequired",
        UPDATE_REQUIRED_RESERVED_HOST,
    )
}

/// Host plugin marking every link as offline.
pub struct Offline {
    id: PluginId,
}

impl Default for Offline {
    fn default() -> Self {
        Self::new()
    }
}

impl Offline {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("offline"),
        }
    }
}

#[async_trait]
impl HostPlugin for Offline {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::INTERNAL
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        link.availability = Availability::Offline;
        Ok(Availability::Offline)
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::offline("link is offline"))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::offline("link is offline"))
    }
}

/// Host plugin signalling that the plugin set must be updated before handling the link.
pub struct UpdateRequired {
    id: PluginId,
}

impl Default for UpdateRequired {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateRequired {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("updaterequired"),
        }
    }
}

#[async_trait]
impl HostPlugin for UpdateRequired {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::INTERNAL
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        link.availability = Availability::Uncheckable;
        Ok(Availability::Uncheckable)
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("UpdateRequired"))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect("UpdateRequired"))
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_plugin_api::testkit::PluginTestHarness;
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    #[tokio::test]
    async fn offline_reports_offline_on_check_and_handle() {
        let plugin = Offline::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let mut link = harness.link("https://dead.test/file.zip");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);

        let download = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let mut link = download.link("https://dead.test/file.zip");
        let err = download
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline handle");
        assert_eq!(err.kind, PluginErrorKind::Offline);
    }

    #[tokio::test]
    async fn update_required_is_uncheckable_and_defect_on_handle() {
        let plugin = UpdateRequired::new();
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        let mut link = harness.link("https://old.test/file.zip");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);

        let download = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        let mut link = download.link("https://old.test/file.zip");
        let err = download
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("defect");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(err.message, "UpdateRequired");
    }
}
