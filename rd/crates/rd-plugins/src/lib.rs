//! Built-in plugin set for RDownloader (docs/rust-gpui/08-plugin-system.md §11-§12).
//!
//! Includes the DirectHTTP generic hoster, the Offline/UpdateRequired fallbacks, the generic
//! `XFileSharingProBasic` core configured for a small honest host table, and minimal generic
//! decrypters. All manifests validate; [`registry`] builds the immutable snapshot.

mod decrypter;
pub mod direct_http;
mod fallback;
mod html;
mod http_util;
pub mod inventory;
pub mod xfs;

use std::sync::Arc;

use rd_plugin_api::{
    DecrypterPlugin, HostPlugin, PluginLoadError, PluginManifest, PluginRegistry,
    PluginRegistryBuilder,
};

pub use decrypter::{
    redirectors_manifest, xfs_folder_manifest, GenericRedirectors, XfsFolderDecrypter,
    REDIRECTORS_ID, XFS_FOLDER_ID,
};
pub use direct_http::{DirectHttp, DIRECT_HTTP_ID};
pub use fallback::{Offline, UpdateRequired, OFFLINE_ID, UPDATE_REQUIRED_ID};
pub use inventory::{InventoryCoverage, InventorySummary};
pub use xfs::{xfs_hosts, XfsHostConfig, XfsPlugin};

fn host_plugins() -> Vec<(PluginManifest, Arc<dyn HostPlugin>)> {
    let mut plugins: Vec<(PluginManifest, Arc<dyn HostPlugin>)> = vec![
        (direct_http::manifest(), Arc::new(DirectHttp::new())),
        (fallback::offline_manifest(), Arc::new(Offline::new())),
        (
            fallback::update_required_manifest(),
            Arc::new(UpdateRequired::new()),
        ),
    ];
    for config in xfs::xfs_hosts() {
        plugins.push((xfs::manifest(config), Arc::new(XfsPlugin::new(config))));
    }
    plugins
}

fn decrypter_plugins() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![
        (
            decrypter::redirectors_manifest(),
            Arc::new(GenericRedirectors::new()),
        ),
        (
            decrypter::xfs_folder_manifest(),
            Arc::new(XfsFolderDecrypter::new()),
        ),
    ]
}

/// Manifests for every built-in plugin, in registration order.
pub fn builtin_manifests() -> Vec<PluginManifest> {
    host_plugins()
        .into_iter()
        .map(|(manifest, _)| manifest)
        .chain(
            decrypter_plugins()
                .into_iter()
                .map(|(manifest, _)| manifest),
        )
        .collect()
}

/// Build the registry, surfacing manifest/runtime errors.
pub fn try_registry() -> Result<PluginRegistry, PluginLoadError> {
    let mut builder = PluginRegistryBuilder::new();
    for (manifest, plugin) in host_plugins() {
        builder = builder.add_host(manifest, plugin)?;
    }
    for (manifest, plugin) in decrypter_plugins() {
        builder = builder.add_decrypter(manifest, plugin)?;
    }
    Ok(builder.build())
}

/// Registry populated with every built-in plugin.
pub fn registry() -> PluginRegistry {
    try_registry().expect("builtin plugin manifests validate")
}

#[cfg(test)]
mod tests {
    use rd_core::PluginId;
    use rd_plugin_api::testkit::{assert_manifest_valid, assert_matcher_table};
    use rd_plugin_api::PluginFeatures;

    use super::*;

    #[test]
    fn builtin_manifests_validate_and_registry_registers_all() {
        let manifests = builtin_manifests();
        assert_eq!(manifests.len(), 3 + xfs_hosts().len() + 2);
        for manifest in &manifests {
            assert_manifest_valid(manifest);
        }
        let registry = registry();
        assert_eq!(registry.len(), manifests.len());
        assert!(registry.diagnostics().is_empty());
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("directhttp"))
            .is_some());
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("offline"))
            .is_some());
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("updaterequired"))
            .is_some());
        assert!(registry
            .decrypter_by_id(&PluginId::decrypter("GenericRedirectors"))
            .is_some());
        assert!(registry
            .decrypter_by_id(&PluginId::decrypter("GenericXFileShareProFolder"))
            .is_some());

        let direct = registry
            .descriptor(&PluginId::hoster("directhttp"))
            .expect("directhttp descriptor");
        assert_eq!(
            direct.manifest.features,
            PluginFeatures::GENERIC | PluginFeatures::INTERNAL
        );
        assert!(direct.is_active());
        for config in xfs_hosts() {
            assert!(registry
                .host_plugin_by_id(&PluginId::hoster(config.host))
                .is_some());
        }
    }

    #[test]
    fn matcher_table_routes_direct_urls_configured_hosts_and_decrypters() {
        let registry = registry();
        assert_matcher_table(
            &registry,
            &[
                ("https://apkadmin.com/file/abc123", "hoster:apkadmin.com"),
                ("https://www.anafast.org/file/xyz789", "hoster:anafast.org"),
                ("https://anonfile.de/file/qwerty", "hoster:anonfile.de"),
                ("https://example.test/some/file.iso", "hoster:directhttp"),
                ("http://example.test/file.iso", "hoster:directhttp"),
                (
                    "https://apkadmin.com/folder/abc123",
                    "decrypter:GenericXFileShareProFolder",
                ),
                ("https://bit.ly/abc123", "decrypter:GenericRedirectors"),
                ("ftp://example.test/file.iso", "unhandled"),
            ],
        );
    }
}
