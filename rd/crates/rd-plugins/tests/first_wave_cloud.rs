//! Standalone compile/test harness for the Slice D1 first-wave cloud module while the
//! integration owner still wires it into `lib.rs`.

#[path = "../src/first_wave_cloud.rs"]
mod first_wave_cloud;
#[allow(dead_code)]
#[path = "../src/html.rs"]
mod html;
#[path = "../src/http_util.rs"]
mod http_util;

use rd_plugin_api::testkit::{assert_manifest_valid, matched_plugin_id};
use rd_plugin_api::PluginRegistryBuilder;

#[test]
fn builtin_decrypters_expose_valid_manifests_and_legacy_ids() {
    let plugins = first_wave_cloud::builtin_decrypters();
    assert_eq!(plugins.len(), 7);
    let expected = [
        "decrypter:MegaNzFolder",
        "decrypter:MegaEncDecrypter",
        "decrypter:GoogleDriveCrawler",
        "decrypter:GoogleDriveDirectoryIndexCrawler",
        "decrypter:OneFichierComFolder",
        "decrypter:Keep2ShareCcDecrypter",
        "decrypter:MediafireComFolder",
    ];
    let mut builder = PluginRegistryBuilder::new();
    for ((manifest, plugin), expected_id) in plugins.into_iter().zip(expected) {
        assert_eq!(manifest.id, expected_id);
        assert_eq!(plugin.id().as_str(), expected_id);
        assert!(manifest.url_patterns.len() <= rd_plugin_api::MAX_URL_PATTERNS);
        for pattern in &manifest.url_patterns {
            assert!(pattern.len() <= rd_plugin_api::MAX_PATTERN_BYTES);
            assert!(
                !pattern.contains("(?=") && !pattern.contains("(?!"),
                "lookaround in {pattern}"
            );
        }
        assert_manifest_valid(&manifest);
        builder = builder
            .add_decrypter(manifest, plugin)
            .expect("add decrypter");
    }
    let registry = builder.build();
    assert_eq!(
        matched_plugin_id(
            &registry,
            &url::Url::parse("https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg")
                .expect("url")
        )
        .as_deref(),
        Some("decrypter:MegaNzFolder")
    );
    assert_eq!(
        matched_plugin_id(
            &registry,
            &url::Url::parse("https://k2s.cc/f/aaaaaaaaaaaaa").expect("url")
        )
        .as_deref(),
        Some("decrypter:Keep2ShareCcDecrypter")
    );
}
