//! Built-in plugin set for RDownloader (docs/rust-gpui/08-plugin-system.md §11-§12).
//!
//! Includes the DirectHTTP generic hoster, the Offline/UpdateRequired fallbacks, the generic
//! `XFileSharingProBasic` hoster core, and the native, family-overlay, first-wave and embedded
//! declarative decrypters. All manifests validate; [`registry`] builds the immutable snapshot.

pub mod abstract_chan;
pub mod adlinkfly;
pub mod archive_org_host;
pub mod bandcamp;
pub mod bilibili;
pub mod booru_org;
pub mod comic_walker;
mod declarative_builtins;
mod decrypter;
pub mod direct_http;
mod fallback;
mod family_hooks;
pub mod family_overlays;
pub mod first_wave_cloud;
pub mod flickr;
pub mod fshare_vn;
pub mod gdrive;
pub mod gta5mods;
pub mod hosters;
mod html;
mod http_util;
pub mod imdb_com_crawler;
pub mod imgur;
pub mod inventory;
pub mod keep2share_host;
pub mod kvs;
pub mod m3u8_host;
pub mod media;
pub mod mediafire;
pub mod mixcloud;
pub mod moddb;
pub mod odysee;
pub mod pastebin;
pub mod pixiv;
pub mod porn_embed;
pub mod safe_linking;
pub mod soundcloud;
pub mod turbobit;
pub mod twitch;
pub mod vidara;
pub mod vimeo;
pub mod xfs;
pub mod xfs_folder;
pub mod yeti_folder;
pub mod yeti_host;
pub mod zophar_net;

use std::sync::Arc;

use rd_plugin_api::{
    DecrypterPlugin, HostPlugin, PluginLoadError, PluginManifest, PluginRegistry,
    PluginRegistryBuilder,
};

pub use decrypter::{redirectors_manifest, GenericRedirectors, REDIRECTORS_ID};
pub use direct_http::{DirectHttp, DIRECT_HTTP_ID};
pub use fallback::{Offline, UpdateRequired, OFFLINE_ID, UPDATE_REQUIRED_ID};
pub use inventory::{InventoryCoverage, InventorySummary};
pub use xfs::{xfs_hosts, XfsHostConfig, XfsPlugin};
pub use yeti_host::{yeti_hosts, YetiHostConfig, YetiHostPlugin};

fn host_plugins() -> Vec<(PluginManifest, Arc<dyn HostPlugin>)> {
    let mut plugins: Vec<(PluginManifest, Arc<dyn HostPlugin>)> = vec![
        (direct_http::manifest(), Arc::new(DirectHttp::new())),
        (fallback::offline_manifest(), Arc::new(Offline::new())),
        (
            fallback::update_required_manifest(),
            Arc::new(UpdateRequired::new()),
        ),
        (bilibili::manifest(), Arc::new(bilibili::BilibiliCom::new())),
        (bandcamp::manifest(), Arc::new(bandcamp::BandCampCom::new())),
        (
            soundcloud::manifest(),
            Arc::new(soundcloud::SoundcloudCom::new()),
        ),
        (vimeo::manifest(), Arc::new(vimeo::VimeoCom::new())),
        (m3u8_host::manifest(), Arc::new(m3u8_host::M3u8Host::new())),
        (
            mediafire::manifest(),
            Arc::new(mediafire::MediafireCom::new()),
        ),
        (gdrive::manifest(), Arc::new(gdrive::GoogleDrive::new())),
        (imgur::manifest(), Arc::new(imgur::ImgurComHoster::new())),
        (odysee::manifest(), Arc::new(odysee::OdyseeCom::new())),
        (vidara::manifest(), Arc::new(vidara::VidaraTo::new())),
        (mixcloud::manifest(), Arc::new(mixcloud::MixCloudCom::new())),
        (flickr::manifest(), Arc::new(flickr::FlickrCom::new())),
        (
            booru_org::host_manifest(),
            Arc::new(booru_org::BooruOrgHost::new()),
        ),
        (twitch::manifest(), Arc::new(twitch::TwitchTv::new())),
        (
            keep2share_host::manifest(),
            Arc::new(keep2share_host::Keep2ShareCc::new()),
        ),
        (moddb::hoster_manifest(), Arc::new(moddb::ModDbCom::new())),
        (pixiv::manifest(), Arc::new(pixiv::PixivNet::new())),
        (turbobit::manifest(), Arc::new(turbobit::TurboBitNet::new())),
        (
            fshare_vn::manifest(),
            Arc::new(fshare_vn::FShareVnPlugin::new()),
        ),
        (
            archive_org_host::manifest(),
            Arc::new(archive_org_host::ArchiveOrg::new()),
        ),
    ];
    for config in xfs::xfs_hosts() {
        plugins.push((xfs::manifest(config), Arc::new(XfsPlugin::new(config))));
    }
    plugins.extend(hosters::builtin_hosters());
    plugins.extend(kvs::builtin_host_plugins());
    plugins.extend(yeti_host::builtin_host_plugins());
    plugins
}

fn decrypter_plugins() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    let mut plugins = decrypter::builtin_decrypters();
    plugins.extend(abstract_chan::builtin_decrypters());
    plugins.push((
        comic_walker::manifest(),
        Arc::new(comic_walker::ComicWalkerCom::new()),
    ));
    plugins.extend(xfs_folder::builtin_decrypters());
    plugins.extend(yeti_folder::builtin_decrypters());
    plugins.extend(safe_linking::builtin_decrypters());
    plugins.extend(media::builtin_decrypters());
    plugins.extend(family_overlays::builtin_decrypters());
    plugins.extend(first_wave_cloud::builtin_decrypters());
    plugins.push((gta5mods::manifest(), Arc::new(gta5mods::Gta5ModsCom::new())));
    plugins.extend(moddb::builtin_decrypters());
    plugins.extend(declarative_builtins::builtin_decrypters());
    plugins.push((
        imdb_com_crawler::manifest(),
        Arc::new(imdb_com_crawler::ImdbComCrawler::new()),
    ));
    plugins.push((
        zophar_net::manifest(),
        Arc::new(zophar_net::ZopharNetCrawler::new()),
    ));
    plugins.extend(booru_org::builtin_decrypters());
    plugins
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
        assert_eq!(
            manifests.len(),
            23 + xfs_hosts().len()
                + hosters::builtin_hosters().len()
                + kvs::kvs_hosts().len()
                + yeti_hosts().len()
                + decrypter_plugins().len()
        );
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
            .host_plugin_by_id(&PluginId::hoster("bilibilidecrypted.com"))
            .is_some());
        for id in [
            "bandcamp.com",
            "m3u8",
            "mediafire.com",
            "fshare.vn",
            "mixcloud.com",
            "k2s.cc",
            "vidara.to",
            "bilibilidecrypted.com",
            "soundclouddecrypted.com",
            "vimeo.com",
            "tbib.org",
            "twitch.tv",
            "turbobit.net",
        ] {
            assert!(registry.host_plugin_by_id(&PluginId::hoster(id)).is_some());
        }
        assert!(registry
            .decrypter_by_id(&PluginId::decrypter("GenericRedirectors"))
            .is_some());
        for id in [
            "TinyurlCom",
            "StayonlinePro",
            "TopDocumentaryFilmsCom",
            "ArchiveOrgCrawler",
            "WebArchiveOrg",
            "RedditComCrawler",
            "SoundCloudComDecrypter",
            "BilibiliComDecrypter",
            "TwitterComShorturls",
            "MegaNzFolder",
            "MegaEncDecrypter",
            "GoogleDriveCrawler",
            "Gta5ModsCom",
            "GoogleDriveDirectoryIndexCrawler",
            "OneFichierComFolder",
            "Keep2ShareCcDecrypter",
            "MediafireComFolder",
            "UboachanNet",
            "BadJoJoComDecrypter",
            "MightyScriptAdLinkFlyDefault",
            "PastebinComCrawler",
            "ImdbComCrawler",
            "BooruOrgCrawler",
        ] {
            assert!(registry.decrypter_by_id(&PluginId::decrypter(id)).is_some());
        }
        for id in [
            "GenericXFileShareProFolder",
            "GenericYetiShareFolder",
            "GenericBase64Decrypter",
            "GenericAutoContainer",
            "GenericHTTPDirectoryIndexCrawler",
            "GenericNZBDecrypter",
            "GenericM3u8Decrypter",
            "KeepLinksMe",
        ] {
            assert!(registry.decrypter_by_id(&PluginId::decrypter(id)).is_some());
        }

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
        for host in [
            "rapidgator.net",
            "ddownload.com",
            "nitroflare.com",
            "uploadgig.com",
            "mediafire.com",
            "mega.nz",
            "1fichier.com",
        ] {
            assert!(registry
                .host_plugin_by_id(&PluginId::hoster(host))
                .is_some());
        }
        for config in kvs::kvs_hosts() {
            assert!(registry
                .host_plugin_by_id(&PluginId::hoster(config.host))
                .is_some());
        }
        for config in yeti_hosts() {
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
                (
                    "https://rapidgator.net/file/0123456789abcdef0123456789abcdef/name.html",
                    "hoster:rapidgator.net",
                ),
                ("https://ddownload.com/abc123def456", "hoster:ddownload.com"),
                (
                    "https://nitroflare.com/view/ABC123/file.bin",
                    "hoster:nitroflare.com",
                ),
                (
                    "https://uploadgig.com/file/download/Abc123/name.bin",
                    "hoster:uploadgig.com",
                ),
                ("https://mediafire.com/", "hoster:mediafire.com"),
                ("https://mega.nz/file/AbCdEf123", "hoster:mega.nz"),
                ("https://1fichier.com/?abc12345", "hoster:1fichier.com"),
                ("https://www.fshare.vn/file/ABC123", "hoster:fshare.vn"),
                ("http://fshare.vn/file/ABC123", "hoster:fshare.vn"),
                ("https://mega.1280.com/file/ABC123", "hoster:fshare.vn"),
                (
                    "https://www.kvs-demo.com/video/2188/easy/",
                    "hoster:kvs-demo.com",
                ),
                ("https://kvs-demo.com/embed/2188", "hoster:kvs-demo.com"),
                ("https://example.test/some/file.iso", "hoster:directhttp"),
                (
                    "https://bilibilidecrypted.com/170000000000000",
                    "hoster:bilibilidecrypted.com",
                ),
                (
                    "https://soundclouddecrypted.com/user/song-123",
                    "hoster:soundclouddecrypted.com",
                ),
                ("https://vimeo.com/123456789", "hoster:vimeo.com"),
                (
                    "http://twitchdecrypted.tv/1700000000001",
                    "hoster:twitch.tv",
                ),
                (
                    "https://turbobit.net/d1ytuwnmidpz.html",
                    "hoster:turbobit.net",
                ),
                (
                    "https://artist.bandcamp.com/track/test-song",
                    "hoster:bandcamp.com",
                ),
                ("http://example.test/file.iso", "hoster:directhttp"),
                (
                    "https://up-4.net/folder/123/report",
                    "decrypter:GenericXFileShareProFolder",
                ),
                (
                    "https://1cloudfile.com/folder/0123456789abcdef0123456789abcdef",
                    "decrypter:GenericYetiShareFolder",
                ),
                ("https://anonzip.com/abc123", "hoster:anonzip.com"),
                ("https://www.bippupload.com/abc123", "hoster:bippupload.com"),
                (
                    "https://drive.sgpedia.com/abc123",
                    "hoster:drive.sgpedia.com",
                ),
                ("https://fileknot.io/abc123/Guide.txt", "hoster:fileknot.io"),
                ("https://filestank.com/abc123", "hoster:filestank.com"),
                ("https://sqzfile.com/abc123", "hoster:sqzfile.com"),
                ("https://truefile.cc/abc123", "hoster:truefile.cc"),
                ("https://udrop.com/abc123/name.zip", "hoster:udrop.com"),
                (
                    "https://anonzip.com/folder/0123456789abcdef0123456789abcdef",
                    "decrypter:GenericYetiShareFolder",
                ),
                ("https://bit.ly/abc123", "decrypter:GenericRedirectors"),
                (
                    "https://www.gta5-mods.com/tools/simple-mod-control",
                    "decrypter:Gta5ModsCom",
                ),
                ("https://kprotector.com/d/abc", "decrypter:KeepLinksMe"),
                ("https://uboachan.net/a/res/1.html", "decrypter:UboachanNet"),
                ("https://uboachan.net/a/123.html", "decrypter:UboachanNet"),
                ("https://vidara.so/v/EAiboRJfc8FJY", "hoster:vidara.to"),
                ("https://www.vidara.to/e/EAiboRJfc8FJY", "hoster:vidara.to"),
                ("http://stream1.mixcloud.com/abc", "hoster:mixcloud.com"),
                (
                    "https://thumbnailer.mixcloud.com/unsafe/300x300/x.jpg",
                    "hoster:mixcloud.com",
                ),
                (
                    "https://www.mediafire.com/folder/abcdefghijklm",
                    "decrypter:MediafireComFolder",
                ),
                (
                    "https://download123.mediafire.com/hash/abc123/name.zip",
                    "decrypter:MediafireComFolder",
                ),
                ("ftp://example.test/file.iso", "unhandled"),
            ],
        );
    }
}
