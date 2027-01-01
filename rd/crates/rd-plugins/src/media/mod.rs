//! Tier 2 media/social decrypter hand ports (Slice D2).
//!
//! Registered natively: `TwitterComShorturls`, `VKontakteRuShorturls`,
//! `SoundCloudComDecrypterShorturls`, `RedditComCrawlerRedditMedia`, `WebArchiveOrg`,
//! `BilibiliComDecrypter`, `ArchiveOrgCrawler`, `SoundCloudComDecrypter`, `RedditComCrawler`.
//! `TwitterComCrawler`, `InstaGramComDecrypter`, `TiktokComCrawler` and `VKontakteRu` are
//! intentionally not registered (login/bot-protected/helper-dependent flows; see slice report).

mod archive_org;
mod bilibili;
mod common;
mod reddit;
mod reddit_media;
mod shorturls;
mod soundcloud;
mod web_archive;

use std::sync::Arc;

use rd_plugin_api::{DecrypterPlugin, PluginManifest};

/// All native Tier 2 media/social decrypter plugins with their manifests.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![
        (
            shorturls::twitter_shorturls_manifest(),
            Arc::new(shorturls::TwitterComShorturls::new()),
        ),
        (
            shorturls::vk_shorturls_manifest(),
            Arc::new(shorturls::VKontakteRuShorturls::new()),
        ),
        (
            shorturls::soundcloud_shorturls_manifest(),
            Arc::new(shorturls::SoundCloudComDecrypterShorturls::new()),
        ),
        (
            reddit_media::manifest(),
            Arc::new(reddit_media::RedditComCrawlerRedditMedia::new()),
        ),
        (
            web_archive::manifest(),
            Arc::new(web_archive::WebArchiveOrg::new()),
        ),
        (
            bilibili::manifest(),
            Arc::new(bilibili::BilibiliComDecrypter::new()),
        ),
        (
            archive_org::manifest(),
            Arc::new(archive_org::ArchiveOrgCrawler::new()),
        ),
        (
            soundcloud::manifest(),
            Arc::new(soundcloud::SoundCloudComDecrypter::new()),
        ),
        (
            reddit::manifest(),
            Arc::new(reddit::RedditComCrawler::new()),
        ),
    ]
}
