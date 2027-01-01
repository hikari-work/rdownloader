//! Standalone compile/test harness for the Slice D2 media decrypter module before the
//! integration owner wires `mod media;` into `rd-plugins/src/lib.rs`.

#[path = "../src/media/mod.rs"]
mod media;

#[cfg(test)]
mod tests {
    use url::Url;

    use super::media;

    #[test]
    fn builtin_decrypters_validate_and_match_url_fixtures() {
        let plugins = media::builtin_decrypters();
        assert_eq!(plugins.len(), 9);
        let fixtures: [(&str, &str); 9] = [
            (
                "decrypter:TwitterComShorturls",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ATwitterComShorturls.json"),
            ),
            (
                "decrypter:VKontakteRuShorturls",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3AVKontakteRuShorturls.json"),
            ),
            (
                "decrypter:SoundCloudComDecrypterShorturls",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ASoundCloudComDecrypterShorturls.json"),
            ),
            (
                "decrypter:RedditComCrawlerRedditMedia",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ARedditComCrawlerRedditMedia.json"),
            ),
            (
                "decrypter:WebArchiveOrg",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3AWebArchiveOrg.json"),
            ),
            (
                "decrypter:BilibiliComDecrypter",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ABilibiliComDecrypter.json"),
            ),
            (
                "decrypter:ArchiveOrgCrawler",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3AArchiveOrgCrawler.json"),
            ),
            (
                "decrypter:SoundCloudComDecrypter",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ASoundCloudComDecrypter.json"),
            ),
            (
                "decrypter:RedditComCrawler",
                include_str!("../../../tests/fixtures/plugin_urls/decrypter%3ARedditComCrawler.json"),
            ),
        ];
        for (manifest, plugin) in plugins {
            assert_eq!(manifest.id, plugin.id().as_str());
            let validated = rd_plugin_api::testkit::assert_manifest_valid(&manifest);
            assert!(manifest.url_patterns.len() <= rd_plugin_api::MAX_URL_PATTERNS);
            for pattern in &manifest.url_patterns {
                assert!(pattern.len() <= rd_plugin_api::MAX_PATTERN_BYTES);
                assert!(
                    !pattern.contains("(?<")
                        && !pattern.contains("(?!")
                        && !pattern.contains("(?=")
                        && !pattern.contains("(?<=")
                        && !pattern.contains("(?!"),
                    "lookaround leaked into {}: {pattern}",
                    manifest.id
                );
            }
            let fixture = fixtures
                .iter()
                .find(|(id, _)| *id == manifest.id)
                .map(|(_, json)| *json)
                .unwrap_or_else(|| panic!("missing fixture mapping for {}", manifest.id));
            let value: serde_json::Value =
                serde_json::from_str(fixture).expect("fixture json parses");
            for case in value["patterns"].as_array().expect("fixture patterns") {
                for valid in case["valid"].as_array().expect("valid array") {
                    let url = Url::parse(valid.as_str().expect("valid url")).expect("url");
                    assert!(
                        validated.matches_url(&url),
                        "{} did not match valid fixture url {url}",
                        manifest.id
                    );
                }
                for invalid in case["invalid"].as_array().expect("invalid array") {
                    let url = Url::parse(invalid.as_str().expect("invalid url")).expect("url");
                    assert!(
                        !validated.matches_url(&url),
                        "{} matched invalid fixture url {url}",
                        manifest.id
                    );
                }
            }
        }
    }
}
