//! Built-in generic decrypter plugins: redirector resolution and XFS folder listing
//! (docs/rust-gpui/08-plugin-system.md §7, `09-plugin-migration.md` tier 0).

use async_trait::async_trait;
use rd_core::{Clock, CrawledLink, LinkId, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};
use crate::xfs;

/// Stable GenericRedirectors plugin id.
pub const REDIRECTORS_ID: &str = "decrypter:GenericRedirectors";
/// Stable XFS folder decrypter id.
pub const XFS_FOLDER_ID: &str = "decrypter:GenericXFileShareProFolder";

/// Redirector host patterns taken from the legacy `GenericRedirectors` host table.
const REDIRECTOR_PATTERNS: &[&str] = &[
    r"^https?://(?:www\.)?bit\.ly/\S+",
    r"^https?://(?:www\.)?tma\.cx/\S+",
    r"^https?://(?:www\.)?crop\.dog/\S+",
    r"^https?://(?:www\.)?sendurl\.me/\S+",
];

/// Manifest for `GenericRedirectors`.
pub fn redirectors_manifest() -> PluginManifest {
    PluginManifest {
        id: REDIRECTORS_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericRedirectors".to_string(),
        display_name: Some("GenericRedirectors".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: REDIRECTOR_PATTERNS
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest for the generic XFS folder decrypter (one folder pattern per configured host).
pub fn xfs_folder_manifest() -> PluginManifest {
    PluginManifest {
        id: XFS_FOLDER_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericXFileShareProFolder".to_string(),
        display_name: Some("GenericXFileShareProFolder".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: xfs::xfs_hosts()
            .iter()
            .map(|config| config.folder_pattern.to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

fn distribute_urls(cx: &CrawlContext, urls: Vec<String>) {
    let now = cx.clock.now_ms();
    let links: Vec<CrawledLink> = urls
        .into_iter()
        .enumerate()
        .filter_map(|(index, raw)| {
            let url = Url::parse(&raw).ok()?;
            let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
            let plugin_id = PluginId::hoster(&host);
            Some(CrawledLink::new(
                LinkId(index as u64 + 1),
                raw,
                plugin_id,
                now,
            ))
        })
        .collect();
    cx.distribute(links);
}

async fn fetch_page(cx: &CrawlContext, url: Url) -> Result<(Url, String), PluginError> {
    let mut profile = plugin_profile();
    let resp = cx
        .http
        .request(&mut profile, RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    match resp.status {
        404 | 410 => {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "page not found",
            ));
        }
        200..=299 => {}
        status => {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Host,
                format!("unexpected status {status}"),
            ));
        }
    }
    let final_url = resp.url.clone();
    let html = resp.body.text().await.map_err(map_http_error)?;
    Ok((final_url, html))
}

/// Decrypter resolving meta-refresh and JS redirector pages to their target link.
pub struct GenericRedirectors {
    id: PluginId,
}

impl Default for GenericRedirectors {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericRedirectors {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericRedirectors"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericRedirectors {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let url = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url")
        })?;
        let (final_url, html) = fetch_page(cx, url).await?;
        let Some(target) = html::extract_redirect_target(&html, &final_url) else {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "no redirect target found",
            ));
        };
        distribute_urls(cx, vec![target]);
        Ok(())
    }
}

/// Decrypter listing file links from an XFS folder page.
pub struct XfsFolderDecrypter {
    id: PluginId,
}

impl Default for XfsFolderDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl XfsFolderDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericXFileShareProFolder"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for XfsFolderDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let url = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url")
        })?;
        let (final_url, html) = fetch_page(cx, url).await?;
        let mut links = Vec::new();
        for anchor in html::extract_anchors(&html) {
            let Some(resolved) = html::resolve_url(&final_url, &anchor.href) else {
                continue;
            };
            let Ok(parsed) = Url::parse(&resolved) else {
                continue;
            };
            if xfs::match_file_url(&parsed).is_some() && !links.contains(&resolved) {
                links.push(resolved);
            }
        }
        if links.is_empty() {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::EmptyFolder,
                "folder contains no file links",
            ));
        }
        distribute_urls(cx, links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    #[tokio::test]
    async fn generic_redirectors_extracts_meta_refresh_target() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        harness.expect(
            Method::Get,
            "https://bit.ly/abc123",
            FixtureResponse::ok().text(
                r#"<html><head><meta http-equiv="refresh" content="0; url=https://example.test/final.zip"></head></html>"#,
            ),
        );
        let plugin = GenericRedirectors::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/final.zip");
        assert_eq!(links[0].name, "final.zip");
        assert_eq!(links[0].plugin_id, PluginId::hoster("example.test"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn generic_redirectors_extracts_js_location_and_rejects_missing_target() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        harness.expect(
            Method::Get,
            "https://tma.cx/go",
            FixtureResponse::ok().text(
                r#"<script>window.location.href = "https://example.test/js-target.iso";</script>"#,
            ),
        );
        let plugin = GenericRedirectors::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://tma.cx/go"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/js-target.iso");

        let missing = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        missing.expect(
            Method::Get,
            "https://bit.ly/none",
            FixtureResponse::ok().text("<html><body>no redirect here</body></html>"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://bit.ly/none"), &mut cx)
            .await
            .expect_err("defect");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
    }

    #[tokio::test]
    async fn xfs_folder_decrypter_lists_only_configured_file_links() {
        let page = r#"<html><body>
<a href="https://apkadmin.com/file/abc123">one</a>
<a href="/file/def456">two</a>
<a href="https://apkadmin.com/folder/other">folder</a>
<a href="https://other.test/file/zzz999">other</a>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericXFileShareProFolder"));
        harness.expect(
            Method::Get,
            "https://apkadmin.com/folder/abc",
            FixtureResponse::ok().text(page),
        );
        let plugin = XfsFolderDecrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://apkadmin.com/folder/abc"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://apkadmin.com/file/abc123");
        assert_eq!(links[1].url, "https://apkadmin.com/file/def456");
        assert!(links
            .iter()
            .all(|link| link.plugin_id == PluginId::hoster("apkadmin.com")));
        harness.assert_all_consumed();
    }
}
