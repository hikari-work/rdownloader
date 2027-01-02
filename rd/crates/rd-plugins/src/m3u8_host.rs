//! `hoster:m3u8` host plugin for `m3u8://` and `dash://` virtual child links emitted by crawler.
//!
//! The virtual link wraps the real manifest URL (`m3u8://https://host/master.m3u8` or
//! `dash://https://host/manifest.mpd`). The engine detects HLS/DASH from the resolved
//! `DownloadableSpec.url`; this hoster only unwraps the prefix.

use async_trait::async_trait;
use rd_core::{hls_output_filename, Availability, DownloadLink, PluginId};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use url::Url;

pub const M3U8_ID: &str = "hoster:m3u8";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: M3U8_ID.to_string(),
        kind: PluginKind::Host,
        name: "M3u8".to_string(),
        display_name: Some("M3u8".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![r"^m3u8://".to_string(), r"^dash://".to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC | PluginFeatures::INTERNAL,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Strip the `m3u8://` or `dash://` prefix and restore the nested scheme colon lost to URL normalization.
fn inner_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("m3u8://"))
    {
        &trimmed[7..]
    } else if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dash://"))
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let repaired = if let Some(rest) = stripped.strip_prefix("https//") {
        format!("https://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("http//") {
        format!("http://{rest}")
    } else {
        stripped.to_string()
    };
    let parsed = Url::parse(&repaired).ok()?;
    matches!(parsed.scheme(), "http" | "https").then_some(repaired)
}

/// Host plugin for HLS virtual links.
pub struct M3u8Host {
    id: PluginId,
}

impl Default for M3u8Host {
    fn default() -> Self {
        Self::new()
    }
}

impl M3u8Host {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("m3u8"),
        }
    }

    fn resolve(&self, link: &mut DownloadLink) -> Result<DownloadableSpec, PluginError> {
        let url = inner_url(&link.url)
            .ok_or_else(|| PluginError::defect("m3u8 host: invalid inner url"))?;
        let filename = hls_output_filename(&link.name);
        link.name = filename.clone();
        link.resumeable = Some(false);
        link.availability = Availability::Online;
        Ok(DownloadableSpec::new(url).with_filename(filename))
    }
}

#[async_trait]
impl HostPlugin for M3u8Host {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC | PluginFeatures::INTERNAL
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        if inner_url(&link.url).is_some() {
            link.availability = Availability::Online;
            Ok(Availability::Online)
        } else {
            link.availability = Availability::Uncheckable;
            Ok(Availability::Uncheckable)
        }
    }

    async fn handle(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link)
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link)
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{assert_manifest_valid, PluginTestHarness};
    use rd_plugin_api::PluginEnvironment;

    use super::*;

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("m3u8"), PluginEnvironment::LinkCheck)
    }

    #[test]
    fn manifest_validates_and_matches_virtual_prefix() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("m3u8"));
        assert!(validated.matches_url(&Url::parse("m3u8://https://cdn.test/master.m3u8").unwrap()));
        assert!(validated.matches_url(&Url::parse("dash://https://cdn.test/manifest.mpd").unwrap()));
        assert!(!validated.matches_url(&Url::parse("https://cdn.test/master.m3u8").unwrap()));
    }

    #[tokio::test]
    async fn check_link_returns_online_only_for_parseable_inner_url() {
        let plugin = M3u8Host::new();
        let harness = new_harness();
        let mut link = harness.link("m3u8://https://cdn.test/master.m3u8");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);

        let mut invalid = harness.link("m3u8://not a url");
        let availability = harness
            .check_link(&plugin, &mut invalid, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(invalid.availability, Availability::Uncheckable);
    }

    #[tokio::test]
    async fn handle_strips_prefix_and_appends_mp4_extension() {
        let plugin = M3u8Host::new();
        let harness = new_harness();
        let mut link = harness.link("m3u8://https://cdn.test/master.m3u8?token=1");
        link.name = "episode 1".to_string();
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://cdn.test/master.m3u8?token=1");
        assert_eq!(spec.filename.as_deref(), Some("episode 1.mp4"));
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(link.name, "episode 1.mp4");
        assert_eq!(link.availability, Availability::Online);

        let mut named = harness.link("m3u8://https://cdn.test/master.m3u8");
        named.name = "already.ts".to_string();
        let spec = harness
            .handle(&plugin, &mut named, None)
            .await
            .expect("handle");
        assert_eq!(spec.filename.as_deref(), Some("already.mp4"));

        let mut mp4 = harness.link("m3u8://https://cdn.test/master.m3u8");
        mp4.name = "already.mp4".to_string();
        let spec = harness
            .handle(&plugin, &mut mp4, None)
            .await
            .expect("handle");
        assert_eq!(spec.filename.as_deref(), Some("already.mp4"));

        let mut dotted = harness.link("m3u8://https://cdn.test/master.m3u8");
        dotted.name = "ep.1".to_string();
        let spec = harness
            .handle(&plugin, &mut dotted, None)
            .await
            .expect("handle");
        assert_eq!(spec.filename.as_deref(), Some("ep.1.mp4"));
    }

    #[tokio::test]
    async fn handle_strips_dash_prefix_and_repairs_nested_scheme() {
        let plugin = M3u8Host::new();
        let harness = new_harness();
        let mut link = harness.link("DASH://https//cdn.test/manifest.mpd?token=1");
        link.name = "episode 1".to_string();
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://cdn.test/manifest.mpd?token=1");
        assert_eq!(spec.filename.as_deref(), Some("episode 1.mp4"));
        assert!(!spec.resumeable);
        assert_eq!(link.name, "episode 1.mp4");
    }

    #[tokio::test]
    async fn handle_rejects_invalid_inner_url() {
        let plugin = M3u8Host::new();
        let harness = new_harness();
        let mut link = harness.link("m3u8://not a url");
        let error = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("invalid");
        assert_eq!(error.kind, rd_plugin_api::PluginErrorKind::PluginDefect);
    }
}
