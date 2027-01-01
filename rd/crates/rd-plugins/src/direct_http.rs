//! `DirectHTTP` generic host plugin (`hoster:directhttp`) for plain http/https URLs.
//!
//! Uses `HEAD`, falling back to a `GET` with `Range: bytes=0-0`, to resolve final URL, filename and
//! size. See docs/rust-gpui/08-plugin-system.md §11.

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::{Method, RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use url::Url;

use crate::html::{self, UNKNOWN_FILENAME};
use crate::http_util::{map_http_error, plugin_profile};

/// Stable plugin id.
pub const DIRECT_HTTP_ID: &str = "hoster:directhttp";

/// Manifest for the built-in DirectHTTP plugin.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: DIRECT_HTTP_ID.to_string(),
        kind: PluginKind::Host,
        name: "DirectHTTP".to_string(),
        display_name: Some("DirectHTTP".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: vec![r"^https?://".to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC | PluginFeatures::INTERNAL,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Normalize a direct link: strip `directhttp://`, default to `http://` when no scheme is given.
pub fn normalize_direct_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    let rest = if trimmed
        .get(..13)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("directhttp://"))
    {
        trimmed[13..].trim()
    } else {
        trimmed
    };
    let candidate = if rest.starts_with("http://") || rest.starts_with("https://") {
        rest.to_string()
    } else if rest.contains("://") {
        return None;
    } else {
        format!("http://{rest}")
    };
    let url = Url::parse(&candidate).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

/// Last non-empty URL path segment, percent-decoded and sanitized.
pub fn filename_from_url(url: &Url) -> Option<String> {
    let segment = url.path_segments()?.rfind(|segment| !segment.is_empty())?;
    let decoded = html::percent_decode(segment);
    let sanitized = html::sanitize_filename(&decoded);
    (sanitized != UNKNOWN_FILENAME).then_some(sanitized)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeInfo {
    url: Url,
    filename: String,
    size: Option<i64>,
    resumeable: bool,
    range_supported: Option<bool>,
}

enum ProbeOutcome {
    Found(ProbeInfo),
    Offline,
    Uncheckable,
}

fn response_size(resp: &Response) -> Option<i64> {
    if let Some(total) = resp.content_range().and_then(|range| range.total) {
        return i64::try_from(total).ok();
    }
    if resp.header("content-range").is_some() {
        return None;
    }
    resp.content_length()
        .and_then(|len| i64::try_from(len).ok())
}

fn range_supported(resp: &Response) -> Option<bool> {
    if resp.status == 206 || resp.accepts_ranges() {
        Some(true)
    } else if resp.header("accept-ranges").is_some() {
        Some(false)
    } else {
        None
    }
}

fn probe_from_response(resp: &Response) -> ProbeInfo {
    let filename = resp
        .content_disposition_filename()
        .map(|name| html::sanitize_filename(&name))
        .filter(|name| name != UNKNOWN_FILENAME)
        .or_else(|| filename_from_url(&resp.url))
        .unwrap_or_else(|| UNKNOWN_FILENAME.to_string());
    let range_hint = range_supported(resp);
    ProbeInfo {
        url: resp.url.clone(),
        filename,
        size: response_size(resp),
        resumeable: range_hint == Some(true),
        range_supported: range_hint,
    }
}

async fn send(
    cx: &PluginContext,
    url: &Url,
    method: Method,
    ranged: bool,
) -> Result<Response, PluginError> {
    let mut profile = plugin_profile();
    let mut req = RequestSpec::new(method, url.clone());
    if ranged {
        req = req.range(0, Some(0));
    }
    cx.http
        .request(&mut profile, req)
        .await
        .map_err(map_http_error)
}

async fn probe(cx: &PluginContext, url: &Url) -> Result<ProbeOutcome, PluginError> {
    let head = send(cx, url, Method::Head, false).await?;
    match head.status {
        200..=299 => return Ok(ProbeOutcome::Found(probe_from_response(&head))),
        404 | 410 => return Ok(ProbeOutcome::Offline),
        400 | 403 | 405 | 501 => {}
        _ => return Ok(ProbeOutcome::Uncheckable),
    }
    let get = send(cx, url, Method::Get, true).await?;
    match get.status {
        200 | 206 => Ok(ProbeOutcome::Found(probe_from_response(&get))),
        404 | 410 => Ok(ProbeOutcome::Offline),
        _ => Ok(ProbeOutcome::Uncheckable),
    }
}

/// Built-in DirectHTTP host plugin.
pub struct DirectHttp {
    id: PluginId,
}

impl Default for DirectHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectHttp {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("directhttp"),
        }
    }

    fn apply_probe(link: &mut DownloadLink, info: &ProbeInfo) {
        link.name = info.filename.clone();
        link.size = info.size;
        link.resumeable = Some(info.resumeable);
        link.availability = Availability::Online;
    }

    async fn resolve(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let url = normalize_direct_url(&link.url)
            .ok_or_else(|| PluginError::defect("invalid directhttp url"))?;
        match probe(cx, &url).await? {
            ProbeOutcome::Found(info) => {
                Self::apply_probe(link, &info);
                let headers = match link.url_referrer.as_deref().map(str::trim) {
                    Some(referrer) if !referrer.is_empty() => {
                        vec![("Referer".to_string(), referrer.to_string())]
                    }
                    _ => Vec::new(),
                };
                Ok(DownloadableSpec {
                    url: info.url.to_string(),
                    headers,
                    filename: Some(info.filename),
                    size: info.size,
                    resumeable: info.resumeable,
                    // 0 = no plugin cap; the engine applies MaxChunksPerFile (docs 06 §6.1).
                    max_chunks: if info.range_supported == Some(true) {
                        0
                    } else {
                        1
                    },
                    range_supported: info.range_supported,
                    hash_info: link.hash_info.clone(),
                    traffic_required: None,
                })
            }
            ProbeOutcome::Offline => {
                link.availability = Availability::Offline;
                Err(PluginError::offline("direct http link offline"))
            }
            ProbeOutcome::Uncheckable => {
                link.availability = Availability::Uncheckable;
                Err(PluginError::temp_unavailable(
                    "direct http link uncheckable",
                ))
            }
        }
    }
}

#[async_trait]
impl HostPlugin for DirectHttp {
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
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(url) = normalize_direct_url(&link.url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        match probe(cx, &url).await? {
            ProbeOutcome::Found(info) => {
                Self::apply_probe(link, &info);
                Ok(Availability::Online)
            }
            ProbeOutcome::Offline => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            ProbeOutcome::Uncheckable => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx).await
    }
}

#[cfg(test)]
mod tests {
    use rd_plugin_api::testkit::{FixtureResponse, PluginTestHarness};
    use rd_plugin_api::PluginEnvironment;

    use super::*;

    fn harness() -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("directhttp"), PluginEnvironment::LinkCheck)
    }

    #[test]
    fn normalize_strips_directhttp_prefix_and_defaults_scheme() {
        assert_eq!(
            normalize_direct_url("directhttp://https://host.test/a.bin")
                .expect("url")
                .as_str(),
            "https://host.test/a.bin"
        );
        assert_eq!(
            normalize_direct_url("directhttp://host.test/a.bin")
                .expect("url")
                .as_str(),
            "http://host.test/a.bin"
        );
        assert!(normalize_direct_url("ftp://host.test/a.bin").is_none());
    }

    #[tokio::test]
    async fn check_link_reads_rfc5987_disposition_size_and_range_support() {
        let harness = harness();
        harness.expect(
            Method::Head,
            "https://files.test/*",
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"fallback.zip\"; filename*=UTF-8''caf%C3%A9%20file.zip",
                )
                .header("Content-Length", "2048")
                .header("Accept-Ranges", "bytes"),
        );
        let plugin = DirectHttp::new();
        let mut link = harness.link("directhttp://https://files.test/download/whatever");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "café file.zip");
        assert_eq!(link.size, Some(2048));
        assert_eq!(link.resumeable, Some(true));
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].url.as_str(),
            "https://files.test/download/whatever"
        );
    }

    #[tokio::test]
    async fn check_link_uses_quoted_disposition_url_fallback_and_unknown_fallback() {
        let plugin = DirectHttp::new();

        let quoted = harness();
        quoted.expect(
            Method::Head,
            "https://files.test/quoted",
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"quoted report.pdf\"",
                )
                .header("Content-Length", "12"),
        );
        let mut link = quoted.link("https://files.test/quoted");
        quoted
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(link.name, "quoted report.pdf");
        assert_eq!(link.size, Some(12));

        let from_url = harness();
        from_url.expect(
            Method::Head,
            "https://files.test/*",
            FixtureResponse::ok().header("Content-Length", "99"),
        );
        let mut link = from_url.link("https://files.test/files/%E6%97%A5%E6%9C%AC%E8%AA%9E.txt");
        from_url
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(link.name, "日本語.txt");
        assert_eq!(link.size, Some(99));

        let unknown = harness();
        unknown.expect(Method::Head, "https://files.test/", FixtureResponse::ok());
        let mut link = unknown.link("https://files.test/");
        unknown
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(link.name, "unknownFileName");
        assert_eq!(link.size, None);
    }

    #[tokio::test]
    async fn check_link_falls_back_to_range_get_on_head_rejection() {
        let harness = harness();
        harness.expect(
            Method::Head,
            "https://files.test/*",
            FixtureResponse::new(405),
        );
        harness.expect(
            Method::Get,
            "https://files.test/*",
            FixtureResponse::new(206)
                .header("Content-Range", "bytes 0-0/98765")
                .header("Content-Disposition", "attachment; filename=\"ranged.bin\""),
        );
        let plugin = DirectHttp::new();
        let mut link = harness.link("https://files.test/file/ranged");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "ranged.bin");
        assert_eq!(link.size, Some(98765));
        assert_eq!(link.resumeable, Some(true));
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[1].method, Method::Get);
        assert_eq!(recorded[1].range_header(), Some("bytes=0-0"));
    }

    #[tokio::test]
    async fn check_link_maps_status_codes_to_availability() {
        let plugin = DirectHttp::new();

        for status in [404u16, 410] {
            let harness = harness();
            harness.expect(
                Method::Head,
                "https://files.test/*",
                FixtureResponse::new(status),
            );
            let mut link = harness.link("https://files.test/gone");
            let availability = harness
                .check_link(&plugin, &mut link, None)
                .await
                .expect("check");
            assert_eq!(availability, Availability::Offline, "status {status}");
            assert_eq!(link.availability, Availability::Offline);
        }

        let uncheckable = harness();
        uncheckable.expect(
            Method::Head,
            "https://files.test/*",
            FixtureResponse::new(503),
        );
        let mut link = uncheckable.link("https://files.test/broken");
        let availability = uncheckable
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(link.availability, Availability::Uncheckable);
    }

    #[tokio::test]
    async fn handle_returns_final_url_after_redirect_with_referer_and_range_hint() {
        let harness =
            PluginTestHarness::new(PluginId::hoster("directhttp"), PluginEnvironment::Download);
        harness.expect(
            Method::Head,
            "https://files.test/old",
            FixtureResponse::new(302).location("https://cdn.test/final.bin"),
        );
        harness.expect(
            Method::Head,
            "https://cdn.test/final.bin",
            FixtureResponse::ok()
                .header("Content-Length", "4096")
                .header("Accept-Ranges", "bytes"),
        );
        let plugin = DirectHttp::new();
        let mut link = harness.link("https://files.test/old");
        link.url_referrer = Some("https://files.test/page".to_string());
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://cdn.test/final.bin");
        assert_eq!(spec.filename.as_deref(), Some("final.bin"));
        assert_eq!(spec.size, Some(4096));
        assert!(spec.resumeable);
        assert_eq!(
            spec.max_chunks, 0,
            "range-capable source defers chunk cap to engine"
        );
        assert_eq!(spec.range_supported, Some(true));
        assert_eq!(
            spec.headers,
            vec![("Referer".to_string(), "https://files.test/page".to_string())]
        );
        harness.assert_all_consumed();
        assert_eq!(harness.recorded().len(), 2);

        let no_range =
            PluginTestHarness::new(PluginId::hoster("directhttp"), PluginEnvironment::Download);
        no_range.expect(
            Method::Head,
            "https://files.test/plain",
            FixtureResponse::ok()
                .header("Content-Length", "10")
                .header("Accept-Ranges", "none"),
        );
        let mut link = no_range.link("https://files.test/plain");
        let spec = no_range
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1, "non-range source stays single-chunk");
        assert_eq!(spec.range_supported, Some(false));
        assert_eq!(spec.headers, Vec::<(String, String)>::new());
    }

    #[tokio::test]
    async fn handle_reports_offline_error() {
        let harness =
            PluginTestHarness::new(PluginId::hoster("directhttp"), PluginEnvironment::Download);
        harness.expect(
            Method::Head,
            "https://files.test/*",
            FixtureResponse::new(404),
        );
        let plugin = DirectHttp::new();
        let mut link = harness.link("https://files.test/missing");
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, rd_plugin_api::PluginErrorKind::Offline);
    }
}
