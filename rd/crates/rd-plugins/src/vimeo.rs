//! `VimeoCom` native hoster for `vimeo.com/<id>` links (fed by `VimeoComDecrypterPlay`).
//!
//! Ported from `jd/plugins/hoster/VimeoCom.java` (revision 53400) playback path: fetches the
//! player page, extracts the `playerConfig` JSON and picks the best progressive stream, falling
//! back to the HLS master playlist.

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;
use url::Url;

use crate::html::{self, UNKNOWN_FILENAME};
use crate::http_util::{map_http_error, plugin_profile};

pub const VIMEO_HOST_ID: &str = "vimeo.com";

static PLAYER_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\.playerConfig\s*=\s*(\{.*?\})\s*(?:;|</script>)")
        .expect("vimeo player config regex")
});
static CLIP_PAGE_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\.vimeo\.clip_page_config\s*=\s*(\{.*?\});")
        .expect("vimeo clip page config regex")
});
static VOD_TITLE_PAGE_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\.vimeo\.vod_title_page_config\s*=\s*(\{.*?\});")
        .expect("vimeo vod title page config regex")
});
static EXTEND_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\s*=\s*_extend\(window,\s*(\{.*?\})\);")
        .expect("vimeo extend config regex")
});
static VAR_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)var\s+config\s*=\s*(\{.*?\});").expect("vimeo var config regex")
});

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{VIMEO_HOST_ID}"),
        kind: PluginKind::Host,
        name: "VimeoCom".to_string(),
        display_name: Some("vimeo.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![VIMEO_HOST_ID.to_string()],
        url_patterns: vec![r"^https?://(?:www\.)?vimeo\.com/\d+(?:[/?#].*)?$".to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct VimeoCom {
    id: PluginId,
}

impl Default for VimeoCom {
    fn default() -> Self {
        Self::new()
    }
}

impl VimeoCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(VIMEO_HOST_ID),
        }
    }
}

fn video_id(url: &str) -> Result<String, PluginError> {
    let parsed =
        Url::parse(url).map_err(|err| PluginError::defect(format!("invalid vimeo url: {err}")))?;
    parsed
        .path_segments()
        .and_then(|mut segments| {
            segments
                .find(|segment| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(ToString::to_string)
        .ok_or_else(|| PluginError::defect("vimeo video id missing"))
}

fn parse_player_config(body: &str) -> Option<Value> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            return Some(value);
        }
    }
    for regex in [
        &*PLAYER_CONFIG_RE,
        &*CLIP_PAGE_CONFIG_RE,
        &*VOD_TITLE_PAGE_CONFIG_RE,
        &*EXTEND_CONFIG_RE,
        &*VAR_CONFIG_RE,
    ] {
        if let Some(caps) = regex.captures(body) {
            if let Some(json) = caps.get(1) {
                if let Ok(value) = serde_json::from_str::<Value>(json.as_str()) {
                    return Some(value);
                }
            }
        }
    }
    None
}

struct MediaChoice {
    url: String,
    extension: &'static str,
}

fn pick_media(config: &Value) -> Option<MediaChoice> {
    let progressive = config
        .pointer("/request/files/progressive")
        .or_else(|| config.pointer("/files/progressive"))
        .and_then(Value::as_array);
    if let Some(items) = progressive {
        let best = items
            .iter()
            .filter(|item| {
                item.get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| !url.is_empty())
            })
            .max_by_key(|item| {
                let height = item
                    .get("height")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        item.get("height")
                            .and_then(Value::as_i64)
                            .map(|v| v.max(0) as u64)
                    })
                    .unwrap_or(0);
                let width = item
                    .get("width")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        item.get("width")
                            .and_then(Value::as_i64)
                            .map(|v| v.max(0) as u64)
                    })
                    .unwrap_or(0);
                (height, width)
            });
        if let Some(item) = best {
            if let Some(url) = item.get("url").and_then(Value::as_str) {
                let extension = if url.to_ascii_lowercase().contains(".webm") {
                    ".webm"
                } else {
                    ".mp4"
                };
                return Some(MediaChoice {
                    url: url.to_string(),
                    extension,
                });
            }
        }
    }
    let cdns = config
        .pointer("/request/files/hls/cdns")
        .or_else(|| config.pointer("/files/hls/cdns"))
        .and_then(Value::as_object)?;
    cdns.values()
        .filter_map(|cdn| cdn.get("url").and_then(Value::as_str))
        .find(|url| !url.is_empty())
        .map(|url| MediaChoice {
            url: url.to_string(),
            extension: ".mp4",
        })
}

enum FetchOutcome {
    Media(Value),
    Offline,
}

async fn fetch_config(cx: &PluginContext, video_id: &str) -> Result<FetchOutcome, PluginError> {
    let url = Url::parse(&format!("https://player.vimeo.com/video/{video_id}"))
        .map_err(|err| PluginError::defect(format!("invalid vimeo player url: {err}")))?;
    let resp = cx
        .http
        .request(&mut plugin_profile(), RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    match resp.status {
        200..=299 => {}
        403 | 404 | 410 | 451 => return Ok(FetchOutcome::Offline),
        status => {
            return Err(PluginError::temp_unavailable(format!(
                "vimeo player http {status}"
            )))
        }
    }
    let body = resp.body.text().await.map_err(map_http_error)?;
    let config = parse_player_config(&body)
        .ok_or_else(|| PluginError::defect("vimeo player config missing"))?;
    Ok(FetchOutcome::Media(config))
}

fn configured_filename(
    link: &DownloadLink,
    config: &Value,
    video_id: &str,
    extension: &str,
) -> String {
    let title = config
        .pointer("/video/title")
        .or_else(|| config.pointer("/request/video/title"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let sanitized = html::sanitize_filename(title);
    if !sanitized.is_empty() && sanitized != UNKNOWN_FILENAME {
        format!("{sanitized}{extension}")
    } else if !link.name.is_empty() {
        link.name.clone()
    } else {
        format!("{video_id}{extension}")
    }
}

#[async_trait]
impl HostPlugin for VimeoCom {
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
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let id = video_id(&link.url)?;
        let config = match fetch_config(cx, &id).await? {
            FetchOutcome::Media(config) => config,
            FetchOutcome::Offline => {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
        };
        let choice = pick_media(&config)
            .ok_or_else(|| PluginError::defect("vimeo video has no playable stream"))?;
        link.name = configured_filename(link, &config, &id, choice.extension);
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let id = video_id(&link.url)?;
        let config = match fetch_config(cx, &id).await? {
            FetchOutcome::Media(config) => config,
            FetchOutcome::Offline => return Err(PluginError::offline("vimeo video offline")),
        };
        let choice = pick_media(&config)
            .ok_or_else(|| PluginError::defect("vimeo video has no playable stream"))?;
        Ok(DownloadableSpec {
            url: choice.url,
            headers: vec![(
                "Referer".to_string(),
                "https://player.vimeo.com/".to_string(),
            )],
            filename: Some(configured_filename(link, &config, &id, choice.extension)),
            size: link.size,
            resumeable: true,
            // Legacy openDownload(..., true, 0).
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
    use rd_plugin_api::testkit::{FixtureResponse, PluginTestHarness};
    use rd_plugin_api::PluginEnvironment;
    use serde_json::json;

    use super::*;

    const VIDEO_URL: &str = "https://vimeo.com/123456789";
    const PLAYER_URL: &str = "https://player.vimeo.com/video/123456789";

    fn harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(VIMEO_HOST_ID), env)
    }

    fn player_html(config: &Value) -> String {
        format!(
            "<html><script>window.playerConfig = {};</script></html>",
            config
        )
    }

    fn progressive_config() -> Value {
        json!({
            "video": {"title": "Demo Title"},
            "request": {
                "files": {
                    "progressive": [
                        {
                            "url": "https://cdn.test/low.mp4",
                            "quality": "540p",
                            "width": 960,
                            "height": 540
                        },
                        {
                            "url": "https://cdn.test/high.mp4",
                            "quality": "1080p",
                            "width": 1920,
                            "height": 1080
                        }
                    ]
                }
            }
        })
    }

    #[tokio::test]
    async fn check_link_fetches_player_config_and_picks_best_stream() {
        let plugin = VimeoCom::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        harness.expect(
            rd_http::Method::Get,
            PLAYER_URL,
            FixtureResponse::ok().text(&player_html(&progressive_config())),
        );
        let mut link = harness.link(VIDEO_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "Demo Title.mp4");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_best_progressive_url() {
        let plugin = VimeoCom::new();
        let harness = harness(PluginEnvironment::Download);
        harness.expect(
            rd_http::Method::Get,
            PLAYER_URL,
            FixtureResponse::ok().text(&player_html(&progressive_config())),
        );
        let mut link = harness.link(VIDEO_URL);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/high.mp4");
        assert_eq!(spec.filename, Some("Demo Title.mp4".to_string()));
        assert_eq!(
            spec.headers,
            vec![(
                "Referer".to_string(),
                "https://player.vimeo.com/".to_string()
            )]
        );
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_falls_back_to_hls_master() {
        let plugin = VimeoCom::new();
        let harness = harness(PluginEnvironment::Download);
        let config = json!({
            "video": {"title": "HLS Video"},
            "request": {
                "files": {
                    "progressive": [],
                    "hls": {"cdns": {"default": {"url": "https://cdn.test/master.m3u8"}}}
                }
            }
        });
        harness.expect(
            rd_http::Method::Get,
            PLAYER_URL,
            FixtureResponse::ok().text(&player_html(&config)),
        );
        let mut link = harness.link(VIDEO_URL);
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/master.m3u8");
        assert_eq!(spec.filename, Some("HLS Video.mp4".to_string()));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_not_found_is_offline() {
        let plugin = VimeoCom::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        harness.expect(rd_http::Method::Get, PLAYER_URL, FixtureResponse::new(404));
        let mut link = harness.link(VIDEO_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }
}
