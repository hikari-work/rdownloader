//! `SoundcloudCom` native hoster for synthetic `soundclouddecrypted.com/...` links.
//!
//! Ported from `jd/plugins/hoster/SoundcloudCom.java` (revision 53515). The
//! `SoundCloudComDecrypter` resolves track metadata, official download URL and API credentials onto
//! each link; this hoster resolves the remaining stream URL when no official download exists.

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use serde_json::Value;
use url::Url;

use crate::http_util::{map_http_error, plugin_profile};

pub const SOUNDCLOUD_HOST_ID: &str = "soundclouddecrypted.com";
const API_BASE_V2: &str = "https://api-v2.soundcloud.com";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{SOUNDCLOUD_HOST_ID}"),
        kind: PluginKind::Host,
        name: "SoundcloudCom".to_string(),
        display_name: Some("soundcloud.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![SOUNDCLOUD_HOST_ID.to_string()],
        url_patterns: vec![
            r"^https://soundclouddecrypted\.com/[A-Za-z\-_0-9]+/[A-Za-z\-_0-9]+(?:/[A-Za-z\-_0-9]+)?$"
                .to_string(),
        ],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct SoundcloudCom {
    id: PluginId,
}

impl Default for SoundcloudCom {
    fn default() -> Self {
        Self::new()
    }
}

impl SoundcloudCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(SOUNDCLOUD_HOST_ID),
        }
    }
}

fn prop(link: &DownloadLink, key: &str) -> Option<String> {
    link.properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn require_prop(link: &DownloadLink, key: &str) -> Result<String, PluginError> {
    prop(link, key).ok_or_else(|| PluginError::defect(format!("soundcloud {key} missing")))
}

fn stream_spec(url: String, link: &DownloadLink) -> DownloadableSpec {
    DownloadableSpec {
        url,
        headers: vec![("Referer".to_string(), "https://soundcloud.com".to_string())],
        filename: (!link.name.is_empty()).then(|| link.name.clone()),
        size: link.size,
        resumeable: true,
        // Legacy openDownload(..., true, 1).
        max_chunks: 1,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

/// Score a transcoding lower-is-better: codec (AAC, MP3, OPUS, other), then HQ, then progressive.
fn transcoding_score(item: &Value) -> Option<(u8, u8, u8)> {
    let url = item.get("url").and_then(Value::as_str)?;
    if url.is_empty() {
        return None;
    }
    let preset = item
        .get("preset")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let quality = item
        .get("quality")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let format = item.get("format")?.as_object()?;
    let protocol = format
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mime = format
        .get("mime_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if preset.starts_with("abr_") || protocol.ends_with("encrypted-hls") {
        return None;
    }
    if quality == "sq" && protocol == "progressive" {
        return None;
    }
    let codec = if preset.starts_with("aac") || mime.contains("mp4a.40.2") {
        0
    } else if preset.starts_with("mp3") || mime.contains("mp4a.40.34") {
        1
    } else if preset.starts_with("opus") || mime.contains("opus") {
        2
    } else {
        3
    };
    let not_hq = u8::from(quality != "hq");
    let not_progressive = u8::from(protocol != "progressive");
    Some((codec, not_hq, not_progressive))
}

fn pick_transcoding(track: &Value) -> Option<&Value> {
    let items = track
        .get("media")
        .and_then(|media| media.get("transcodings"))
        .and_then(Value::as_array)?;
    items
        .iter()
        .filter_map(|item| transcoding_score(item).map(|score| (score, item)))
        .min_by_key(|(score, _)| *score)
        .map(|(_, item)| item)
}

async fn resolve_stream(cx: &PluginContext, link: &DownloadLink) -> Result<String, PluginError> {
    let track_id = require_prop(link, "track_id")?;
    let client_id = require_prop(link, "client_id")?;
    let app_version = require_prop(link, "app_version")?;
    let secret_token = prop(link, "secret_token_v2");
    let endpoint = format!("{API_BASE_V2}/tracks/soundcloud:tracks:{track_id}");
    let mut params = vec![
        ("client_id", client_id.as_str()),
        ("app_version", app_version.as_str()),
        ("app_locale", "en"),
    ];
    if let Some(token) = secret_token.as_deref() {
        params.push(("secret_token", token));
    }
    let url = Url::parse_with_params(&endpoint, params)
        .map_err(|err| PluginError::defect(format!("invalid soundcloud api url: {err}")))?;
    let resp = cx
        .http
        .request(&mut plugin_profile(), RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    if resp.status == 404 {
        return Err(PluginError::file_not_found("soundcloud track not found"));
    }
    if resp.status == 401 {
        return Err(PluginError::retry(
            "soundcloud api unauthorized",
            std::time::Duration::from_secs(60),
        ));
    }
    if !(200..=299).contains(&resp.status) {
        return Err(PluginError::temp_unavailable(format!(
            "soundcloud api http {}",
            resp.status
        )));
    }
    let body = resp.body.text().await.map_err(map_http_error)?;
    let track: Value = serde_json::from_str(&body)
        .map_err(|err| PluginError::defect(format!("invalid soundcloud track json: {err}")))?;
    if track
        .get("state")
        .and_then(Value::as_str)
        .is_some_and(|state| state != "finished")
    {
        return Err(PluginError::fatal("Item is not ready yet"));
    }
    if track
        .get("policy")
        .and_then(Value::as_str)
        .is_some_and(|policy| policy.eq_ignore_ascii_case("BLOCK"))
    {
        return Err(PluginError::fatal("This content is GEO-blocked"));
    }
    let transcoding = pick_transcoding(&track)
        .ok_or_else(|| PluginError::fatal("no usable soundcloud transcoding"))?;
    let stream_url = transcoding
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| PluginError::defect("soundcloud transcoding missing url"))?;
    let mut url = Url::parse(stream_url)
        .map_err(|err| PluginError::defect(format!("invalid soundcloud stream url: {err}")))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", &client_id);
        if let Some(auth) = prop(link, "track_authorization") {
            query.append_pair("track_authorization", &auth);
        }
    }
    let request = RequestSpec::get(url)
        .header("Accept", "*/*")
        .header("Referer", "https://soundcloud.com")
        .header("Origin", "https://soundcloud.com");
    let resp = cx
        .http
        .request(&mut plugin_profile(), request)
        .await
        .map_err(map_http_error)?;
    if resp.status == 404 {
        return Err(PluginError::file_not_found("soundcloud stream not found"));
    }
    if !(200..=299).contains(&resp.status) {
        return Err(PluginError::temp_unavailable(format!(
            "soundcloud stream http {}",
            resp.status
        )));
    }
    let body = resp.body.text().await.map_err(map_http_error)?;
    let payload: Value = serde_json::from_str(&body)
        .map_err(|err| PluginError::defect(format!("invalid soundcloud stream json: {err}")))?;
    payload
        .get("url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| PluginError::defect("soundcloud stream response missing url"))
}

#[async_trait]
impl HostPlugin for SoundcloudCom {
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
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        // Synthetic links come only from SoundCloudComDecrypter, which already resolved the track;
        // crawler link-check passes a fresh link without the decrypter properties.
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if let Some(direct) = prop(link, "directurl") {
            return Ok(stream_spec(direct, link));
        }
        let stream = resolve_stream(cx, link).await?;
        Ok(stream_spec(stream, link))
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
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};
    use serde_json::json;

    use super::*;

    const TRACK_URL: &str = "https://soundclouddecrypted.com/user/song-123";

    fn harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(SOUNDCLOUD_HOST_ID), env)
    }

    fn decoded_link(harness: &PluginTestHarness) -> DownloadLink {
        let mut link = harness.link(TRACK_URL);
        link.name = "Song.mp3".to_string();
        for (key, value) in [
            ("track_id", json!("123")),
            ("client_id", json!("client-abc")),
            ("app_version", json!("1700000000")),
            ("track_authorization", json!("auth-token")),
        ] {
            link.properties.insert(key.to_string(), value);
        }
        link
    }

    #[tokio::test]
    async fn check_link_is_online_without_http() {
        let plugin = SoundcloudCom::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(TRACK_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn handle_free_prefers_official_download_property() {
        let plugin = SoundcloudCom::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = decoded_link(&harness);
        link.properties.insert(
            "directurl".to_string(),
            json!("https://cdn.test/song.wav?client_id=client-abc"),
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/song.wav?client_id=client-abc");
        assert_eq!(spec.filename, Some("Song.mp3".to_string()));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn handle_free_resolves_progressive_transcoding_url() {
        let plugin = SoundcloudCom::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = decoded_link(&harness);
        harness.expect(
            rd_http::Method::Get,
            "https://api-v2.soundcloud.com/tracks/soundcloud:tracks:123?*",
            FixtureResponse::ok().text(
                &json!({
                    "state": "finished",
                    "policy": "ALLOW",
                    "media": {
                        "transcodings": [
                            {
                                "url": "https://api-v2.soundcloud.com/media/track/123/hls?x=1",
                                "preset": "mp3_0_1",
                                "quality": "sq",
                                "format": {"protocol": "hls", "mime_type": "audio/mpeg"}
                            },
                            {
                                "url": "https://api-v2.soundcloud.com/media/track/123/prog?x=1",
                                "preset": "mp3_1_0",
                                "quality": "sq",
                                "format": {"protocol": "progressive", "mime_type": "audio/mpeg"}
                            },
                            {
                                "url": "https://api-v2.soundcloud.com/media/track/123/hq?x=1",
                                "preset": "mp3_1_0",
                                "quality": "hq",
                                "format": {"protocol": "progressive", "mime_type": "audio/mpeg"}
                            }
                        ]
                    }
                })
                .to_string(),
            ),
        );
        harness.expect(
            rd_http::Method::Get,
            "https://api-v2.soundcloud.com/media/track/123/hq*",
            FixtureResponse::ok().text(&json!({"url": "https://cdn.test/song.mp3"}).to_string()),
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/song.mp3");
        assert_eq!(spec.filename, Some("Song.mp3".to_string()));
        assert_eq!(
            spec.headers,
            vec![("Referer".to_string(), "https://soundcloud.com".to_string())]
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_track_id_or_credentials_is_defect() {
        let plugin = SoundcloudCom::new();
        for missing in ["track_id", "client_id", "app_version"] {
            let harness = harness(PluginEnvironment::Download);
            let mut link = decoded_link(&harness);
            link.properties.remove(missing);
            let err = harness
                .handle(&plugin, &mut link, None)
                .await
                .expect_err("defect");
            assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        }
    }

    #[tokio::test]
    async fn blocked_track_is_fatal() {
        let plugin = SoundcloudCom::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = decoded_link(&harness);
        harness.expect(
            rd_http::Method::Get,
            "https://api-v2.soundcloud.com/tracks/soundcloud:tracks:123?*",
            FixtureResponse::ok().text(
                &json!({"state": "finished", "policy": "BLOCK", "media": {"transcodings": []}})
                    .to_string(),
            ),
        );
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("fatal");
        assert_eq!(err.kind, PluginErrorKind::Fatal);
    }
}
