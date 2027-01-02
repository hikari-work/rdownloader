//! `TwitchTv` native hoster for synthetic `http://twitchdecrypted.tv/<id>` links.
//!
//! Ported from `jd/plugins/hoster/TwitchTv.java` (revision 53400). Legacy links are produced by
//! `TwitchTvDecrypt`, which stores the direct/HLS URL and filename metadata in link properties.
//! FFprobe-derived HLS stream metadata, estimated size, missing-video-stream workaround and
//! `expspeed` playlist merging are not ported: `rd-plugins` has no FFprobe and the engine
//! `rd-engine/src/hls.rs` owns HLS downloads. `*videoname*` expands to an empty string when
//! `plainfilename` is missing instead of failing like legacy.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, EntryKind, HostPlugin,
    ManifestEntry, PluginContext, PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::http_util::{map_http_error, plugin_profile};

pub const TWITCH_HOST_ID: &str = "twitch.tv";
const TWITCH_NAME: &str = "TwitchTv";
const DEFAULT_FILENAME_WEB: &str = "*partnumber**videoname*_*quality*_*fps**ext*";
const DEFAULT_FILENAME_HLS: &str =
    "*partnumber* - *videoname* -*videoQuality*_*videoCodec*-*audioBitrate*_*audioCodec*_*fps**ext*";
const DEFAULT_DATE_FORMAT: &str = "dd.MM.yyyy_HH-mm-ss";
const DEFAULT_PART_NUMBER_FORMAT: &str = "00";
const DEFAULT_EXTENSION: &str = ".flv";
const CHAT_START_PREFIX: &str = "https://rechat.twitch.tv/rechat-messages?start=0&video_id=v";
const SYNTHETIC_URL_PATTERN: &str = r"^http://twitchdecrypted\.tv/\d+$";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{TWITCH_HOST_ID}"),
        kind: PluginKind::Host,
        name: TWITCH_NAME.to_string(),
        display_name: Some(TWITCH_HOST_ID.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![
            TWITCH_HOST_ID.to_string(),
            "*.twitch.tv".to_string(),
            "twitchdecrypted.tv".to_string(),
        ],
        url_patterns: vec![SYNTHETIC_URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub struct TwitchTv {
    id: PluginId,
}

impl Default for TwitchTv {
    fn default() -> Self {
        Self::new()
    }
}

impl TwitchTv {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(TWITCH_HOST_ID),
        }
    }
}

fn prop_str<'a>(link: &'a DownloadLink, key: &str) -> Option<&'a str> {
    link.properties.get(key).and_then(Value::as_str)
}

fn prop_bool(link: &DownloadLink, key: &str, default: bool) -> bool {
    link.properties
        .get(key)
        .and_then(Value::as_bool)
        .unwrap_or(default)
}

fn prop_i64(link: &DownloadLink, key: &str, default: i64) -> i64 {
    let Some(value) = link.properties.get(key) else {
        return default;
    };
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|n| i64::try_from(n).ok()))
        .unwrap_or(default)
}

fn dllink(link: &DownloadLink) -> Option<String> {
    prop_str(link, "plain_directlink")
        .or_else(|| prop_str(link, "m3u"))
        .map(ToOwned::to_owned)
}

fn is_chat(link: &DownloadLink) -> bool {
    prop_bool(link, "grabChatHistory", false)
}

fn is_hls(dllink: &str) -> bool {
    dllink.ends_with("m3u8")
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn vuid(link: &DownloadLink) -> Option<String> {
    prop_str(link, "vuid")
        .filter(|value| is_digits(value))
        .or_else(|| prop_str(link, "vodid").filter(|value| is_digits(value)))
        .map(ToOwned::to_owned)
}

fn config_str(cx: &PluginContext, key: &str) -> Option<String> {
    cx.config
        .get(key)
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
}

struct DateParts {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
}

fn parse_date(raw: &str) -> Result<DateParts, PluginError> {
    let invalid = || PluginError::defect(format!("twitch invalid originaldate: {raw}"));
    let (date_part, time_part) = raw.split_once('T').ok_or_else(invalid)?;
    let time_part = time_part.strip_suffix('Z').ok_or_else(invalid)?;
    let date_fields: Vec<&str> = date_part.split('-').collect();
    let time_fields: Vec<&str> = time_part.split(':').collect();
    if date_fields.len() != 3 || time_fields.len() != 3 {
        return Err(invalid());
    }
    let parse = |field: &str| field.parse::<i64>().map_err(|_| invalid());
    let parts = DateParts {
        year: parse(date_fields[0])?,
        month: parse(date_fields[1])?,
        day: parse(date_fields[2])?,
        hour: parse(time_fields[0])?,
        minute: parse(time_fields[1])?,
        second: parse(time_fields[2])?,
    };
    if !(1..=12).contains(&parts.month)
        || !(1..=31).contains(&parts.day)
        || !(0..=23).contains(&parts.hour)
        || !(0..=59).contains(&parts.minute)
        || !(0..=59).contains(&parts.second)
    {
        return Err(invalid());
    }
    Ok(parts)
}

fn format_date(parts: &DateParts, pattern: &str) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < pattern.len() {
        let rest = &pattern[index..];
        if rest.starts_with("yyyy") {
            out.push_str(&format!("{:04}", parts.year));
            index += 4;
        } else if rest.starts_with("MM") {
            out.push_str(&format!("{:02}", parts.month));
            index += 2;
        } else if rest.starts_with("dd") {
            out.push_str(&format!("{:02}", parts.day));
            index += 2;
        } else if rest.starts_with("HH") {
            out.push_str(&format!("{:02}", parts.hour));
            index += 2;
        } else if rest.starts_with("hh") {
            let hour12 = match parts.hour % 12 {
                0 => 12,
                hour => hour,
            };
            out.push_str(&format!("{hour12:02}"));
            index += 2;
        } else if rest.starts_with("mm") {
            out.push_str(&format!("{:02}", parts.minute));
            index += 2;
        } else if rest.starts_with("ss") {
            out.push_str(&format!("{:02}", parts.second));
            index += 2;
        } else {
            let ch = rest.chars().next().expect("non-empty pattern suffix");
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

fn format_part_number(partnumber: i64, pattern: &str) -> String {
    let width = pattern.chars().filter(|&ch| ch == '0').count();
    let value = partnumber.to_string();
    if value.len() >= width {
        value
    } else {
        format!("{}{value}", "0".repeat(width - value.len()))
    }
}

fn formatted_filename(link: &DownloadLink, cx: &PluginContext) -> Result<String, PluginError> {
    let has_m3u = prop_str(link, "m3u").is_some();
    let (config_key, default_template) = if has_m3u {
        ("CUSTOM_FILENAME_4", DEFAULT_FILENAME_HLS)
    } else {
        ("CUSTOM_FILENAME_3", DEFAULT_FILENAME_WEB)
    };
    let mut template = config_str(cx, config_key)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default_template.to_string());
    if !template.contains("*videoname") || !template.contains("*ext*") {
        template = default_template.to_string();
    }

    let partnumber = prop_i64(link, "partnumber", -1);
    let part_pattern = config_str(cx, "PARTNUMBERFORMAT")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_PART_NUMBER_FORMAT.to_string());
    if partnumber == -1 {
        static PARTNUMBER_RE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\*?(([^\*]*)?\*partnumber\*([^\*]*)?)").expect("partnumber regex")
        });
        let group = PARTNUMBER_RE
            .captures(&template)
            .and_then(|captures| captures.get(1))
            .map(|matched| matched.as_str().to_string());
        template = match group {
            Some(group) => template.replace(&group, ""),
            None => template.replace("*partnumber*", ""),
        };
    } else {
        template = template.replace(
            "*partnumber*",
            &format_part_number(partnumber, &part_pattern),
        );
    }
    template = template.replace("*quality*", prop_str(link, "quality").unwrap_or(""));
    template = template.replace("*channelname*", prop_str(link, "channel").unwrap_or(""));
    let video_quality = prop_i64(link, "videoQuality", -1);
    let video_quality_text = if video_quality == -1 {
        String::new()
    } else if prop_str(link, "m3u").is_some_and(|m3u| m3u.to_ascii_lowercase().contains("/chunked"))
    {
        format!("chunked_{video_quality}p")
    } else {
        format!("{video_quality}p")
    };
    template = template.replace("*videoQuality*", &video_quality_text);
    template = template.replace("*videoCodec*", prop_str(link, "videoCodec").unwrap_or(""));
    let fps = prop_i64(link, "fps", -1);
    template = template.replace(
        "*fps*",
        &if fps == -1 {
            String::new()
        } else {
            fps.to_string()
        },
    );
    let audio_bitrate = prop_i64(link, "audioBitrate", -1);
    template = template.replace(
        "*audioBitrate*",
        &if audio_bitrate == -1 {
            String::new()
        } else {
            format!("{audio_bitrate}kbits")
        },
    );
    template = template.replace("*audioCodec*", prop_str(link, "audioCodec").unwrap_or(""));
    let formatted_date = match prop_str(link, "originaldate") {
        Some(raw) => {
            let parts = parse_date(raw)?;
            let pattern =
                config_str(cx, "CUSTOM_DATE_2").unwrap_or_else(|| DEFAULT_DATE_FORMAT.to_string());
            format_date(&parts, &pattern)
        }
        None => String::new(),
    };
    template = template.replace("*date*", &formatted_date);
    template = template.replace(
        "*ext*",
        prop_str(link, "extension").unwrap_or(DEFAULT_EXTENSION),
    );
    template = template.replace("*videoname*", prop_str(link, "plainfilename").unwrap_or(""));
    if let Some(vuid) = vuid(link) {
        template = template.replace("*vuid*", &vuid);
    }
    Ok(template)
}

async fn chat_request(
    cx: &PluginContext,
    url: &str,
    headers: &[(String, String)],
) -> Result<Response, PluginError> {
    let parsed = Url::parse(url)
        .map_err(|err| PluginError::defect(format!("twitch invalid chat url: {err}")))?;
    let mut spec = RequestSpec::get(parsed);
    for (name, value) in headers {
        spec = spec.header(name.clone(), value.clone());
    }
    cx.http
        .request(&mut plugin_profile(), spec)
        .await
        .map_err(map_http_error)
}

async fn resolve(
    link: &mut DownloadLink,
    cx: &PluginContext,
    skip_hls_probe: bool,
) -> Result<Availability, PluginError> {
    let dllink = dllink(link);
    if dllink.is_none() && is_chat(link) {
        link.name = formatted_filename(link, cx)?;
        link.availability = Availability::Online;
        return Ok(Availability::Online);
    }
    if prop_bool(link, "offline", false) || dllink.is_none() {
        link.availability = Availability::Offline;
        return Err(PluginError::file_not_found(
            "twitch link offline or missing direct/m3u property",
        ));
    }
    let url = dllink.expect("direct/m3u link checked above");
    if is_hls(&url) {
        if prop_bool(link, "encrypted", false) {
            return Err(PluginError::temp_unavailable(
                "Encrypted HLS is not supported",
            ));
        }
        if skip_hls_probe {
            link.name = formatted_filename(link, cx)?;
            link.availability = Availability::Online;
            return Ok(Availability::Online);
        }
        let parsed = Url::parse(&url)
            .map_err(|err| PluginError::defect(format!("twitch invalid hls url: {err}")))?;
        let mut request = RequestSpec::get(parsed)
            .header("Accept", "*/*")
            .header("X-Requested-With", "ShockwaveFlash/22.0.0.192");
        if let Some(referer) = link
            .url_content
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            request = request.header("Referer", referer);
        }
        let response = cx
            .http
            .request(&mut plugin_profile(), request)
            .await
            .map_err(map_http_error)?;
        let status = response.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::file_not_found("twitch hls playlist not found"));
        }
        if !(200..=299).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "twitch hls http {status}"
            )));
        }
        let body = response.body.text().await.map_err(map_http_error)?;
        if !body.contains("#EXTM3U") {
            link.availability = Availability::Offline;
            return Err(PluginError::file_not_found("twitch hls playlist invalid"));
        }
        link.name = formatted_filename(link, cx)?;
        link.availability = Availability::Online;
        return Ok(Availability::Online);
    }
    let parsed = Url::parse(&url)
        .map_err(|err| PluginError::defect(format!("twitch invalid direct url: {err}")))?;
    let response = cx
        .http
        .request(&mut plugin_profile(), RequestSpec::get(parsed))
        .await
        .map_err(map_http_error)?;
    if response
        .header("content-type")
        .unwrap_or("")
        .contains("html")
    {
        link.availability = Availability::Offline;
        return Err(PluginError::file_not_found(
            "twitch direct link returned html",
        ));
    }
    if let Some(length) = response.content_length() {
        link.size = Some(length as i64);
    }
    let formatted = formatted_filename(link, cx)?;
    link.name = formatted.clone();
    link.final_filename = Some(formatted);
    link.availability = Availability::Online;
    Ok(Availability::Online)
}

#[async_trait]
impl HostPlugin for TwitchTv {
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
        resolve(link, cx, false).await
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        resolve(link, cx, true).await?;
        let dllink = dllink(link);
        if let Some(url) = dllink.as_deref().filter(|url| is_hls(url)) {
            return Ok(DownloadableSpec {
                url: url.to_string(),
                headers: Vec::new(),
                filename: Some(formatted_filename(link, cx)?),
                size: link.size,
                resumeable: false,
                max_chunks: 1,
                range_supported: None,
                hash_info: link.hash_info.clone(),
                traffic_required: None,
            });
        }
        if is_chat(link) {
            let vuid = vuid(link).ok_or_else(|| PluginError::defect("twitch vuid missing"))?;
            let mut headers = vec![("Accept".to_string(), "application/vnd.api+json".to_string())];
            if let Some(referer) = link
                .url_container
                .as_deref()
                .filter(|value| !value.is_empty())
            {
                headers.push(("Referer".to_string(), referer.to_string()));
            }
            let mut final_url = format!("{CHAT_START_PREFIX}{vuid}");
            let response = chat_request(cx, &final_url, &headers).await?;
            let content_type = response.header("content-type").unwrap_or("");
            if content_type.contains("html") || content_type.contains("application/json") {
                let body = response.body.text().await.map_err(map_http_error)?;
                static CHAT_START_RE: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"is not between (\d+)").expect("chat start offset regex")
                });
                let start = CHAT_START_RE
                    .captures(&body)
                    .and_then(|captures| captures.get(1))
                    .map(|matched| matched.as_str().to_string())
                    .ok_or_else(|| PluginError::defect("twitch chat start offset missing"))?;
                final_url = final_url.replace("start=0", &format!("start={start}"));
                let response = chat_request(cx, &final_url, &headers).await?;
                let content_type = response.header("content-type").unwrap_or("");
                if content_type.contains("html") || content_type.contains("application/json") {
                    return Err(PluginError::defect("twitch chat download failed"));
                }
            }
            return Ok(DownloadableSpec {
                url: final_url,
                headers,
                filename: Some(formatted_filename(link, cx)?),
                size: None,
                resumeable: false,
                max_chunks: 1,
                range_supported: None,
                hash_info: link.hash_info.clone(),
                traffic_required: None,
            });
        }
        let url = dllink.ok_or_else(|| {
            PluginError::file_not_found("twitch link offline or missing direct/m3u property")
        })?;
        let max_chunks = if prop_bool(link, "NOCHUNKS", false) {
            1
        } else {
            0
        };
        Ok(DownloadableSpec {
            url,
            headers: Vec::new(),
            filename: Some(formatted_filename(link, cx)?),
            size: link.size,
            resumeable: true,
            max_chunks,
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

    async fn fetch_account_info(
        &self,
        _login: AccountLogin,
        _cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        Err(PluginError::premium_only(
            "Account support is currently broken!",
        ))
    }
}

#[cfg(test)]
mod tests {
    use rd_core::{AccountType, DownloadLink, LinkId, PackageId, PluginId};
    use rd_plugin_api::testkit::{
        assert_manifest_valid, FixtureResponse, MockPluginContext, PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};
    use serde_json::json;

    use super::*;

    const SYNTHETIC_URL: &str = "http://twitchdecrypted.tv/1700000000001";

    fn harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster(TWITCH_HOST_ID), env)
    }

    fn link() -> DownloadLink {
        DownloadLink::new(
            LinkId(1),
            PackageId(1),
            SYNTHETIC_URL,
            PluginId::hoster(TWITCH_HOST_ID),
            0,
        )
    }

    fn set_props(link: &mut DownloadLink, props: &[(&str, Value)]) {
        for (key, value) in props {
            link.properties.insert((*key).to_string(), value.clone());
        }
    }

    #[test]
    fn manifest_validates_and_matches_twitch_hosts_and_synthetic_url() {
        let manifest = manifest();
        let validated = assert_manifest_valid(&manifest);
        assert_eq!(manifest.id, "hoster:twitch.tv");
        assert_eq!(manifest.name, "TwitchTv");
        assert!(validated.matches_host("twitch.tv"));
        assert!(validated.matches_host("www.twitch.tv"));
        assert!(validated.matches_url(&url::Url::parse(SYNTHETIC_URL).expect("synthetic url")));
        assert!(!validated.matches_url(
            &url::Url::parse("https://www.twitch.tv/videos/123").expect("twitch url")
        ));
    }

    #[tokio::test]
    async fn check_link_direct_link_sets_size_and_formatted_name() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("plain_directlink", json!("https://cdn.test/video.mp4")),
                ("plainfilename", json!("Demo Clip")),
                ("partnumber", json!(1)),
                ("quality", json!("720p")),
                ("fps", json!(30)),
            ],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://cdn.test/video.mp4",
            FixtureResponse::ok()
                .header("content-type", "video/mp4")
                .header("content-length", "1024"),
        );
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("online");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.size, Some(1024));
        assert_eq!(link.name, "01Demo Clip_720p_30.flv");
        assert_eq!(
            link.final_filename.as_deref(),
            Some("01Demo Clip_720p_30.flv")
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, rd_http::Method::Get);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_direct_html_is_file_not_found() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[("plain_directlink", json!("https://cdn.test/video.mp4"))],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://cdn.test/video.mp4",
            FixtureResponse::ok()
                .header("content-type", "text/html")
                .text("<html></html>"),
        );
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("html is offline");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_missing_direct_or_offline_is_file_not_found() {
        let plugin = TwitchTv::new();
        let missing_harness = harness(PluginEnvironment::LinkCheck);
        let mut missing_link = missing_harness.link(SYNTHETIC_URL);
        let err = missing_harness
            .check_link(&plugin, &mut missing_link, None)
            .await
            .expect_err("missing direct/m3u");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(missing_link.availability, Availability::Offline);
        assert!(missing_harness.recorded().is_empty());

        let offline_harness = harness(PluginEnvironment::LinkCheck);
        let mut offline_link = offline_harness.link(SYNTHETIC_URL);
        set_props(
            &mut offline_link,
            &[
                ("plain_directlink", json!("https://cdn.test/video.mp4")),
                ("offline", json!(true)),
            ],
        );
        let err = offline_harness
            .check_link(&plugin, &mut offline_link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert!(offline_harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn check_link_chat_online_without_http() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("grabChatHistory", json!(true)),
                ("plainfilename", json!("Chat")),
                ("extension", json!(" - Chat History.txt")),
            ],
        );
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("chat online");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Chat__ - Chat History.txt");
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn check_link_hls_encrypted_is_temp_unavailable() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("m3u", json!("https://cdn.test/v.m3u8")),
                ("encrypted", json!(true)),
            ],
        );
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("encrypted hls");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        assert_eq!(err.message, "Encrypted HLS is not supported");
        assert!(harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn check_link_hls_probes_playlist_and_formats_name() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        link.url_content = Some("https://www.twitch.tv/videos/123".to_string());
        set_props(
            &mut link,
            &[
                ("m3u", json!("https://cdn.test/v.m3u8")),
                ("plainfilename", json!("VOD")),
                ("partnumber", json!(1)),
                ("videoQuality", json!(720)),
                ("videoCodec", json!("h264")),
                ("audioBitrate", json!(128)),
                ("audioCodec", json!("aac")),
                ("fps", json!(30)),
                ("extension", json!(".mp4")),
            ],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://cdn.test/v.m3u8",
            FixtureResponse::ok().text("#EXTM3U\n#EXT-X-VERSION:3\n"),
        );
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("hls online");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "01 - VOD -720p_h264-128kbits_aac_30.mp4");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].header("Accept"), Some("*/*"));
        assert_eq!(
            recorded[0].header("X-Requested-With"),
            Some("ShockwaveFlash/22.0.0.192")
        );
        assert_eq!(
            recorded[0].header("Referer"),
            Some("https://www.twitch.tv/videos/123")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_hls_missing_playlist_is_file_not_found() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::LinkCheck);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(&mut link, &[("m3u", json!("https://cdn.test/v.m3u8"))]);
        harness.expect(
            rd_http::Method::Get,
            "https://cdn.test/v.m3u8",
            FixtureResponse::new(404),
        );
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("hls 404");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        assert_eq!(link.availability, Availability::Offline);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_direct_honors_nochunks() {
        let plugin = TwitchTv::new();
        for no_chunks in [false, true] {
            let harness = harness(PluginEnvironment::Download);
            let mut link = harness.link(SYNTHETIC_URL);
            set_props(
                &mut link,
                &[
                    ("plain_directlink", json!("https://cdn.test/video.mp4")),
                    ("plainfilename", json!("Demo Clip")),
                    ("partnumber", json!(1)),
                    ("quality", json!("720p")),
                    ("fps", json!(30)),
                ],
            );
            if no_chunks {
                link.properties.insert("NOCHUNKS".to_string(), json!(true));
            }
            harness.expect(
                rd_http::Method::Get,
                "https://cdn.test/video.mp4",
                FixtureResponse::ok()
                    .header("content-type", "video/mp4")
                    .header("content-length", "100"),
            );
            let spec = harness
                .handle(&plugin, &mut link, None)
                .await
                .expect("spec");
            assert_eq!(spec.url, "https://cdn.test/video.mp4");
            assert_eq!(spec.filename.as_deref(), Some("01Demo Clip_720p_30.flv"));
            assert_eq!(spec.size, Some(100));
            assert!(spec.resumeable);
            assert_eq!(spec.max_chunks, if no_chunks { 1 } else { 0 });
            harness.assert_all_consumed();
        }
    }

    #[tokio::test]
    async fn handle_free_hls_returns_m3u8_spec_without_probe() {
        let plugin = TwitchTv::new();
        let download_harness = harness(PluginEnvironment::Download);
        let mut link = download_harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("m3u", json!("https://cdn.test/v.m3u8")),
                ("plainfilename", json!("VOD")),
                ("partnumber", json!(1)),
                ("extension", json!(".mp4")),
            ],
        );
        let spec = download_harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.test/v.m3u8");
        assert_eq!(
            spec.filename.as_deref(),
            Some("01 - VOD -_-__.mp4"),
            "default HLS template with empty stream tags"
        );
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert!(download_harness.recorded().is_empty());

        let encrypted_harness = harness(PluginEnvironment::Download);
        let mut encrypted_link = encrypted_harness.link(SYNTHETIC_URL);
        set_props(
            &mut encrypted_link,
            &[
                ("m3u", json!("https://cdn.test/v.m3u8")),
                ("encrypted", json!(true)),
            ],
        );
        let err = encrypted_harness
            .handle(&plugin, &mut encrypted_link, None)
            .await
            .expect_err("encrypted hls");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        assert!(encrypted_harness.recorded().is_empty());
    }

    #[tokio::test]
    async fn handle_free_chat_retries_start_offset_from_error_body() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = harness.link(SYNTHETIC_URL);
        link.url_container = Some("https://www.twitch.tv/videos/123".to_string());
        set_props(
            &mut link,
            &[
                ("grabChatHistory", json!(true)),
                ("vodid", json!("123")),
                ("plainfilename", json!("Chat")),
                ("extension", json!(" - Chat History.txt")),
            ],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://rechat.twitch.tv/rechat-messages?start=0&video_id=v123",
            FixtureResponse::ok()
                .header("content-type", "application/json")
                .text(r#"{"error":"start 0 is not between 500 and 600"}"#),
        );
        harness.expect(
            rd_http::Method::Get,
            "https://rechat.twitch.tv/rechat-messages?start=500&video_id=v123",
            FixtureResponse::ok()
                .header("content-type", "text/plain")
                .text("chat"),
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(
            spec.url,
            "https://rechat.twitch.tv/rechat-messages?start=500&video_id=v123"
        );
        assert_eq!(
            spec.headers,
            vec![
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
                (
                    "Referer".to_string(),
                    "https://www.twitch.tv/videos/123".to_string()
                ),
            ]
        );
        assert_eq!(spec.filename.as_deref(), Some("Chat__ - Chat History.txt"));
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0].header("Accept"),
            Some("application/vnd.api+json")
        );
        assert_eq!(
            recorded[0].header("Referer"),
            Some("https://www.twitch.tv/videos/123")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_chat_missing_offset_is_defect() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::Download);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("grabChatHistory", json!(true)),
                ("vodid", json!("123")),
                ("plainfilename", json!("Chat")),
            ],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://rechat.twitch.tv/rechat-messages?start=0&video_id=v123",
            FixtureResponse::ok()
                .header("content-type", "application/json")
                .text(r#"{"error":"bad"}"#),
        );
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("missing offset");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[test]
    fn formatted_filename_applies_config_date_and_part_number() {
        let cx = MockPluginContext::new(PluginId::hoster(TWITCH_HOST_ID))
            .with_config_value(
                "CUSTOM_FILENAME_3",
                json!("*partnumber*-*videoname*-*date**ext*"),
            )
            .with_config_value("CUSTOM_DATE_2", json!("yyyy-MM-dd HH:mm:ss"))
            .with_config_value("PARTNUMBERFORMAT", json!("000"))
            .build();
        let mut link = link();
        set_props(
            &mut link,
            &[
                ("plainfilename", json!("Clip")),
                ("partnumber", json!(7)),
                ("originaldate", json!("2015-08-23T12:34:56Z")),
            ],
        );
        assert_eq!(
            formatted_filename(&link, &cx).expect("formatted"),
            "007-Clip-2015-08-23 12:34:56.flv"
        );

        let cx_no_ext = MockPluginContext::new(PluginId::hoster(TWITCH_HOST_ID))
            .with_config_value("CUSTOM_FILENAME_3", json!("*videoname*"))
            .build();
        assert_eq!(
            formatted_filename(&link, &cx_no_ext).expect("default fallback"),
            "07Clip__.flv"
        );
        let cx_no_name = MockPluginContext::new(PluginId::hoster(TWITCH_HOST_ID))
            .with_config_value("CUSTOM_FILENAME_3", json!("*partnumber*-*ext*"))
            .build();
        assert_eq!(
            formatted_filename(&link, &cx_no_name).expect("default fallback"),
            "07Clip__.flv"
        );

        let mut invalid = link;
        invalid
            .properties
            .insert("originaldate".to_string(), json!("not-a-date"));
        assert_eq!(
            formatted_filename(&invalid, &cx)
                .expect_err("invalid date")
                .kind,
            PluginErrorKind::PluginDefect
        );
    }

    #[tokio::test]
    async fn handle_premium_delegates_to_free() {
        let plugin = TwitchTv::new();
        let harness = harness(PluginEnvironment::Download);
        let account = harness.account("twitch.tv", AccountType::Free);
        let mut link = harness.link(SYNTHETIC_URL);
        set_props(
            &mut link,
            &[
                ("plain_directlink", json!("https://cdn.test/video.mp4")),
                ("plainfilename", json!("Demo Clip")),
                ("partnumber", json!(1)),
                ("quality", json!("720p")),
                ("fps", json!(30)),
            ],
        );
        harness.expect(
            rd_http::Method::Get,
            "https://cdn.test/video.mp4",
            FixtureResponse::ok()
                .header("content-type", "video/mp4")
                .header("content-length", "100"),
        );
        let spec = harness
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium spec");
        assert_eq!(spec.url, "https://cdn.test/video.mp4");
        assert_eq!(spec.filename.as_deref(), Some("01Demo Clip_720p_30.flv"));
        assert_eq!(spec.size, Some(100));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        harness.assert_all_consumed();
    }
}
