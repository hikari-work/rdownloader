//! `MixCloudCom` host plugin (`jd/plugins/hoster/MixCloudCom.java`, revision 52403).
//!
//! Handles direct `stream<N>.mixcloud.com` URLs and `thumbnailer.mixcloud.com/unsafe/` image URLs.
//! Normal `www.mixcloud.com/<user>/<show>` pages are crawler territory.

use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginKind, PluginManifest,
};
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const MIXCLOUD_ID: &str = "hoster:mixcloud.com";
pub const MIXCLOUD_NAME: &str = "MixCloudCom";
const DEFAULT_EXTENSION: &str = ".m4a";
const THUMBNAILER_EXTENSION: &str = ".jpg";

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: MIXCLOUD_ID.to_string(),
        kind: PluginKind::Host,
        name: MIXCLOUD_NAME.to_string(),
        display_name: Some("mixcloud.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec!["mixcloud.com".to_string(), "*.mixcloud.com".to_string()],
        url_patterns: vec![
            r"https?://stream\d+\.mixcloud\.com/.+".to_string(),
            r"https://thumbnailer\.mixcloud\.com/unsafe/.+".to_string(),
        ],
        extensions: Vec::new(),
        features: PluginFeatures::AUDIO_STREAMING,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

fn is_stream_host(host: &str) -> bool {
    let Some(digits) = host
        .strip_prefix("stream")
        .and_then(|rest| rest.strip_suffix(".mixcloud.com"))
    else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_supported_url(url: &Url) -> bool {
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let path = url.path();
    if path.is_empty() || path == "/" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if host == "thumbnailer.mixcloud.com" {
        return scheme == "https" && path.starts_with("/unsafe/") && path.len() > "/unsafe/".len();
    }
    is_stream_host(&host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtensionKind {
    Audio,
    Video,
    Image,
    Executable,
}

const VIDEO_EXTENSIONS: &[&str] = &[
    "3gp", "asf", "avi", "divx", "xvid", "flv", "mp4", "h264", "h265", "m2ts", "m2t", "mts", "tsv",
    "tsa", "ts", "m4u", "m4v", "mov", "mkv", "mpeg", "mpeg4", "mpg", "ogm", "ogv", "vob", "wmv",
    "gp3", "webm", "apng",
];
const AUDIO_EXTENSIONS: &[&str] = &[
    "dtshd", "dts", "ac3", "mp3", "mo3", "wma", "aac", "wav", "flac", "mid", "mod", "ogg", "oga",
    "opus", "s3m", "4mp", "aif", "aiff", "au", "m3u", "m4a", "m4b", "m4s", "m4p", "mka", "mp1",
    "mp2", "mpa", "midi", "mmp", "mmpz", "omg", "omf", "snd", "spx", "nsf",
];
const IMAGE_EXTENSIONS: &[&str] = &[
    "jxl", "jpe", "jpg", "jpeg", "jfif", "jp2", "j2k", "jpf", "jpg2", "jpx", "jpm", "mj2", "mjp2",
    "avif", "gif", "dng", "gpr", "eps", "png", "bmp", "tif", "tiff", "raw", "svg", "ico", "cur",
    "cr2", "cr3", "webp", "mview",
];
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "bat", "exe", "msi", "jar", "vbs", "apk", "app", "bin", "run", "ps1", "cmd",
];

fn extension_kind(ext: &str) -> Option<ExtensionKind> {
    let ext = ext.strip_prefix('.').unwrap_or(ext).to_ascii_lowercase();
    if VIDEO_EXTENSIONS.contains(&ext.as_str()) {
        Some(ExtensionKind::Video)
    } else if AUDIO_EXTENSIONS.contains(&ext.as_str()) {
        Some(ExtensionKind::Audio)
    } else if IMAGE_EXTENSIONS.contains(&ext.as_str()) {
        Some(ExtensionKind::Image)
    } else if EXECUTABLE_EXTENSIONS.contains(&ext.as_str()) {
        Some(ExtensionKind::Executable)
    } else {
        None
    }
}

fn alternative_extensions(new_plain: &str) -> &'static [&'static str] {
    match new_plain {
        "jpg" | "jpeg" | "jpe" | "jfif" => &["jpe", "jpeg", "jpg", "jfif"],
        "ogg" | "oga" => &["ogg", "oga"],
        _ => &[],
    }
}

fn allow_extension(old: Option<ExtensionKind>, new: Option<ExtensionKind>, has_dot: bool) -> bool {
    match (old, new) {
        (None, Some(kind)) => {
            if has_dot {
                matches!(
                    kind,
                    ExtensionKind::Audio | ExtensionKind::Video | ExtensionKind::Image
                )
            } else {
                kind != ExtensionKind::Executable
            }
        }
        (Some(old_kind), Some(new_kind)) => {
            new_kind == ExtensionKind::Audio
                || (old_kind == new_kind && old_kind != ExtensionKind::Executable)
        }
        _ => false,
    }
}

fn fix_ugly_filename<'a>(name: &'a str, extension: &str) -> &'a str {
    let suffix = extension.strip_prefix('.').unwrap_or(extension);
    let trimmed = if !suffix.is_empty()
        && name
            .to_ascii_lowercase()
            .ends_with(&suffix.to_ascii_lowercase())
    {
        let cut = name.len().saturating_sub(suffix.len());
        &name[..cut]
    } else {
        name
    };
    trimmed.trim_matches(|ch: char| ch <= ' ')
}

fn correct_or_apply_extension(filename_arg: &str, extension: &str) -> String {
    if extension.is_empty() {
        return filename_arg.to_string();
    }
    let new_extension = if extension.starts_with('.') {
        extension.to_string()
    } else {
        format!(".{extension}")
    };
    if filename_arg
        .to_ascii_lowercase()
        .ends_with(&new_extension.to_ascii_lowercase())
    {
        return filename_arg.to_string();
    }
    let filename = fix_ugly_filename(filename_arg, &new_extension);
    let new_kind = extension_kind(&new_extension);
    if !filename.contains('.') {
        if allow_extension(None, new_kind, false) {
            return format!("{filename}{new_extension}");
        }
        return filename.to_string();
    }
    let Some(new_kind) = new_kind else {
        return filename.to_string();
    };
    let Some(last_dot) = filename.rfind('.') else {
        return filename.to_string();
    };
    if last_dot + 1 == filename.len() {
        return filename.to_string();
    }
    let old_plain = &filename[last_dot + 1..];
    let old_lower = old_plain.to_ascii_lowercase();
    let new_plain = new_extension
        .strip_prefix('.')
        .unwrap_or(&new_extension)
        .to_ascii_lowercase();
    if alternative_extensions(&new_plain).contains(&old_lower.as_str()) {
        return filename.to_string();
    }
    let old_kind = extension_kind(old_plain);
    match old_kind {
        None => {
            if allow_extension(None, Some(new_kind), true) {
                format!("{filename}{new_extension}")
            } else {
                filename.to_string()
            }
        }
        Some(old_kind) => {
            if allow_extension(Some(old_kind), Some(new_kind), true) {
                format!("{}{new_extension}", &filename[..last_dot])
            } else {
                filename.to_string()
            }
        }
    }
}

fn legacy_extract_filename(raw: &str) -> Option<String> {
    let mut ret = raw;
    if let Some(index) = ret.find('?') {
        ret = &ret[..index];
    }
    if let Some(index) = ret.find('#') {
        ret = &ret[..index];
    }
    if let Some(index) = ret.rfind(['/', '\\']) {
        ret = &ret[index + 1..];
    }
    let decoded = html::html_unescape(&html::percent_decode(ret));
    (!decoded.is_empty()).then_some(decoded)
}

fn legacy_filename_from_url(url: &Url) -> Option<String> {
    legacy_extract_filename(url.path())
}

fn legacy_extension_from_string(raw: &str, failover: Option<&str>) -> Option<String> {
    legacy_extract_filename(raw)
        .and_then(|name| {
            let index = name.rfind('.')?;
            Some(name[index..].to_string())
        })
        .or_else(|| failover.map(str::to_string))
}

fn html_decode_url(raw: &str) -> String {
    html::html_unescape(raw)
}

fn initial_extension(raw_url: &str) -> String {
    if raw_url.contains("thumbnailer") {
        THUMBNAILER_EXTENSION.to_string()
    } else {
        legacy_extension_from_string(raw_url, Some(DEFAULT_EXTENSION))
            .unwrap_or_else(|| DEFAULT_EXTENSION.to_string())
    }
}

fn mime_extension(content_type: &str) -> Option<&'static str> {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "audio/mp4" | "audio/x-m4a" => Some(".m4a"),
        "audio/mpeg" | "audio/mp3" => Some(".mp3"),
        "audio/aac" | "audio/x-aac" => Some(".aac"),
        "audio/ogg" => Some(".ogg"),
        "audio/opus" => Some(".opus"),
        "audio/flac" | "audio/x-flac" => Some(".flac"),
        "audio/wav" => Some(".wav"),
        "image/jpeg" | "image/jpg" => Some(".jpg"),
        "image/png" => Some(".png"),
        "image/gif" => Some(".gif"),
        "image/webp" => Some(".webp"),
        "video/mp4" => Some(".mp4"),
        "video/webm" => Some(".webm"),
        _ => None,
    }
}

fn connection_extension(resp: &Response) -> Option<String> {
    let from_disposition = resp
        .content_disposition_filename()
        .and_then(|name| legacy_extension_from_string(&name, None));
    from_disposition
        .or_else(|| {
            resp.header("content-type")
                .and_then(mime_extension)
                .map(str::to_string)
        })
        .or_else(|| legacy_extension_from_string(resp.url.path(), None))
}

fn is_html_content(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/html") || lower.contains("application/xhtml+xml")
}

fn is_plain_text_content(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/plain") || lower.contains("plain/text")
}

fn is_other_text_content(content_type: &str) -> bool {
    if is_html_content(content_type) {
        return false;
    }
    let lower = content_type.to_ascii_lowercase();
    let mime = lower.split([' ', ';']).next().unwrap_or_default();
    if let Some(rest) = mime.strip_prefix("application/") {
        if !rest.starts_with("vnd") && (rest.contains("json") || rest.contains("xml")) {
            return true;
        }
    }
    lower.starts_with("text/xml")
}

fn is_text_content(content_type: &str) -> bool {
    is_other_text_content(content_type)
        || is_plain_text_content(content_type)
        || is_html_content(content_type)
}

fn is_download_category(content_type: &str) -> bool {
    let lower = content_type.to_ascii_lowercase();
    ["application/", "audio/", "video/", "image/"]
        .iter()
        .any(|prefix| lower.starts_with(prefix) && lower.len() > prefix.len())
}

fn looks_like_mpeg_url(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or_default().trim();
    mime.eq_ignore_ascii_case("application/vnd.apple.mpegurl")
        || mime.eq_ignore_ascii_case("application/x-mpegurl")
}

fn looks_like_downloadable(resp: &Response) -> bool {
    if resp.status != 200 && resp.status != 206 {
        return false;
    }
    let content_length = resp.content_length();
    let content_type = resp.header("content-type").filter(|s| !s.is_empty());
    let has_content_type = content_type.is_some();
    let allows_byte_ranges = resp
        .header("accept-ranges")
        .is_some_and(|value| value.contains("bytes"));
    let has_strong_etag = resp
        .header("etag")
        .filter(|value| !value.is_empty())
        .is_some_and(|etag| !etag.trim_start().to_ascii_lowercase().starts_with("w/"));
    const SIZE_DOWNLOADABLE_CONTENT: u64 = 2 * 1024 * 1024;

    if let Some(disposition) = resp.header("content-disposition").filter(|s| !s.is_empty()) {
        let inline_flag = disposition
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("inline");
        let filename = resp.content_disposition_filename();
        let filename_is_html = filename.as_deref().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".html") || lower.ends_with(".htm")
        });
        let content_type_is_html = has_content_type && content_type.is_some_and(is_html_content);
        if inline_flag && (filename_is_html || content_type_is_html) {
            return false;
        }
        return true;
    }
    if content_length == Some(0) {
        return false;
    }
    if has_content_type
        && content_type.is_some_and(|ct| !is_text_content(ct) && is_download_category(ct))
    {
        let Some(ct) = content_type else {
            return false;
        };
        if is_other_text_content(ct)
            || looks_like_mpeg_url(ct)
            || ct
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/dash+xml")
        {
            return false;
        }
        return true;
    }
    if has_content_type
        && content_type.is_some_and(|ct| {
            !is_text_content(ct) && ct.to_ascii_lowercase().starts_with("binary/octet-stream")
        })
    {
        return true;
    }
    if has_content_type
        && content_type.is_some_and(|ct| !is_text_content(ct))
        && content_length.is_some_and(|len| len > 0)
    {
        return true;
    }
    if !has_content_type && content_length.is_some_and(|len| len > 0) && has_strong_etag {
        return true;
    }
    if !has_content_type && content_length.is_some_and(|len| len > 0) && allows_byte_ranges {
        return true;
    }
    if content_length.is_some_and(|len| len > SIZE_DOWNLOADABLE_CONTENT)
        && (!has_content_type || content_type.is_some_and(|ct| !is_text_content(ct)))
    {
        return true;
    }
    if content_length.is_some_and(|len| len > SIZE_DOWNLOADABLE_CONTENT)
        && (allows_byte_ranges || (resp.status == 206 && resp.content_range().is_some()))
    {
        return true;
    }
    false
}

fn http_error(resp: &Response) -> PluginError {
    match resp.status {
        403 => PluginError::new(PluginErrorKind::TempUnavailable, "Server error 403")
            .with_wait(Duration::from_secs(3600)),
        404 => PluginError::new(PluginErrorKind::TempUnavailable, "Server error 404")
            .with_wait(Duration::from_secs(3600)),
        408 => PluginError::new(PluginErrorKind::TempUnavailable, "Server error 408")
            .with_wait(Duration::from_secs(3600)),
        416 => PluginError::new(PluginErrorKind::TempUnavailable, "Server error 416")
            .with_wait(Duration::from_secs(3600)),
        429 => PluginError::ip_blocked("429 Too Many Requests").with_wait(Duration::from_secs(60)),
        503 => PluginError::hoster_temp_unavailable("Server error 503 connection limit reached")
            .with_wait(Duration::from_secs(300)),
        _ => PluginError::temp_unavailable("Content broken?"),
    }
}

struct FilenamePlan {
    initial: String,
    initial_extension: String,
    forced: Option<String>,
}

fn filename_for(link: &DownloadLink, url: &Url) -> Result<FilenamePlan, PluginError> {
    let base = link
        .final_filename
        .clone()
        .or_else(|| legacy_filename_from_url(url))
        .ok_or_else(|| PluginError::defect("mixcloud: filename missing"))?;
    let initial_extension = initial_extension(&link.url);
    let initial = correct_or_apply_extension(&base, &initial_extension);
    Ok(FilenamePlan {
        initial,
        initial_extension,
        forced: link.forced_filename.clone(),
    })
}

struct Probe {
    #[allow(dead_code)]
    final_url: Url,
    filename: String,
    size: Option<i64>,
}

fn supported_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    is_supported_url(&url).then_some(url)
}

async fn probe(link: &DownloadLink, cx: &PluginContext) -> Result<Probe, PluginError> {
    let decoded = html_decode_url(&link.url);
    let head_url = Url::parse(&decoded)
        .ok()
        .filter(is_supported_url)
        .ok_or_else(|| PluginError::defect("mixcloud: invalid url"))?;
    let link_url = supported_url(&link.url).unwrap_or_else(|| head_url.clone());
    let plan = filename_for(link, &link_url)?;
    let mut profile = plugin_profile();
    let request = RequestSpec::head(head_url).header("Accept-Encoding", "identity");
    let resp = cx
        .http
        .request(&mut profile, request)
        .await
        .map_err(map_http_error)?;
    if !looks_like_downloadable(&resp) {
        return Err(http_error(&resp));
    }
    let filename = match &plan.forced {
        Some(forced) => forced.clone(),
        None => {
            let extension =
                connection_extension(&resp).unwrap_or_else(|| plan.initial_extension.clone());
            correct_or_apply_extension(&plan.initial, &extension)
        }
    };
    let size = resp
        .content_length()
        .filter(|&len| len > 0)
        .and_then(|len| i64::try_from(len).ok());
    Ok(Probe {
        final_url: resp.url.clone(),
        filename,
        size,
    })
}

async fn resolve_link(link: &mut DownloadLink, cx: &PluginContext) -> Result<Probe, PluginError> {
    let result = probe(link, cx).await?;
    link.name = result.filename.clone();
    link.final_filename = Some(result.filename.clone());
    if let Some(size) = result.size {
        link.size = Some(size);
    }
    link.availability = Availability::Online;
    Ok(result)
}

pub struct MixCloudCom {
    id: PluginId,
}

impl Default for MixCloudCom {
    fn default() -> Self {
        Self::new()
    }
}

impl MixCloudCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("mixcloud.com"),
        }
    }
}

#[async_trait]
impl HostPlugin for MixCloudCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::AUDIO_STREAMING
    }

    fn resumeable(&self, _link: &DownloadLink, account: Option<&AccountHandle>) -> bool {
        matches!(
            account.map(|handle| handle.account_type),
            Some(AccountType::Free | AccountType::Premium | AccountType::Lifetime)
        )
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        if supported_url(&link.url).is_none() {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        match resolve_link(link, cx).await {
            Ok(_) => Ok(Availability::Online),
            Err(err) => {
                link.availability = Availability::Uncheckable;
                Err(err)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if supported_url(&link.url).is_none() {
            return Err(PluginError::defect("mixcloud: invalid url"));
        }
        let probed = resolve_link(link, cx).await?;
        Ok(DownloadableSpec {
            url: html_decode_url(&link.url),
            headers: Vec::new(),
            filename: Some(probed.filename),
            size: link.size,
            resumeable: false,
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
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::PluginEnvironment;

    use super::*;

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(
            PluginId::hoster("mixcloud.com"),
            PluginEnvironment::LinkCheck,
        )
    }

    #[test]
    fn manifest_validates_and_matches_legacy_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("mixcloud.com"));
        assert_eq!(validated.features, PluginFeatures::AUDIO_STREAMING);
        for raw in [
            "http://stream1.mixcloud.com/a",
            "https://stream42.mixcloud.com/foo/bar",
            "https://thumbnailer.mixcloud.com/unsafe/300x300/x.jpg",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://www.mixcloud.com/user/show/",
            "https://streamx.mixcloud.com/a",
            "http://thumbnailer.mixcloud.com/unsafe/x",
            "https://example.test/x",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should not match {raw}"
            );
        }
        assert!(validated.matches_host("mixcloud.com"));
        assert!(validated.matches_host("thumbnailer.mixcloud.com"));
    }

    #[tokio::test]
    async fn check_link_derives_m4a_from_stream_url_and_head_metadata() {
        let harness = new_harness();
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/abc123",
            FixtureResponse::ok()
                .header("Content-Type", "audio/mp4")
                .header("Content-Length", "2048"),
        );
        let plugin = MixCloudCom::new();
        let mut link = harness.link("https://stream1.mixcloud.com/abc123");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "abc123.m4a");
        assert_eq!(link.final_filename.as_deref(), Some("abc123.m4a"));
        assert_eq!(link.size, Some(2048));
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Head);
        assert_eq!(recorded[0].header("accept-encoding"), Some("identity"));
    }

    #[tokio::test]
    async fn check_link_uses_final_name_and_thumbnailer_jpg() {
        let harness = new_harness();
        harness.expect(
            Method::Head,
            "https://thumbnailer.mixcloud.com/unsafe/300x300/extaudio/cover",
            FixtureResponse::ok()
                .header("Content-Type", "image/jpeg")
                .header("Content-Length", "25226")
                .header("Content-Disposition", "inline; filename=\"art.jpeg\""),
        );
        let plugin = MixCloudCom::new();
        let mut link =
            harness.link("https://thumbnailer.mixcloud.com/unsafe/300x300/extaudio/cover");
        link.final_filename = Some("Show cover".to_string());
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Show cover.jpg");
        assert_eq!(link.final_filename.as_deref(), Some("Show cover.jpg"));
        assert_eq!(link.size, Some(25226));
        harness.assert_all_consumed();

        let forced = new_harness();
        forced.expect(
            Method::Head,
            "https://stream1.mixcloud.com/clip",
            FixtureResponse::ok()
                .header("Content-Type", "audio/mp4")
                .header("Content-Length", "10"),
        );
        let mut link = forced.link("https://stream1.mixcloud.com/clip");
        link.forced_filename = Some("Forced".to_string());
        let availability = forced
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "Forced");
        assert_eq!(link.final_filename.as_deref(), Some("Forced"));
        forced.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_html_decodes_url_and_returns_spec() {
        let harness = new_harness();
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/path/track?token=1&x=2",
            FixtureResponse::ok()
                .header("Content-Type", "audio/mp4")
                .header("Content-Length", "100"),
        );
        let plugin = MixCloudCom::new();
        let mut link = harness.link("https://stream1.mixcloud.com/path/track?token=1&amp;x=2");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://stream1.mixcloud.com/path/track?token=1&x=2"
        );
        assert_eq!(spec.filename.as_deref(), Some("track.m4a"));
        assert_eq!(spec.size, Some(100));
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert!(spec.headers.is_empty());
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
    }

    #[test]
    fn correct_or_apply_extension_matches_legacy_cases() {
        assert_eq!(correct_or_apply_extension("track", ".m4a"), "track.m4a");
        assert_eq!(correct_or_apply_extension("track.M4A", ".m4a"), "track.M4A");
        assert_eq!(correct_or_apply_extension("track.mp3", ".m4a"), "track.m4a");
        assert_eq!(correct_or_apply_extension("cover.jpg", ".m4a"), "cover.m4a");
        assert_eq!(correct_or_apply_extension("track.m4a", ".jpg"), "track.m4a");
        assert_eq!(
            correct_or_apply_extension("track.weird", ".jpg"),
            "track.weird.jpg"
        );
        assert_eq!(correct_or_apply_extension("coverJPG", ".jpg"), "cover.jpg");
        assert_eq!(
            correct_or_apply_extension("cover.jpeg", ".jpg"),
            "cover.jpeg"
        );
        assert_eq!(correct_or_apply_extension("track.bin", ".jpg"), "track.bin");
    }

    #[tokio::test]
    async fn error_mapping_and_invalid_urls() {
        let harness = new_harness();
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/err404",
            FixtureResponse::new(404),
        );
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/err429",
            FixtureResponse::new(429),
        );
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/err503",
            FixtureResponse::new(503),
        );
        harness.expect(
            Method::Head,
            "https://stream1.mixcloud.com/html",
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .header("Content-Length", "50"),
        );
        let plugin = MixCloudCom::new();
        for (url, kind, wait) in [
            (
                "https://stream1.mixcloud.com/err404",
                PluginErrorKind::TempUnavailable,
                Some(Duration::from_secs(3600)),
            ),
            (
                "https://stream1.mixcloud.com/err429",
                PluginErrorKind::IpBlocked,
                Some(Duration::from_secs(60)),
            ),
            (
                "https://stream1.mixcloud.com/err503",
                PluginErrorKind::HosterTempUnavailable,
                Some(Duration::from_secs(300)),
            ),
        ] {
            let mut link = harness.link(url);
            let error = harness
                .check_link(&plugin, &mut link, None)
                .await
                .expect_err(url);
            assert_eq!(error.kind, kind, "kind for {url}");
            assert_eq!(error.wait, wait, "wait for {url}");
            assert_eq!(link.availability, Availability::Uncheckable);
        }

        let mut link = harness.link("https://stream1.mixcloud.com/html");
        let error = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("html");
        assert_eq!(error.kind, PluginErrorKind::TempUnavailable);
        assert_eq!(error.message, "Content broken?");
        assert_eq!(error.wait, None);

        let mut invalid = harness.link("https://www.mixcloud.com/user/show/");
        let availability = harness
            .check_link(&plugin, &mut invalid, None)
            .await
            .expect("check invalid");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(invalid.availability, Availability::Uncheckable);

        let mut invalid = harness.link("https://www.mixcloud.com/user/show/");
        let error = harness
            .handle(&plugin, &mut invalid, None)
            .await
            .expect_err("handle invalid");
        assert_eq!(error.kind, PluginErrorKind::PluginDefect);
        harness.assert_all_consumed();
    }

    #[test]
    fn resumeable_matches_legacy_account_map() {
        let harness = new_harness();
        let plugin = MixCloudCom::new();
        let link = harness.link("https://stream1.mixcloud.com/abc");
        assert!(!plugin.resumeable(&link, None));
        for account_type in [
            AccountType::Unknown,
            AccountType::Free,
            AccountType::Premium,
            AccountType::Lifetime,
        ] {
            let account = harness.account("mixcloud.com", account_type);
            let expected = matches!(
                account_type,
                AccountType::Free | AccountType::Premium | AccountType::Lifetime
            );
            assert_eq!(plugin.resumeable(&link, Some(&account)), expected);
        }
    }
}
