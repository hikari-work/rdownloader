//! `GoogleDrive` host plugin (`jd/plugins/hoster/GoogleDrive.java`).
//!
//! Anonymous public file links: quick link-check via `POST https://drive.google.com/uc`
//! returning `)]}'`-prefixed JSON with metadata and `downloadUrl`. Google Documents export
//! as `.zip` through the docs export endpoint. Private links require an account.

use std::time::Duration;

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use serde_json::Value;
use url::Url;

use crate::first_wave_cloud::value_as_i64;
use crate::http_util::{map_http_error, plugin_profile};

pub const GDRIVE_ID: &str = "hoster:drive.google.com";
pub const GDRIVE_NAME: &str = "GoogleDrive";

const QUICK_CHECK_URL: &str = "https://drive.google.com/uc";
const DOCS_EXPORT_BASE: &str = "https://docs.google.com/feeds/download/documents/export/Export";
const URL_PATTERN: &str = r#"(?i)^https?://(?:drive\.google\.com|docs\.google\.com|drive\.usercontent\.google\.com)/(?:(?:leaf|open)\?(?:[^<>/"?]+&)?id=[A-Za-z0-9\-_]+.*|(?:u/\d+/)?uc(?:\?|.*?&)id=[A-Za-z0-9\-_]+.*|download\?id=[A-Za-z0-9\-_]+.*|(?:a/[a-zA-Z0-9.]+/)?(?:file|document)/d/[A-Za-z0-9\-_]+.*)|^https?://video\.google\.com/get_player\?docid=[A-Za-z0-9\-_]+.*$"#;

pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: GDRIVE_ID.to_string(),
        kind: PluginKind::Host,
        name: GDRIVE_NAME.to_string(),
        display_name: Some("drive.google.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![
            "drive.google.com".to_string(),
            "docs.google.com".to_string(),
            "drive.usercontent.google.com".to_string(),
            "video.google.com".to_string(),
        ],
        url_patterns: vec![URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

struct Target {
    file_id: String,
    resource_key: Option<String>,
    document: bool,
}

struct QuickInfo {
    filename: Option<String>,
    size: Option<i64>,
    download_url: Option<String>,
}

struct Resolved {
    url: String,
    filename: String,
    size: Option<i64>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn parse_target(raw_url: &str) -> Option<Target> {
    let url = Url::parse(raw_url.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if !matches!(
        host.as_str(),
        "drive.google.com"
            | "docs.google.com"
            | "drive.usercontent.google.com"
            | "video.google.com"
    ) {
        return None;
    }
    let segments: Vec<&str> = url
        .path_segments()?
        .filter(|segment| !segment.is_empty())
        .collect();

    let mut file_id: Option<String> = None;
    let mut document = false;
    for i in 0..segments.len() {
        if segments[i] == "document" && segments.get(i + 1) == Some(&"d") {
            if let Some(id) = segments.get(i + 2).filter(|s| valid_id(s)) {
                file_id = Some((*id).to_string());
                document = true;
                break;
            }
        }
        if segments[i] == "file" && segments.get(i + 1) == Some(&"d") {
            if let Some(id) = segments.get(i + 2).filter(|s| valid_id(s)) {
                file_id = Some((*id).to_string());
                break;
            }
        }
    }

    if file_id.is_none() {
        let endpoint = segments.as_slice();
        let query_key = if matches!(endpoint, [s] if matches!(*s, "leaf" | "open" | "uc" | "download"))
            || matches!(endpoint, ["u", _, "uc"])
        {
            Some("id")
        } else if matches!(endpoint, [s] if *s == "get_player") {
            Some("docid")
        } else {
            None
        };
        if let Some(key) = query_key {
            file_id = url
                .query_pairs()
                .find(|(k, v)| k == key && valid_id(v))
                .map(|(_, v)| v.into_owned());
        }
    }

    let file_id = file_id?;
    let resource_key = url
        .query_pairs()
        .find(|(k, v)| k == "resourcekey" && !v.is_empty())
        .map(|(_, v)| v.into_owned());

    Some(Target {
        file_id,
        resource_key,
        document,
    })
}

async fn fetch_quick(cx: &PluginContext, target: &Target) -> Result<QuickInfo, PluginError> {
    let mut url = Url::parse(QUICK_CHECK_URL)
        .map_err(|_| PluginError::defect("google drive: invalid quick check url"))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("id", &target.file_id);
        if let Some(key) = &target.resource_key {
            pairs.append_pair("resourcekey", key);
        }
        pairs.append_pair("authuser", "0");
        pairs.append_pair("export", "download");
    }
    let spec = RequestSpec::post(url)
        .header("X-Drive-First-Party", "DriveViewer")
        .header("Accept-Language", "en-gb, en;q=0.9")
        .header("Content-Length", "0");
    let mut profile = plugin_profile();
    let response = match cx.http.request(&mut profile, spec).await {
        Ok(response) => response,
        Err(err) if err.status() == Some(401) => {
            return Err(PluginError::account_required(
                "google drive private file requires an account",
            ));
        }
        Err(err) => return Err(map_http_error(err)),
    };
    let status = response.status;
    if matches!(status, 404 | 410) {
        return Err(PluginError::file_not_found("google drive file not found"));
    }
    let accounts_redirect = response
        .url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("accounts.google.com"));
    if matches!(status, 401 | 403) || accounts_redirect {
        return Err(PluginError::account_required(
            "google drive private file requires an account",
        ));
    }
    if status == 429 {
        return Err(PluginError::retry(
            "google drive rate limited",
            Duration::from_secs(300),
        ));
    }
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "google drive quick check http {status}"
        )));
    }
    let body = response.body.text().await.map_err(map_http_error)?;
    let json_text = body.find('{').map_or(body.as_str(), |idx| &body[idx..]);
    let parsed: Value = serde_json::from_str(json_text)
        .map_err(|_| PluginError::defect("google drive quick check returned invalid json"))?;

    let scan_result = parsed
        .get("scanResult")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let disposition = parsed
        .get("disposition")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if scan_result.eq_ignore_ascii_case("ERROR") {
        return Err(match disposition.to_ascii_uppercase().as_str() {
            "QUOTA_EXCEEDED" => PluginError::temp_unavailable(
                "google drive download quota reached: try later or add Google account",
            )
            .with_wait(Duration::from_secs(3600)),
            "FILE_INFECTED_NOT_OWNER" => PluginError::fatal(
                "File is virus infected. Only file owner can download this file.",
            ),
            "DOWNLOAD_RESTRICTED" => PluginError::fatal("download disabled by file owner"),
            _ => PluginError::fatal(format!("google drive download blocked: {disposition}")),
        });
    }

    Ok(QuickInfo {
        filename: parsed
            .get("fileName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string),
        size: parsed.get("sizeBytes").and_then(value_as_i64),
        download_url: parsed
            .get("downloadUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
    })
}

async fn resolve_download(
    cx: &PluginContext,
    target: &Target,
    link: &mut DownloadLink,
) -> Result<Resolved, PluginError> {
    let quick = fetch_quick(cx, target).await?;
    let base_filename = quick
        .filename
        .clone()
        .or_else(|| link.final_filename.clone().filter(|name| !name.is_empty()))
        .unwrap_or_else(|| target.file_id.clone());
    let (url, filename, size) = if target.document {
        let mut filename = base_filename;
        if !filename.to_ascii_lowercase().ends_with(".zip") {
            filename.push_str(".zip");
        }
        (
            format!("{DOCS_EXPORT_BASE}?id={}&exportFormat=zip", target.file_id),
            filename,
            None,
        )
    } else {
        let Some(url) = quick
            .download_url
            .clone()
            .filter(|value| !value.trim().is_empty())
        else {
            return Err(PluginError::defect(
                "google drive quick check missing downloadUrl",
            ));
        };
        (url, base_filename, quick.size.filter(|size| *size > 0))
    };

    link.name = filename.clone();
    link.final_filename = Some(filename.clone());
    link.size = size;
    link.resumeable = Some(!target.document);
    link.properties
        .insert("directurl".to_string(), Value::String(url.clone()));
    Ok(Resolved {
        url,
        filename,
        size,
    })
}

/// `GoogleDrive` hoster.
pub struct GoogleDrive {
    id: PluginId,
}

impl Default for GoogleDrive {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleDrive {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("drive.google.com"),
        }
    }
}

#[async_trait]
impl HostPlugin for GoogleDrive {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn resumeable(&self, link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        parse_target(&link.url).is_some_and(|target| !target.document)
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let target = parse_target(&link.url)
            .ok_or_else(|| PluginError::defect("google drive: invalid file url"))?;
        resolve_download(cx, &target, link).await?;
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let target = parse_target(&link.url)
            .ok_or_else(|| PluginError::defect("google drive: invalid file url"))?;
        let cached = link.properties.remove("directurl").and_then(|value| {
            value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let (url, filename, size) = match cached {
            Some(url) => {
                let filename = link
                    .final_filename
                    .clone()
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| link.name.clone());
                let size = if target.document { None } else { link.size };
                (url, filename, size)
            }
            None => {
                let resolved = resolve_download(cx, &target, link).await?;
                (resolved.url, resolved.filename, resolved.size)
            }
        };
        link.availability = Availability::Online;
        Ok(DownloadableSpec {
            url,
            headers: Vec::new(),
            filename: Some(filename),
            size,
            resumeable: !target.document,
            max_chunks: if target.document { 1 } else { 6 },
            range_supported: Some(!target.document),
            hash_info: None,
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
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const QUICK_PATTERN: &str = "https://drive.google.com/uc*";

    fn new_harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("drive.google.com"), env)
    }

    fn quick_response(filename: &str, size: i64, download_url: &str) -> FixtureResponse {
        FixtureResponse::ok().text(&format!(
            ")]}}'\n{{\"scanResult\":\"OK\",\"disposition\":\"SCAN_CLEAN\",\"fileName\":\"{filename}\",\"sizeBytes\":{size},\"downloadUrl\":\"{download_url}\"}}"
        ))
    }

    #[test]
    fn manifest_validates_and_is_registered() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("drive.google.com"));
        let registry = crate::registry();
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("drive.google.com"))
            .is_some());
        let url = Url::parse("https://drive.google.com/file/d/ID/view").expect("url");
        let plugin = registry.host_plugin_for(&url).expect("plugin");
        assert_eq!(plugin.id(), &PluginId::hoster("drive.google.com"));

        for raw in [
            "https://drive.google.com/file/d/ID/view",
            "https://docs.google.com/document/d/DOC123/edit",
            "https://drive.google.com/open?id=ABC",
            "https://drive.google.com/uc?id=ABC&export=download",
            "https://drive.google.com/download?id=ABC&confirm=t",
            "https://video.google.com/get_player?docid=ABC",
            "https://drive.google.com/a/example.com/file/d/ABC/view",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(validated.matches_url(&url), "should match {raw}");
        }
        for raw in [
            "https://drive.google.com/drive/folders/ABC",
            "https://drive.google.com/file/",
            "https://example.com/file/d/ABC/view",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(!validated.matches_url(&url), "should reject {raw}");
        }
    }

    #[tokio::test]
    async fn check_link_quick_flow_sets_metadata_and_directurl() {
        let download_url = "https://drive.usercontent.google.com/download?id=FILEID123&export=download&confirm=t&uuid=u1";
        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            QUICK_PATTERN,
            quick_response("sample_text.txt", 93582, download_url),
        );
        let plugin = GoogleDrive::new();
        let mut link = harness.link("https://drive.google.com/file/d/FILEID123/view");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "sample_text.txt");
        assert_eq!(link.final_filename.as_deref(), Some("sample_text.txt"));
        assert_eq!(link.size, Some(93582));
        assert_eq!(
            link.properties.get("directurl").and_then(Value::as_str),
            Some(download_url)
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, Method::Post);
        assert_eq!(
            recorded[0].header("X-Drive-First-Party"),
            Some("DriveViewer")
        );
        assert_eq!(recorded[0].header("Content-Length"), Some("0"));
        assert!(recorded[0]
            .url
            .as_str()
            .contains("id=FILEID123&authuser=0&export=download"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_uses_cached_directurl_once() {
        let download_url = "https://drive.usercontent.google.com/download?id=FILEID123&export=download&confirm=t&uuid=u1";
        let harness = new_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Post,
            QUICK_PATTERN,
            quick_response("sample_text.txt", 93582, download_url),
        );
        let plugin = GoogleDrive::new();
        let mut link = harness.link("https://drive.google.com/file/d/FILEID123/view");
        harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, download_url);
        assert_eq!(spec.filename.as_deref(), Some("sample_text.txt"));
        assert_eq!(spec.size, Some(93582));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 6);
        assert_eq!(spec.range_supported, Some(true));
        harness.assert_all_consumed();
        assert!(!link.properties.contains_key("directurl"));
    }

    #[tokio::test]
    async fn handle_free_fetches_quick_check_without_cache() {
        let download_url = "https://drive.usercontent.google.com/download?id=FILEID123&export=download&confirm=t&uuid=u1";
        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            QUICK_PATTERN,
            quick_response("sample_text.txt", 93582, download_url),
        );
        let plugin = GoogleDrive::new();
        let mut link = harness.link("https://drive.google.com/file/d/FILEID123/view");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, download_url);
        assert_eq!(spec.filename.as_deref(), Some("sample_text.txt"));
        assert_eq!(spec.size, Some(93582));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 6);
        assert_eq!(spec.range_supported, Some(true));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn resourcekey_and_confirm_token_flow() {
        let download_url =
            "https://drive.usercontent.google.com/download?id=FILEID999&resourcekey=rk9&export=download&confirm=t";
        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            QUICK_PATTERN,
            quick_response("file.bin", 100, download_url),
        );
        let plugin = GoogleDrive::new();
        let mut link = harness.link("https://drive.google.com/open?id=FILEID999&resourcekey=rk9");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, download_url);
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0]
            .url
            .as_str()
            .contains("id=FILEID999&resourcekey=rk9&authuser=0&export=download"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn document_link_exports_zip() {
        let harness = new_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Post,
            QUICK_PATTERN,
            FixtureResponse::ok().text(
                r#"{"scanResult":"OK","disposition":"SCAN_CLEAN","fileName":"Notes","sizeBytes":0}"#,
            ),
        );
        let plugin = GoogleDrive::new();
        let mut link = harness.link("https://docs.google.com/document/d/DOC123/edit");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://docs.google.com/feeds/download/documents/export/Export?id=DOC123&exportFormat=zip"
        );
        assert_eq!(spec.filename.as_deref(), Some("Notes.zip"));
        assert_eq!(spec.size, None);
        assert!(!spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(spec.range_supported, Some(false));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn maps_not_found_private_and_quota_errors() {
        let plugin = GoogleDrive::new();

        let not_found = new_harness(PluginEnvironment::LinkCheck);
        not_found.expect(
            Method::Post,
            QUICK_PATTERN,
            FixtureResponse::new(404).text("not found"),
        );
        let mut link = not_found.link("https://drive.google.com/file/d/ID/view");
        let err = not_found
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("404");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        not_found.assert_all_consumed();

        for status in [401, 403] {
            let private = new_harness(PluginEnvironment::LinkCheck);
            private.expect(
                Method::Post,
                QUICK_PATTERN,
                FixtureResponse::new(status).text("forbidden"),
            );
            let mut link = private.link("https://drive.google.com/file/d/ID/view");
            let err = private
                .check_link(&plugin, &mut link, None)
                .await
                .expect_err("auth status");
            assert_eq!(err.kind, PluginErrorKind::AccountRequired);
            private.assert_all_consumed();
        }

        let quota = new_harness(PluginEnvironment::LinkCheck);
        quota.expect(
            Method::Post,
            QUICK_PATTERN,
            FixtureResponse::ok().text(r#"{"scanResult":"ERROR","disposition":"QUOTA_EXCEEDED"}"#),
        );
        let mut link = quota.link("https://drive.google.com/file/d/ID/view");
        let err = quota
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("quota");
        assert_eq!(err.kind, PluginErrorKind::TempUnavailable);
        assert!(err.message.contains("quota"));
        quota.assert_all_consumed();

        let restricted = new_harness(PluginEnvironment::LinkCheck);
        restricted.expect(
            Method::Post,
            QUICK_PATTERN,
            FixtureResponse::ok()
                .text(r#"{"scanResult":"ERROR","disposition":"DOWNLOAD_RESTRICTED"}"#),
        );
        let mut link = restricted.link("https://drive.google.com/file/d/ID/view");
        let err = restricted
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("restricted");
        assert_eq!(err.kind, PluginErrorKind::Fatal);
        restricted.assert_all_consumed();

        let invalid = new_harness(PluginEnvironment::LinkCheck);
        invalid.expect(
            Method::Post,
            QUICK_PATTERN,
            FixtureResponse::ok().text("<html>not json</html>"),
        );
        let mut link = invalid.link("https://drive.google.com/file/d/ID/view");
        let err = invalid
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("invalid body");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        invalid.assert_all_consumed();
    }
}
