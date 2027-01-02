//! `MediafireComFolder` port (`jd/plugins/decrypter/MediafireComFolder.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

use super::{
    adopted_folder_path, body_text, check_cancel, decrypter_error, decrypter_manifest,
    decrypter_profile, fetch, hoster_for, next_link, percent_encode, value_as_i64, value_as_string,
};
use crate::html;

const MEDIAFIRE_FOLDER_PATTERN: &str = r#"https?://(?:(?:www|app)\.)?(?:mediafire\.com|mfi\.re)/.+|https?://download\d+.mediafire(?:cdn)?\.com/[^/]+/([a-z0-9]+)/([^/"']+)"#;

pub fn mediafire_com_folder_manifest() -> PluginManifest {
    decrypter_manifest("decrypter:MediafireComFolder", &[MEDIAFIRE_FOLDER_PATTERN])
}

static FILE_ID_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)/(?:download|file|file_premium|listen|watch|view)/([a-z0-9]+)",
        r"(?i)/download\.php\?([a-z0-9]+)",
        r"(?i)/i\?([a-z0-9]+)",
        r"(?i)https?://[^/]+/\?([a-z0-9]+)",
        r#"(?i)https?://download\d+\.mediafire(?:cdn)?\.com/[^/]+/([a-z0-9]+)/([^/"']+)"#,
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("mediafire file id regex is valid"))
    .collect()
});
static TYPE_DIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://download\d+\.mediafire(?:cdn)?\.com/[^/]+/([a-z0-9]+)/([^/"']+)"#)
        .expect("mediafire direct regex is valid")
});
static MULTI_QUERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"https?://[^/]+/\?([a-z0-9,]+)").expect("mediafire multi query regex is valid")
});
static MULTI_FOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/folder/([a-z0-9,]+)(/shared)?").expect("mediafire multi folder regex is valid")
});
static FOLDER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/folder/([a-z0-9]+)").expect("mediafire folder key regex is valid")
});
static SHAREKEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"sharekey=([a-z0-9]+)").expect("mediafire sharekey regex is valid")
});
static AFI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"afI\s*=\s*"([a-z0-9]+)""#).expect("mediafire afI regex is valid")
});
static DELETE_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}").expect("delete date regex is valid"));

fn is_folder_id(content_id: &str) -> bool {
    content_id.len() == 13 && content_id.chars().all(|ch| ch.is_ascii_alphanumeric())
}

pub(crate) fn get_file_id_from_url(raw_url: &str) -> Option<String> {
    if let Ok(url) = Url::parse(raw_url) {
        if let Some((_, quickkey)) = url
            .query_pairs()
            .find(|(key, _)| key.eq_ignore_ascii_case("quickkey"))
        {
            if !quickkey.is_empty() {
                return Some(quickkey.into_owned());
            }
        }
    }
    for regex in FILE_ID_RES.iter() {
        if let Some(caps) = regex.captures(raw_url) {
            return Some(caps[1].to_string());
        }
    }
    None
}

fn filename_from_url(raw_url: &str, file_id: &str) -> Option<String> {
    let url = Url::parse(raw_url).ok()?;
    let mut segments = url.path_segments()?;
    let segment = loop {
        let segment = segments.next_back()?;
        if !segment.eq_ignore_ascii_case("file") {
            break segment;
        }
    };
    let decoded = html::percent_decode(segment);
    let decoded = decoded.trim();
    if decoded.is_empty() || decoded == file_id {
        None
    } else {
        Some(decoded.to_string())
    }
}

fn create_single_file_link(
    cx: &CrawlContext,
    next_id: &mut u64,
    file_id: &str,
    filename: Option<&str>,
    input: &CryptedLink,
) -> Option<CrawledLink> {
    if file_id.is_empty() {
        return None;
    }
    let mut url = format!("https://www.mediafire.com/file/{file_id}");
    if let Some(filename) = filename.filter(|name| !name.is_empty()) {
        url.push('/');
        url.push_str(&percent_encode(filename));
    }
    let mut link = next_link(cx, next_id, url.clone(), hoster_for(&url));
    link.url_origin = Some(input.url.clone());
    link.properties
        .insert("fileid".to_string(), Value::String(file_id.to_string()));
    Some(link)
}

fn parse_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "yes" | "true" | "1"
    )
}

fn apply_file_info(link: &mut CrawledLink, file: &Map<String, Value>) {
    if let Some(filename) = file
        .get("filename")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = filename.to_string();
    }
    if let Some(size) = file
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size >= 0)
    {
        link.size = Some(size);
    }
    let privacy = file.get("privacy").and_then(Value::as_str);
    if !privacy.is_some_and(|value| value.eq_ignore_ascii_case("public")) {
        link.properties
            .insert("privatefile".to_string(), Value::Bool(true));
    }
    if let Some(password_protected) = file.get("password_protected").and_then(Value::as_str) {
        if parse_boolean(password_protected) {
            link.properties
                .insert("passwordProtected".to_string(), Value::Bool(true));
        }
    }
    let deleted = file
        .get("delete_date")
        .and_then(Value::as_str)
        .is_some_and(|date| DELETE_DATE_RE.is_match(date));
    link.availability = if deleted {
        Availability::Offline
    } else {
        Availability::Online
    };
}

async fn mediafire_api(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    path_and_query: &str,
) -> Result<Map<String, Value>, PluginError> {
    let raw_url = format!("https://www.mediafire.com/api/1.5/{path_and_query}");
    let spec = RequestSpec::get(Url::parse(&raw_url).map_err(|_| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "invalid mediafire api url",
        )
    })?)
    .header("Accept", "*/*")
    .header("X-Requested-With", "XMLHttpRequest");
    let response = fetch(cx, profile, spec).await?;
    let status = response.status;
    let body = body_text(cx, response).await?;
    let parsed: Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(_) => {
            if matches!(status, 404 | 410) {
                return Err(decrypter_error(
                    DecrypterRetryReason::FileNotFound,
                    "mediafire folder not found",
                ));
            }
            if !(200..=299).contains(&status) {
                return Err(decrypter_error(
                    DecrypterRetryReason::Host,
                    format!("mediafire status {status}"),
                ));
            }
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid mediafire api json",
            ));
        }
    };
    let Some(response_obj) = parsed.get("response").and_then(Value::as_object) else {
        return Err(decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "missing mediafire api response",
        ));
    };
    let result = response_obj
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if result.eq_ignore_ascii_case("error") {
        // Legacy crawlFolder wraps every API error into folder offline.
        return Err(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "mediafire folder not found",
        ));
    }
    if !(200..=299).contains(&status) {
        return Err(decrypter_error(
            DecrypterRetryReason::Host,
            format!("mediafire status {status}"),
        ));
    }
    Ok(response_obj.clone())
}

fn require_folder_i64(folder_info: &Map<String, Value>, key: &str) -> Result<i64, PluginError> {
    folder_info.get(key).and_then(value_as_i64).ok_or_else(|| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            format!("missing mediafire folder field {key}"),
        )
    })
}

async fn crawl_folder_with_key(
    folder_key: &str,
    input: &CryptedLink,
    cx: &CrawlContext,
) -> Result<(), PluginError> {
    if !is_folder_id(folder_key) {
        return Err(decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "invalid mediafire folder key",
        ));
    }
    check_cancel(cx)?;
    let mut profile = decrypter_profile(false);
    let info = mediafire_api(
        cx,
        &mut profile,
        &format!("folder/get_info.php?folder_key={folder_key}&response_format=json"),
    )
    .await?;
    let folder_info = info
        .get("folder_info")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "missing mediafire folder info",
            )
        })?;
    let folder_name = folder_info
        .get("name")
        .and_then(value_as_string)
        .ok_or_else(|| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "missing mediafire folder name",
            )
        })?;
    let description = folder_info
        .get("description")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let files_num = require_folder_i64(folder_info, "file_count")?;
    let folders_num = require_folder_i64(folder_info, "folder_count")?;
    if files_num == 0 && folders_num == 0 {
        return Err(decrypter_error(
            DecrypterRetryReason::EmptyFolder,
            "mediafire folder is empty",
        ));
    }
    let sub_folder_path = match adopted_folder_path(input) {
        Some(path) => format!("{path}/{folder_name}"),
        None => folder_name,
    };
    let mut next_id = 1u64;

    if files_num > 0 {
        let mut page = 1usize;
        loop {
            check_cancel(cx)?;
            let content = mediafire_api(
                cx,
                &mut profile,
                &format!(
                    "folder/get_content.php?folder_key={folder_key}&content_type=files&chunk={page}&response_format=json"
                ),
            )
            .await?;
            let folder_content = content
                .get("folder_content")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    decrypter_error(
                        DecrypterRetryReason::PluginDefect,
                        "missing mediafire folder content",
                    )
                })?;
            let files = folder_content
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut page_links = Vec::new();
            for file in &files {
                let Some(file_obj) = file.as_object() else {
                    continue;
                };
                let Some(quickkey) = file_obj.get("quickkey").and_then(value_as_string) else {
                    continue;
                };
                let filename = file_obj
                    .get("filename")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let Some(mut link) = create_single_file_link(
                    cx,
                    &mut next_id,
                    &quickkey,
                    filename.as_deref(),
                    input,
                ) else {
                    continue;
                };
                apply_file_info(&mut link, file_obj);
                link.properties.insert(
                    "destinationFolder".to_string(),
                    Value::String(sub_folder_path.clone()),
                );
                if let Some(description) = &description {
                    link.properties
                        .insert("comment".to_string(), Value::String(description.clone()));
                }
                link.properties.insert(
                    "packageName".to_string(),
                    Value::String(sub_folder_path.clone()),
                );
                page_links.push(link);
            }
            let more = folder_content
                .get("more_chunks")
                .and_then(value_as_string)
                .is_some_and(|value| value.eq_ignore_ascii_case("yes"));
            if !page_links.is_empty() {
                check_cancel(cx)?;
                cx.distribute(page_links);
            }
            if !more || files.is_empty() {
                break;
            }
            page += 1;
        }
    }

    if folders_num > 0 {
        let mut page = 1usize;
        loop {
            check_cancel(cx)?;
            let content = mediafire_api(
                cx,
                &mut profile,
                &format!(
                    "folder/get_content.php?folder_key={folder_key}&content_type=folders&chunk={page}&response_format=json"
                ),
            )
            .await?;
            let folder_content = content
                .get("folder_content")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    decrypter_error(
                        DecrypterRetryReason::PluginDefect,
                        "missing mediafire folder content",
                    )
                })?;
            let folders = folder_content
                .get("folders")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut page_links = Vec::new();
            for folder in &folders {
                let Some(folder_obj) = folder.as_object() else {
                    continue;
                };
                let Some(folderkey) = folder_obj.get("folderkey").and_then(value_as_string) else {
                    continue;
                };
                let url = format!("https://www.mediafire.com/folder/{folderkey}");
                let mut link = next_link(cx, &mut next_id, url.clone(), hoster_for(&url));
                link.url_origin = Some(input.url.clone());
                link.properties.insert(
                    "destinationFolder".to_string(),
                    Value::String(sub_folder_path.clone()),
                );
                page_links.push(link);
            }
            let more = folder_content
                .get("more_chunks")
                .and_then(value_as_string)
                .is_some_and(|value| value.eq_ignore_ascii_case("yes"));
            if !page_links.is_empty() {
                check_cancel(cx)?;
                cx.distribute(page_links);
            }
            if !more || folders.is_empty() {
                break;
            }
            page += 1;
        }
    }
    Ok(())
}

async fn crawl_folder_from_page(input: &CryptedLink, cx: &CrawlContext) -> Result<(), PluginError> {
    let content_url = input.url.trim();
    if let Some(caps) = FOLDER_KEY_RE.captures(content_url) {
        let key = caps[1].to_string();
        return crawl_folder_with_key(&key, input, cx).await;
    }
    check_cancel(cx)?;
    let mut profile = decrypter_profile(false);
    let response = fetch(
        cx,
        &mut profile,
        RequestSpec::get(Url::parse(content_url).map_err(|_| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "invalid mediafire url")
        })?),
    )
    .await?;
    let status = response.status;
    let page = body_text(cx, response).await?;
    match status {
        404 | 410 => {
            return Err(decrypter_error(
                DecrypterRetryReason::FileNotFound,
                "mediafire folder not found",
            ));
        }
        200..=299 => {}
        other => {
            return Err(decrypter_error(
                DecrypterRetryReason::Host,
                format!("mediafire status {other}"),
            ));
        }
    }
    let key = SHAREKEY_RE
        .captures(&page)
        .or_else(|| AFI_RE.captures(&page))
        .map(|caps| caps[1].to_string())
        .ok_or_else(|| {
            decrypter_error(
                DecrypterRetryReason::FileNotFound,
                "mediafire folder offline or unsupported format",
            )
        })?;
    crawl_folder_with_key(&key, input, cx).await
}

/// Crawls Mediafire folder links and normalizes single-file links.
pub struct MediafireComFolder {
    id: PluginId,
}

impl Default for MediafireComFolder {
    fn default() -> Self {
        Self::new()
    }
}

impl MediafireComFolder {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("MediafireComFolder"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for MediafireComFolder {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        let raw = url.as_str();
        if TYPE_DIRECT_RE.is_match(raw) {
            return true;
        }
        if MULTI_QUERY_RE
            .captures(raw)
            .or_else(|| MULTI_FOLDER_RE.captures(raw))
            .is_some_and(|caps| caps[1].contains(','))
        {
            return true;
        }
        if FOLDER_KEY_RE.is_match(raw) {
            return true;
        }
        get_file_id_from_url(raw).is_none()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let content_url = input.url.trim().to_string();
        let file_id = get_file_id_from_url(&content_url);
        let multiple = MULTI_QUERY_RE
            .captures(&content_url)
            .or_else(|| MULTI_FOLDER_RE.captures(&content_url))
            .map(|caps| caps[1].to_string());
        if let Some(multiple) = multiple {
            let ids: Vec<&str> = multiple.split(',').collect();
            if ids.len() == 1 && is_folder_id(ids[0]) {
                return crawl_folder_with_key(ids[0], &input, cx).await;
            }
            let mut next_id = 1u64;
            let mut links = Vec::new();
            for content_id in ids {
                if is_folder_id(content_id) {
                    let url = format!("https://www.mediafire.com/folder/{content_id}");
                    let mut link = next_link(cx, &mut next_id, url.clone(), hoster_for(&url));
                    link.url_origin = Some(input.url.clone());
                    links.push(link);
                } else if let Some(link) =
                    create_single_file_link(cx, &mut next_id, content_id, None, &input)
                {
                    links.push(link);
                }
            }
            check_cancel(cx)?;
            if !links.is_empty() {
                cx.distribute(links);
            }
            return Ok(());
        }
        if let Some(fid) = file_id {
            let filename = filename_from_url(&content_url, &fid);
            let mut next_id = 1u64;
            let Some(mut link) =
                create_single_file_link(cx, &mut next_id, &fid, filename.as_deref(), &input)
            else {
                return Err(decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing mediafire file id",
                ));
            };
            if TYPE_DIRECT_RE.is_match(&content_url) {
                link.properties
                    .insert("directurl".to_string(), Value::String(content_url.clone()));
            }
            check_cancel(cx)?;
            cx.distribute(vec![link]);
            return Ok(());
        }
        crawl_folder_from_page(&input, cx).await
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::json;

    use super::*;

    #[test]
    fn manifest_validates_and_matches_urls() {
        let validated = assert_manifest_valid(&mediafire_com_folder_manifest());
        for raw in [
            "https://www.mediafire.com/file/abc123/name.zip",
            "http://mediafire.com/folder/abcdefghijklm",
            "https://app.mediafire.com/?abc123",
            "https://mfi.re/file/abc123",
            "https://download123.mediafire.com/hash/abc123/name.zip",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        assert!(!validated.matches_url(&Url::parse("https://invalid.invalid/a").expect("url")));
    }

    #[test]
    fn filename_from_url_ignores_trailing_file_segment() {
        assert_eq!(
            filename_from_url(
                "https://www.mediafire.com/file/abc123/name.zip/file",
                "abc123"
            )
            .as_deref(),
            Some("name.zip")
        );
        assert_eq!(
            filename_from_url("https://www.mediafire.com/file/abc123/name.zip", "abc123")
                .as_deref(),
            Some("name.zip")
        );
        assert_eq!(
            filename_from_url("https://www.mediafire.com/file/abc123/file", "abc123"),
            None
        );
        assert_eq!(
            filename_from_url("https://www.mediafire.com/file/abc123", "abc123"),
            None
        );
    }

    #[tokio::test]
    async fn single_file_is_skipped_while_direct_and_multi_still_decrypt() {
        let plugin = MediafireComFolder::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let cx = harness.context();
        for raw in [
            "https://www.mediafire.com/file/abc123/name.zip",
            "https://www.mediafire.com/file/abc123/name.zip/file",
            "https://mfi.re/file/abc123",
            "https://www.mediafire.com/?abc123",
            "https://www.mediafire.com/download.php?abc123",
            "https://www.mediafire.com/?quickkey=abc123",
        ] {
            assert!(
                !plugin.can_handle(&Url::parse(raw).expect("url"), &cx),
                "single file should be skipped: {raw}"
            );
        }
        for raw in [
            "https://www.mediafire.com/folder/abcdefghijklm",
            "https://www.mediafire.com/?a123456789012,b456",
            "https://download123.mediafire.com/hash/abc123/name.zip",
        ] {
            assert!(
                plugin.can_handle(&Url::parse(raw).expect("url"), &cx),
                "should still decrypt: {raw}"
            );
        }

        let direct = CrawlHarness::new(plugin.id().clone());
        let mut cx = direct.context();
        let content_url = "https://download123.mediafire.com/hash/abc123/name.zip";
        plugin
            .decrypt(CryptedLink::new(content_url), &mut cx)
            .await
            .expect("direct");
        let links = direct.links();
        assert_eq!(links[0].name, "name.zip");
        assert_eq!(
            links[0].properties.get("directurl").and_then(Value::as_str),
            Some(content_url)
        );

        let multi = CrawlHarness::new(plugin.id().clone());
        let mut cx = multi.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.mediafire.com/?a123456789012,b456"),
                &mut cx,
            )
            .await
            .expect("multi");
        let links = multi.links();
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0].url,
            "https://www.mediafire.com/folder/a123456789012"
        );
        assert_eq!(links[1].url, "https://www.mediafire.com/file/b456");
        assert_eq!(links[1].name, "b456");
    }

    #[tokio::test]
    async fn folder_api_paginates_files_and_folders() {
        let plugin = MediafireComFolder::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_info.php?folder_key=abcdefghijklm&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_info":{"name":"My Folder","description":"desc","file_count":2,"folder_count":1}}})
                    .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key=abcdefghijklm&content_type=files&chunk=1&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_content":{
                    "more_chunks":"yes",
                    "files":[{"quickkey":"abc123","filename":"one.zip","size":100,"privacy":"public","password_protected":"no","delete_date":""}]
                }}})
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key=abcdefghijklm&content_type=files&chunk=2&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_content":{
                    "more_chunks":"no",
                    "files":[{"quickkey":"def456","filename":"two.zip","size":200,"privacy":"private","password_protected":"yes","delete_date":"2020-01-01T00:00:00Z"}]
                }}})
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key=abcdefghijklm&content_type=folders&chunk=1&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_content":{
                    "more_chunks":"no",
                    "folders":[{"folderkey":"zzzzzzzzzzzzz"}]
                }}})
                .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.mediafire.com/folder/abcdefghijklm"),
                &mut cx,
            )
            .await
            .expect("folder crawl");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 3, "links: {links:?}");
        assert_eq!(links[0].name, "one.zip");
        assert_eq!(links[0].size, Some(100));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("My Folder")
        );
        assert_eq!(
            links[0].properties.get("comment").and_then(Value::as_str),
            Some("desc")
        );
        assert!(!links[0].properties.contains_key("privatefile"));

        assert_eq!(links[1].name, "two.zip");
        assert_eq!(links[1].size, Some(200));
        assert_eq!(links[1].availability, Availability::Offline);
        assert_eq!(
            links[1].properties.get("privatefile"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            links[1].properties.get("passwordProtected"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            links[2].url,
            "https://www.mediafire.com/folder/zzzzzzzzzzzzz"
        );
        assert_eq!(
            links[2]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("My Folder")
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 4);
        assert_eq!(
            recorded[0].header("x-requested-with"),
            Some("XMLHttpRequest")
        );
        assert_eq!(recorded[0].header("accept"), Some("*/*"));
    }

    #[tokio::test]
    async fn folder_maps_empty_and_api_errors_and_old_sharekey_page() {
        let plugin = MediafireComFolder::new();
        let empty = CrawlHarness::new(plugin.id().clone());
        empty.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_info.php?folder_key=emptyfolder13&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_info":{"name":"Empty","description":"","file_count":0,"folder_count":0}}})
                    .to_string(),
            ),
        );
        let mut cx = empty.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://www.mediafire.com/folder/emptyfolder13"),
                &mut cx,
            )
            .await
            .expect_err("empty");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let gone = CrawlHarness::new(plugin.id().clone());
        gone.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_info.php?folder_key=missingkey123&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Error","error":110,"message":"Folder not found"}})
                    .to_string(),
            ),
        );
        let mut cx = gone.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://www.mediafire.com/folder/missingkey123"),
                &mut cx,
            )
            .await
            .expect_err("api error");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let legacy = CrawlHarness::new(plugin.id().clone());
        legacy.expect(
            Method::Get,
            "https://www.mediafire.com/folder",
            FixtureResponse::ok()
                .text(r#"<html><body><script>var afI = "legacyfolder1";</script></body></html>"#),
        );
        legacy.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_info.php?folder_key=legacyfolder1&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_info":{"name":"Legacy","file_count":1,"folder_count":0}}})
                    .to_string(),
            ),
        );
        legacy.expect(
            Method::Get,
            "https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key=legacyfolder1&content_type=files&chunk=1&response_format=json",
            FixtureResponse::ok().text(
                &json!({"response":{"result":"Success","folder_content":{
                    "more_chunks":"no",
                    "files":[{"quickkey":"oldfile1","filename":"old.bin","size":9,"privacy":"public"}]
                }}})
                .to_string(),
            ),
        );
        let mut cx = legacy.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.mediafire.com/folder"),
                &mut cx,
            )
            .await
            .expect("legacy sharekey");
        harness_assert_legacy(&legacy);
    }

    fn harness_assert_legacy(harness: &CrawlHarness) {
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "old.bin");
        assert_eq!(links[0].size, Some(9));
    }
}
