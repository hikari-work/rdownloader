//! `Keep2ShareCcDecrypter` port (`jd/plugins/decrypter/Keep2ShareCcDecrypter.java`).

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use super::{
    adopted_folder_path, body_text, check_cancel, config_string, decrypter_error,
    decrypter_manifest, decrypter_profile, fetch, hoster_for, next_link, percent_encode, url_host,
    value_as_i64, value_as_string,
};

const K2S_PATTERN_K2S: &str = r"https?://(?:[a-z0-9\-]+\.)?(?:k2s\.cc|keep2share\.cc|k2share\.cc|keep2s\.cc|keep2\.cc)((?i)/(?:f|file|preview)/(?:info/)?([a-z0-9_\-]{13,})(/([^/\?]+))?.*|(?i)/folder(?:/info)?/([a-z0-9]{13,}).*)";
const K2S_PATTERN_FILEBOOM: &str = r"https?://(?:[a-z0-9\-]+\.)?(?:fileboom\.me|fboom\.me)((?i)/(?:f|file|preview)/(?:info/)?([a-z0-9_\-]{13,})(/([^/\?]+))?.*|(?i)/folder(?:/info)?/([a-z0-9]{13,}).*)";
const K2S_PATTERN_TEZ: &str = r"https?://(?:[a-z0-9\-]+\.)?(?:tezfiles\.com|publish2\.me)((?i)/(?:f|file|preview)/(?:info/)?([a-z0-9_\-]{13,})(/([^/\?]+))?.*|(?i)/folder(?:/info)?/([a-z0-9]{13,}).*)";

const K2S_INTERNAL_API_BASE: &str = "https://k2s.cc/api/v2";
const K2S_CLIENT_SECRET: &str = "pjc8pyZv7vhscxepFNzmu4P";
const K2S_PAGE_SIZE: usize = 50;
const K2S_MAX_PAGES: usize = 500;

/// Manifest for `Keep2ShareCcDecrypter`.
pub fn keep2share_cc_decrypter_manifest() -> PluginManifest {
    decrypter_manifest(
        "decrypter:Keep2ShareCcDecrypter",
        &[K2S_PATTERN_K2S, K2S_PATTERN_FILEBOOM, K2S_PATTERN_TEZ],
    )
}

static FILE_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:f|file|preview)/(?:info/)?([a-z0-9_\-]{13,})(/([^/\?]+))?.*")
        .expect("k2s file url regex is valid")
});
static FOLDER_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/folder(?:/info)?/([a-z0-9]{13,}).*").expect("k2s folder url regex is valid")
});

fn fix_content_id(content_id: &str) -> String {
    if content_id.len() == 13 && !content_id.contains('-') && !content_id.contains('_') {
        content_id.to_ascii_lowercase()
    } else {
        content_id.to_string()
    }
}

fn is_special_file_id(content_id: &str) -> bool {
    content_id.contains('-') || content_id.contains('_')
}

fn referer_from_url(raw_url: &str) -> Option<String> {
    let url = Url::parse(raw_url).ok()?;
    url.query_pairs()
        .find(|(key, _)| key == "site")
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

fn generate_folder_url(
    host: &str,
    folder_id: &str,
    name: Option<&str>,
    referer: Option<&str>,
) -> String {
    let mut url = format!("https://{host}/folder/{folder_id}");
    if let Some(name) = name {
        url.push('/');
        url.push_str(&percent_encode(name));
    }
    if let Some(referer) = referer {
        url.push_str("?site=");
        url.push_str(&percent_encode(referer));
    }
    url
}

fn generate_file_url(
    host: &str,
    file_id: &str,
    name: Option<&str>,
    referer: Option<&str>,
) -> String {
    let mut url = format!("https://{host}/file/{file_id}");
    if let Some(name) = name {
        url.push('/');
        url.push_str(&percent_encode(name));
    }
    if let Some(referer) = referer {
        url.push_str("?site=");
        url.push_str(&percent_encode(referer));
    }
    url
}

fn k2s_status_error(status: u16) -> Option<PluginError> {
    match status {
        200..=299 => None,
        400 => Some(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "Invalid fileID",
        )),
        403 => Some(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "private file which only the owner can download",
        )),
        404 | 410 => Some(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "k2s item not found",
        )),
        401 => Some(decrypter_error(
            DecrypterRetryReason::NoAccount,
            "k2s account required",
        )),
        429 => Some(decrypter_error(
            DecrypterRetryReason::HostRateLimit,
            "k2s rate limit",
        )),
        other => Some(decrypter_error(
            DecrypterRetryReason::Host,
            format!("k2s status {other}"),
        )),
    }
}

async fn k2s_post_json(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    url: &str,
    body: &Value,
) -> Result<(u16, Option<Value>), PluginError> {
    let parsed = Url::parse(url)
        .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "invalid k2s api url"))?;
    let spec = RequestSpec::post(parsed)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(body.to_string());
    let response = fetch(cx, profile, spec).await?;
    let status = response.status;
    let text = body_text(cx, response).await?;
    Ok((status, serde_json::from_str(&text).ok()))
}

fn parse_k2s_file_info(link: &mut CrawledLink, item: &Map<String, Value>, source_file_id: &str) {
    let id = item.get("id").and_then(value_as_string);
    if let Some(id) = &id {
        if is_special_file_id(source_file_id) && id != source_file_id {
            link.properties
                .insert("fileID".to_string(), Value::String(id.clone()));
        }
    }
    let is_available = item.get("is_available").and_then(Value::as_bool) != Some(false);
    let is_deleted = item.get("isDeleted").and_then(Value::as_bool) == Some(true);
    link.availability = if !is_available || is_deleted {
        Availability::Offline
    } else {
        Availability::Online
    };
    if let Some(name) = item
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = name.to_string();
    }
    if let Some(size) = item
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size >= 0)
    {
        link.size = Some(size);
    }
    if let Some(access) = item
        .get("access")
        .and_then(Value::as_str)
        .filter(|access| !access.is_empty())
    {
        link.properties
            .insert("access".to_string(), Value::String(access.to_string()));
    }
    let video_info = item
        .get("extended_info")
        .and_then(|extended| extended.get("video_info"))
        .or_else(|| item.get("video_info"))
        .and_then(Value::as_object);
    if let Some(video) = video_info {
        for key in ["duration", "width", "height", "format"] {
            if let Some(value) = video.get(key).cloned() {
                link.properties.insert(format!("video_{key}"), value);
            }
        }
    }
}

async fn list_v1_files(content_id: &str, cx: &CrawlContext) -> Result<Vec<Value>, PluginError> {
    let token_url = Url::parse("https://api.k2s.cc/v1/auth/token")
        .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "invalid k2s api url"))?;
    let token_body = json!({
        "client_id": "k2s_web_app",
        "client_secret": K2S_CLIENT_SECRET,
        "grant_type": "client_credentials",
    });
    let token_spec = RequestSpec::post(token_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(token_body.to_string());
    let mut profile = decrypter_profile(true);
    let response = fetch(cx, &mut profile, token_spec).await?;
    let status = response.status;
    let _ = body_text(cx, response).await?;
    if status == 401 {
        return Err(decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "k2s v1 api authentication failed",
        ));
    }
    if !(200..=299).contains(&status) {
        return Err(decrypter_error(
            DecrypterRetryReason::Host,
            format!("k2s token status {status}"),
        ));
    }
    let mut items_out: Vec<Value> = Vec::new();
    let mut offset = 0usize;
    let mut total: Option<i64> = None;
    let mut pages = 0usize;
    loop {
        check_cancel(cx)?;
        pages += 1;
        if pages > K2S_MAX_PAGES {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "k2s v1 pagination limit reached",
            ));
        }
        let url = format!(
            "https://api.k2s.cc/v1/files?limit={K2S_PAGE_SIZE}&offset={offset}&sort=name&folderId={content_id}&withFolders=true"
        );
        let spec = RequestSpec::get(Url::parse(&url).map_err(|_| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "invalid k2s api url")
        })?)
        .header("Accept", "application/json");
        let response = fetch(cx, &mut profile, spec).await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        if status == 401 {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "k2s v1 api authentication failed",
            ));
        }
        if let Some(error) = k2s_status_error(status) {
            return Err(error);
        }
        let parsed: Value = serde_json::from_str(&body).map_err(|_| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid k2s v1 files json",
            )
        })?;
        let Some(root) = parsed.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid k2s v1 files json",
            ));
        };
        if total.is_none() {
            total = root.get("total").and_then(value_as_i64);
        }
        let Some(items) = root.get("items").and_then(Value::as_array) else {
            break;
        };
        if items.is_empty() {
            break;
        }
        let batch = items.len();
        for item in items {
            let Some(mut item) = item.as_object().cloned() else {
                continue;
            };
            if !item.contains_key("is_available") {
                let deleted = item.get("isDeleted").and_then(Value::as_bool) == Some(true);
                item.insert("is_available".to_string(), Value::Bool(!deleted));
            }
            if item.get("type").and_then(Value::as_str) == Some("folder") {
                item.insert("is_folder".to_string(), Value::Bool(true));
            }
            items_out.push(Value::Object(item));
        }
        if total.is_some_and(|total| items_out.len() >= total as usize) {
            break;
        }
        offset += batch;
    }
    Ok(items_out)
}

/// Crawls K2S/Fileboom/Tezfiles folder and file URLs.
pub struct Keep2ShareCcDecrypter {
    id: PluginId,
}

impl Default for Keep2ShareCcDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl Keep2ShareCcDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("Keep2ShareCcDecrypter"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for Keep2ShareCcDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let raw_url = input.url.trim().to_string();
        let (content_id_raw, looks_like_single_file) =
            if let Some(caps) = FOLDER_URL_RE.captures(&raw_url) {
                (caps[1].to_string(), false)
            } else if let Some(caps) = FILE_URL_RE.captures(&raw_url) {
                (caps[1].to_string(), true)
            } else {
                return Err(decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing k2s content id",
                ));
            };
        let content_id = fix_content_id(&content_id_raw);
        let host = {
            let host = url_host(&raw_url);
            if host.is_empty() {
                "k2s.cc".to_string()
            } else {
                host
            }
        };
        let mode =
            config_string(cx, &["file_link_add_mode", "FileLinkAddMode"]).unwrap_or_default();
        let crawl_single_via_api =
            mode.eq_ignore_ascii_case("CRAWLER_PLUGIN_VIA_API_GETFILESTATUS");
        if looks_like_single_file && !crawl_single_via_api {
            let target = raw_url.replacen(&content_id_raw, &content_id, 1);
            let mut next_id = 1u64;
            let mut link = next_link(cx, &mut next_id, target.clone(), hoster_for(&target));
            link.url_origin = Some(input.url.clone());
            check_cancel(cx)?;
            cx.distribute(vec![link]);
            return Ok(());
        }

        let referer = referer_from_url(&raw_url);
        let mut profile = decrypter_profile(true);
        let mut next_id = 1u64;

        if looks_like_single_file {
            let body = json!({"ids": [content_id]});
            let (status, parsed) = k2s_post_json(
                cx,
                &mut profile,
                &format!("https://{host}/api/v2/getfilesinfo"),
                &body,
            )
            .await?;
            if let Some(error) = k2s_status_error(status) {
                return Err(error);
            }
            let parsed = parsed.ok_or_else(|| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "invalid k2s json")
            })?;
            let status_field = parsed.get("status").and_then(Value::as_str).unwrap_or("");
            if !status_field.eq_ignore_ascii_case("success") {
                return Err(decrypter_error(
                    DecrypterRetryReason::FileNotFound,
                    "k2s file not found",
                ));
            }
            let items = parsed
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut links = Vec::new();
            let mut jump_to_folder = false;
            for item in &items {
                let Some(item_obj) = item.as_object() else {
                    continue;
                };
                let Some(name) = item_obj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(is_folder) = item_obj.get("is_folder").and_then(Value::as_bool) else {
                    continue;
                };
                if is_folder {
                    jump_to_folder = true;
                    break;
                }
                let id = item_obj
                    .get("id")
                    .and_then(value_as_string)
                    .unwrap_or_else(|| content_id.clone());
                let url = generate_file_url(&host, &id, Some(name), referer.as_deref());
                let mut link = next_link(cx, &mut next_id, url, hoster_for(&host));
                link.url_origin = Some(input.url.clone());
                parse_k2s_file_info(&mut link, item_obj, &content_id_raw);
                if link.name.is_empty() {
                    link.name = id;
                }
                links.push(link);
            }
            if !jump_to_folder {
                check_cancel(cx)?;
                if !links.is_empty() {
                    cx.distribute(links);
                }
                return Ok(());
            }
        }

        let mut dupes: HashSet<String> = HashSet::new();
        let mut total_links = 0usize;
        let mut fp_path: Option<String> = adopted_folder_path(&input);
        let mut this_folder_title: Option<String> = None;
        let mut source_file_id: Option<String> = None;
        let mut is_single_file = false;
        let mut offset = 0usize;
        let mut page = 1usize;
        loop {
            check_cancel(cx)?;
            if page > K2S_MAX_PAGES {
                return Err(decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "k2s getfilestatus pagination limit reached",
                ));
            }
            let body = json!({"id": content_id, "limit": K2S_PAGE_SIZE, "offset": offset});
            let (status, parsed) = k2s_post_json(
                cx,
                &mut profile,
                &format!("{K2S_INTERNAL_API_BASE}/getfilestatus"),
                &body,
            )
            .await?;
            if let Some(error) = k2s_status_error(status) {
                return Err(error);
            }
            let response = parsed.ok_or_else(|| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "invalid k2s json")
            })?;
            let Some(response) = response.as_object() else {
                return Err(decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "invalid k2s json",
                ));
            };
            let mut items = response.get("files").and_then(Value::as_array).cloned();
            let items_empty = items.as_ref().is_none_or(Vec::is_empty);
            if items_empty
                && response.get("is_available").and_then(Value::as_bool) == Some(true)
                && response.get("is_folder").and_then(Value::as_bool) == Some(true)
            {
                items = Some(list_v1_files(&content_id, cx).await?);
            }
            if items.is_none()
                && response.get("is_available").is_some()
                && !response.contains_key("id")
            {
                is_single_file = true;
                source_file_id = Some(content_id.clone());
                items = Some(vec![Value::Object(response.clone())]);
            } else if this_folder_title.is_none() {
                let title = response
                    .get("name")
                    .and_then(value_as_string)
                    .ok_or_else(|| {
                        decrypter_error(
                            DecrypterRetryReason::PluginDefect,
                            "missing k2s folder name",
                        )
                    })?;
                this_folder_title = Some(title.clone());
                fp_path = Some(match fp_path {
                    Some(path) => format!("{path}/{title}"),
                    None => title,
                });
            }
            let items = items.unwrap_or_default();
            if items.is_empty() {
                if total_links == 0 {
                    let custom = match &this_folder_title {
                        Some(title) => format!("{content_id}_{title}"),
                        None => content_id.clone(),
                    };
                    return Err(decrypter_error(
                        DecrypterRetryReason::EmptyFolder,
                        format!("k2s folder empty: {custom}"),
                    ));
                }
                break;
            }
            let mut page_links = Vec::new();
            let mut new_items = 0usize;
            for item in &items {
                let Some(item_obj) = item.as_object() else {
                    continue;
                };
                let id = if is_single_file {
                    content_id.clone()
                } else {
                    let Some(id) = item_obj.get("id").and_then(value_as_string) else {
                        continue;
                    };
                    id
                };
                if !dupes.insert(id.clone()) {
                    continue;
                }
                new_items += 1;
                let name = item_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .map(str::to_string);
                let item_is_folder = item_obj.get("is_folder").and_then(Value::as_bool)
                    == Some(true)
                    || item_obj.get("type").and_then(Value::as_str) == Some("folder");
                let mut link = if item_is_folder {
                    let url = generate_folder_url(&host, &id, name.as_deref(), referer.as_deref());
                    next_link(cx, &mut next_id, url, hoster_for(&host))
                } else {
                    let url = generate_file_url(&host, &id, name.as_deref(), referer.as_deref());
                    let mut link = next_link(cx, &mut next_id, url, hoster_for(&host));
                    parse_k2s_file_info(
                        &mut link,
                        item_obj,
                        source_file_id.as_deref().unwrap_or(&content_id_raw),
                    );
                    if link.name.is_empty() {
                        link.name = id.clone();
                    }
                    link
                };
                link.url_origin = Some(input.url.clone());
                if let Some(path) = &fp_path {
                    link.properties
                        .insert("destinationFolder".to_string(), Value::String(path.clone()));
                    if !item_is_folder {
                        link.properties
                            .insert("packageName".to_string(), Value::String(path.clone()));
                    }
                }
                page_links.push(link);
            }
            total_links += page_links.len();
            if !page_links.is_empty() {
                check_cancel(cx)?;
                cx.distribute(page_links);
            }
            if is_single_file || new_items == 0 || new_items < K2S_PAGE_SIZE {
                break;
            }
            offset += K2S_PAGE_SIZE;
            page += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::{MemoryPluginConfigStore, PluginConfigStore, PluginErrorKind};

    use super::*;

    fn k2s_store(mode: Option<&str>) -> Arc<MemoryPluginConfigStore> {
        let store = Arc::new(MemoryPluginConfigStore::new());
        if let Some(mode) = mode {
            store
                .set("file_link_add_mode", Value::String(mode.to_string()))
                .expect("config set");
        }
        store
    }

    #[test]
    fn manifest_validates_and_matches_domains() {
        let validated = assert_manifest_valid(&keep2share_cc_decrypter_manifest());
        for raw in [
            "https://k2s.cc/f/aaaaaaaaaaaaa",
            "https://www.keep2share.cc/file/aaaaaaaaaaaaa/name.zip",
            "https://k2share.cc/folder/aaaaaaaaaaaaa",
            "https://fboom.me/f/aaaaaaaaaaaaa",
            "https://tezfiles.com/folder/aaaaaaaaaaaaa",
            "https://publish2.me/f/aaaaaaaaaaaaa",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        assert!(!validated.matches_url(&Url::parse("https://invalid.invalid/f/x").expect("url")));
    }

    #[tokio::test]
    async fn single_file_passthrough_fixes_content_id() {
        let plugin = Keep2ShareCcDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone()).config(k2s_store(None));
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/file/ABCDEFGHIJKLM?site=example.com"),
                &mut cx,
            )
            .await
            .expect("passthrough");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://k2s.cc/file/abcdefghijklm?site=example.com"
        );
        assert_eq!(links[0].plugin_id, PluginId::hoster("k2s.cc"));
    }

    #[tokio::test]
    async fn single_file_api_mode_lists_file() {
        let plugin = Keep2ShareCcDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone())
            .config(k2s_store(Some("CRAWLER_PLUGIN_VIA_API_GETFILESTATUS")));
        harness.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilesinfo",
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "files": [{
                        "id": "fileid1234567",
                        "name": "doc.pdf",
                        "is_folder": false,
                        "size": 999,
                        "is_available": true,
                        "access": "public"
                    }]
                })
                .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/f/fileid1234567?site=ref.test"),
                &mut cx,
            )
            .await
            .expect("api single");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://k2s.cc/file/fileid1234567/doc.pdf?site=ref.test"
        );
        assert_eq!(links[0].name, "doc.pdf");
        assert_eq!(links[0].size, Some(999));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0].properties.get("access").and_then(Value::as_str),
            Some("public")
        );
        let recorded = harness.recorded();
        let body =
            String::from_utf8(recorded[0].body.clone().expect("body").to_vec()).expect("utf8");
        assert_eq!(body, r#"{"ids":["fileid1234567"]}"#);
        assert_eq!(recorded[0].header("content-type"), Some("application/json"));
    }

    #[tokio::test]
    async fn folder_paginates_at_fifty_items() {
        let plugin = Keep2ShareCcDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone()).config(k2s_store(None));
        let page1_items: Vec<Value> = (0..50)
            .map(|index| {
                json!({
                    "id": format!("fileid{index:07}"),
                    "name": format!("file{index:02}.bin"),
                    "is_folder": false,
                    "size": 100 + index,
                    "is_available": true,
                })
            })
            .collect();
        let page1 = json!({
            "name": "Root",
            "files": page1_items,
            "is_available": true,
            "is_folder": true
        });
        let page2 = json!({
            "name": "Root",
            "files": [{
                "id": "fileid9999999",
                "name": "last.txt",
                "is_folder": false,
                "size": 123,
                "is_available": true
            }],
            "is_available": true,
            "is_folder": true
        });
        harness.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilestatus",
            FixtureResponse::ok().text(&page1.to_string()),
        );
        harness.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilestatus",
            FixtureResponse::ok().text(&page2.to_string()),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/folder/folderid12345?site=ref.test"),
                &mut cx,
            )
            .await
            .expect("folder crawl");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 51);
        assert_eq!(links[0].name, "file00.bin");
        assert_eq!(
            links[0].url,
            "https://k2s.cc/file/fileid0000000/file00.bin?site=ref.test"
        );
        assert_eq!(
            links[0]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("Root")
        );
        assert_eq!(
            links[0]
                .properties
                .get("packageName")
                .and_then(Value::as_str),
            Some("Root")
        );
        assert_eq!(links[50].name, "last.txt");
        assert_eq!(links[50].size, Some(123));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        let first_body =
            String::from_utf8(recorded[0].body.clone().expect("body").to_vec()).expect("utf8");
        assert!(first_body.contains("\"offset\":0"), "body: {first_body}");
        let second_body =
            String::from_utf8(recorded[1].body.clone().expect("body").to_vec()).expect("utf8");
        assert!(second_body.contains("\"offset\":50"), "body: {second_body}");
    }

    #[tokio::test]
    async fn folder_maps_empty_and_http_errors_and_v1_fallback() {
        let plugin = Keep2ShareCcDecrypter::new();

        let empty = CrawlHarness::new(plugin.id().clone()).config(k2s_store(None));
        empty.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilestatus",
            FixtureResponse::ok().text(
                &json!({"name":"Empty","files":[],"is_available":false,"is_folder":true})
                    .to_string(),
            ),
        );
        let mut cx = empty.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/folder/emptyfolder12"),
                &mut cx,
            )
            .await
            .expect_err("empty");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let forbidden = CrawlHarness::new(plugin.id().clone()).config(k2s_store(None));
        forbidden.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilestatus",
            FixtureResponse::new(403).text(r#"{"status":"error","code":403}"#),
        );
        let mut cx = forbidden.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/folder/privateid1234"),
                &mut cx,
            )
            .await
            .expect_err("403");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        // Empty getfilestatus but is_available/is_folder true triggers the v1 API fallback.
        let fallback = CrawlHarness::new(plugin.id().clone()).config(k2s_store(None));
        fallback.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilestatus",
            FixtureResponse::ok().text(
                &json!({"name":"Root","files":[],"is_available":true,"is_folder":true}).to_string(),
            ),
        );
        fallback.expect(
            Method::Post,
            "https://api.k2s.cc/v1/auth/token",
            FixtureResponse::ok().text(r#"{"access_token":"tok"}"#),
        );
        fallback.expect(
            Method::Get,
            "https://api.k2s.cc/v1/files?limit=50&offset=0&sort=name&folderId=fallback12345&withFolders=true",
            FixtureResponse::ok().text(
                &json!({"total": 1, "items": [{"id": "v1file123456", "name": "v1.txt", "size": 77, "type": "file", "isDeleted": false}]})
                    .to_string(),
            ),
        );
        let mut cx = fallback.context();
        plugin
            .decrypt(
                CryptedLink::new("https://k2s.cc/folder/fallback12345"),
                &mut cx,
            )
            .await
            .expect("v1 fallback");
        fallback.assert_all_consumed();
        let links = fallback.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "v1.txt");
        assert_eq!(links[0].size, Some(77));
        assert_eq!(links[0].availability, Availability::Online);
        let recorded = fallback.recorded();
        let token_body =
            String::from_utf8(recorded[1].body.clone().expect("body").to_vec()).expect("utf8");
        assert!(token_body.contains(r#""client_id":"k2s_web_app""#));
        assert!(token_body.contains(r#""grant_type":"client_credentials""#));
    }

    #[tokio::test]
    async fn single_file_api_error_status_maps_to_not_found() {
        let plugin = Keep2ShareCcDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone())
            .config(k2s_store(Some("CRAWLER_PLUGIN_VIA_API_GETFILESTATUS")));
        harness.expect(
            Method::Post,
            "https://k2s.cc/api/v2/getfilesinfo",
            FixtureResponse::ok().text(r#"{"status":"error","code":404}"#),
        );
        let mut cx = harness.context();
        let error = plugin
            .decrypt(CryptedLink::new("https://k2s.cc/f/missingid1234"), &mut cx)
            .await
            .expect_err("missing");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));
    }
}
