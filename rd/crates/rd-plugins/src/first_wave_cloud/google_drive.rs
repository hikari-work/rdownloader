//! `GoogleDriveCrawler` and `GoogleDriveDirectoryIndexCrawler` ports
//! (`jd/plugins/decrypter/GoogleDriveCrawler.java`,
//! `GoogleDriveDirectoryIndexCrawler.java`).

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use super::{
    adopted_folder_path, body_text, check_cancel, config_string, decrypter_error,
    decrypter_manifest, decrypter_profile, fetch, hoster_for, java_split_trimmed, next_link,
    percent_encode, url_host, value_as_i64, value_as_string,
};
use crate::html;

const GDRIVE_CRAWLER_PATTERN: &str = r"https?://(?:drive\.google\.com|docs\.google\.com|drive\.usercontent\.google\.com)(/open\?id=([a-zA-Z0-9\-_]+)|folder/d/([a-zA-Z0-9\-_]+)|/(?:embedded)?folderview\?.+|/.*/folders/([a-zA-Z0-9\-_]+)(/([a-zA-Z0-9\-_]+))?.*)";
const GDI_WORKERS_PATTERN: &str =
    r"https?://[\w\d:#@%/;$()~_?\+-=\\.&\\]*(?:workers\.dev|workers\.cloudflare\.com)/.+";
const GDI_WEB_DL_PATTERN: &str =
    r"https?://[\w\d:#@%/;$()~_?\+-=\\.&\\]*(?:cdn\.web\-dl\.eu\.org)/.+";

const GDRIVE_API_FIELDS: &str = "kind,mimeType,id,name,size,description,md5Checksum,sha256Checksum,exportLinks,capabilities(canDownload),resourceKey,modifiedTime,shortcutDetails(targetId,targetMimeType),owners(displayName)";
const GDRIVE_WEBSITE_FIELDS: &str = "kind,mimeType,id,title,fileSize,description,md5Checksum,sha256Checksum,exportLinks,capabilities(canDownload),resourceKey,modifiedDate,shortcutDetails(targetId,targetMimeType),ownerNames";

/// Manifest for `GoogleDriveCrawler`.
pub fn google_drive_crawler_manifest() -> PluginManifest {
    decrypter_manifest("decrypter:GoogleDriveCrawler", &[GDRIVE_CRAWLER_PATTERN])
}

/// Manifest for `GoogleDriveDirectoryIndexCrawler`.
pub fn google_drive_directory_index_manifest() -> PluginManifest {
    decrypter_manifest(
        "decrypter:GoogleDriveDirectoryIndexCrawler",
        &[GDI_WORKERS_PATTERN, GDI_WEB_DL_PATTERN],
    )
}

// ---------------------------------------------------------------------------
// GoogleDriveCrawler shared URL/crypto helpers
// ---------------------------------------------------------------------------

static FOLDER_NORMAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/folder/d/([a-zA-Z0-9\-_]+)").expect("folder normal regex is valid")
});
static FOLDER_VIEW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:embedded)?folderview\?.+").expect("folder view regex is valid")
});
static FOLDER_CURRENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/.*/folders/([a-zA-Z0-9\-_]+)(/([a-zA-Z0-9\-_]+))?.*")
        .expect("folder current regex is valid")
});
static OPEN_REDIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/open\?id=([a-zA-Z0-9\-_]+)").expect("open redirect regex is valid")
});
static ID_QUERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\?|&)id=([^&=]+)").expect("id query regex is valid"));
static HOSTER_FILE_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^https?://(?:drive\.google\.com|docs\.google\.com|drive\.usercontent\.google\.com)/(?:(?:leaf|open)\?(?:[^<>/?]+)?id=[A-Za-z0-9\-_]+|(?:u/\d+/)?uc(?:\?|.*?&)id=[A-Za-z0-9\-_]+|download\?id=[A-Za-z0-9\-_]+|(?:a/[a-zA-Z0-9.]+/)?(?:file|document)/d/[A-Za-z0-9\-_]+)")
        .expect("hoster file url regex is valid")
});
static WEBSITE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Legacy backreference \1 is rewritten as a captured second string checked in code.
    Regex::new(r#""([A-Za-z0-9\-_]{6})([A-Za-z0-9\-_]+)"\s*,\s*"([A-Za-z0-9\-_]+)"\s*,\s*null"#)
        .expect("website key regex is valid")
});
static TEAM_DRIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#",null,\d{10,},\d+,"([A-Za-z0-9_\-]{10,30})",null,null"#)
        .expect("team drive regex is valid")
});
static DRIVE_IVD_OLD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\['_DRIVE_ivd'\]\s*=\s*'\[(.*?)';")
        .expect("drive ivd old regex is valid")
});
static DRIVE_IVD_NEW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)window\['_DRIVE_ivd'\]\s*=\s*'(.*?)';").expect("drive ivd new regex is valid")
});
static TITLE_JSON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""title":"([^"]+)","urlPrefix""#).expect("title json regex is valid")
});
static TITLE_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title>([^<]+)</title>").expect("title tag regex is valid"));

fn find_folder_id(raw_url: &str) -> Option<String> {
    if let Some(caps) = FOLDER_NORMAL_RE.captures(raw_url) {
        return Some(caps[1].to_string());
    }
    if let Some(caps) = FOLDER_CURRENT_RE.captures(raw_url) {
        if let Some(second) = caps.get(3) {
            return Some(second.as_str().to_string());
        }
        return Some(caps[1].to_string());
    }
    ID_QUERY_RE
        .captures(raw_url)
        .map(|caps| caps[1].to_string())
}

fn find_resource_key(raw_url: &str) -> Option<String> {
    let url = Url::parse(raw_url).ok()?;
    url.query_pairs()
        .find(|(key, _)| key == "resourcekey")
        .map(|(_, value)| value.into_owned())
}

fn is_open_redirect_url(raw_url: &str) -> bool {
    OPEN_REDIRECT_RE.is_match(raw_url)
}

fn is_folder_crawl_url(raw_url: &str) -> bool {
    FOLDER_NORMAL_RE.is_match(raw_url)
        || FOLDER_VIEW_RE.is_match(raw_url)
        || FOLDER_CURRENT_RE.is_match(raw_url)
}

fn is_hoster_file_url(raw_url: &str) -> bool {
    HOSTER_FILE_URL_RE.is_match(raw_url)
}

fn generate_file_url(file_id: &str, resource_key: Option<&str>) -> String {
    let mut url = format!("https://drive.google.com/file/d/{file_id}");
    if let Some(key) = resource_key {
        url.push_str("?resourcekey=");
        url.push_str(key);
    }
    url
}

fn generate_folder_url(folder_id: &str, resource_key: Option<&str>) -> String {
    let mut url = format!("https://drive.google.com/drive/folders/{folder_id}");
    if let Some(key) = resource_key {
        url.push_str("?resourcekey=");
        url.push_str(key);
    }
    url
}

fn current_folder_title(page: &str) -> Option<String> {
    let raw = TITLE_JSON_RE
        .captures(page)
        .map(|caps| caps[1].to_string())
        .or_else(|| TITLE_TAG_RE.captures(page).map(|caps| caps[1].to_string()))?;
    let decoded = html::html_unescape(&raw);
    let mut title = decoded.trim().to_string();
    for suffix in [" - Google Drive", " – Google Drive", " – Google\u{a0}Drive"] {
        if let Some(stripped) = title.strip_suffix(suffix) {
            title = stripped.trim().to_string();
            break;
        }
    }
    (!title.is_empty()).then_some(title)
}

fn extract_drive_page_data(page: &str) -> Option<String> {
    if let Some(caps) = DRIVE_IVD_OLD_RE.captures(page) {
        return Some(caps[1].to_string());
    }
    DRIVE_IVD_NEW_RE
        .captures(page)
        .map(|caps| caps[1].to_string())
}

fn extract_website_key(page: &str) -> Option<String> {
    for caps in WEBSITE_KEY_RE.captures_iter(page) {
        let prefix = &caps[1];
        let suffix = &caps[2];
        let repeated = &caps[3];
        if repeated.starts_with(prefix) {
            return Some(format!("{prefix}{suffix}"));
        }
    }
    None
}

fn extract_team_drive_id(page: &str) -> Option<String> {
    let data = extract_drive_page_data(page)?;
    TEAM_DRIVE_RE
        .captures(&data)
        .map(|caps| caps[1].to_string())
}

struct DriveItemContext<'a> {
    website: bool,
    subfolder_base: Option<&'a str>,
    current_title: Option<&'a str>,
    origin: &'a str,
}

fn parse_items_page(
    cx: &CrawlContext,
    next_id: &mut u64,
    items: &[Value],
    context: &DriveItemContext<'_>,
    dupes: &mut HashSet<String>,
) -> Result<Vec<CrawledLink>, PluginError> {
    let website = context.website;
    let subfolder_base = context.subfolder_base;
    let current_title = context.current_title;
    let origin = context.origin;
    let base_path: Option<String> = subfolder_base
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            current_title
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        });
    let root_dir = base_path
        .as_deref()
        .and_then(|path| path.split('/').find(|segment| !segment.is_empty()))
        .map(str::to_string);
    let mut links = Vec::new();
    for item in items {
        let Some(resource) = item.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid drive item",
            ));
        };
        let kind = resource
            .get("kind")
            .and_then(value_as_string)
            .ok_or_else(|| {
                decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing drive item kind",
                )
            })?;
        let title_field = if website { "title" } else { "name" };
        let title = resource
            .get(title_field)
            .and_then(value_as_string)
            .ok_or_else(|| {
                decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "missing drive item title",
                )
            })?;
        let mut mime_type = resource
            .get("mimeType")
            .and_then(value_as_string)
            .unwrap_or_default();
        let shortcut = resource.get("shortcutDetails").and_then(Value::as_object);
        let id = if let Some(shortcut) = shortcut {
            let target_id = shortcut
                .get("targetId")
                .and_then(value_as_string)
                .ok_or_else(|| {
                    decrypter_error(
                        DecrypterRetryReason::PluginDefect,
                        "missing drive shortcut target",
                    )
                })?;
            if let Some(target_mime) = shortcut.get("targetMimeType").and_then(value_as_string) {
                mime_type = target_mime;
            }
            target_id
        } else {
            resource
                .get("id")
                .and_then(value_as_string)
                .ok_or_else(|| {
                    decrypter_error(DecrypterRetryReason::PluginDefect, "missing drive item id")
                })?
        };
        if !dupes.insert(id.clone()) {
            continue;
        }
        let resource_key = resource
            .get("resourceKey")
            .and_then(value_as_string)
            .filter(|key| !key.is_empty());
        let is_folder = mime_type.eq_ignore_ascii_case("application/vnd.google-apps.folder");
        let link = if kind.eq_ignore_ascii_case("drive#file") && !is_folder {
            let url = generate_file_url(&id, resource_key.as_deref());
            let mut link = next_link(cx, next_id, url.clone(), hoster_for(&url));
            link.name = title;
            let size_field = if website { "fileSize" } else { "size" };
            if let Some(size) = resource
                .get(size_field)
                .and_then(value_as_i64)
                .filter(|size| *size >= 0)
            {
                link.size = Some(size);
            }
            link.availability = Availability::Online;
            link.url_origin = Some(origin.to_string());
            if let Some(description) = resource
                .get("description")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                link.properties.insert(
                    "comment".to_string(),
                    Value::String(description.to_string()),
                );
            }
            if let Some(base) = &base_path {
                link.properties
                    .insert("destinationFolder".to_string(), Value::String(base.clone()));
                link.properties
                    .insert("packageName".to_string(), Value::String(base.clone()));
                if let Some(root) = &root_dir {
                    link.properties
                        .insert("root_dir".to_string(), Value::String(root.clone()));
                }
            }
            link
        } else {
            let url = generate_folder_url(&id, resource_key.as_deref());
            let mut link = next_link(cx, next_id, url.clone(), hoster_for(&url));
            link.url_origin = Some(origin.to_string());
            let destination = match &base_path {
                Some(base) => format!("{base}/{title}"),
                None => format!("/{title}"),
            };
            link.properties
                .insert("destinationFolder".to_string(), Value::String(destination));
            link
        };
        links.push(link);
    }
    Ok(links)
}

fn map_drive_status(status: u16) -> Result<(), PluginError> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(decrypter_error(
            DecrypterRetryReason::NoAccount,
            "google drive account required",
        )),
        404 | 410 => Err(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "google drive folder not found",
        )),
        429 => Err(decrypter_error(
            DecrypterRetryReason::HostRateLimit,
            "google drive rate limit",
        )),
        _ => Err(decrypter_error(
            DecrypterRetryReason::Host,
            format!("google drive status {status}"),
        )),
    }
}

fn build_query(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Crawls public Google Drive folders and resolves `/open?id=` redirects.
pub struct GoogleDriveCrawler {
    id: PluginId,
}

impl Default for GoogleDriveCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleDriveCrawler {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GoogleDriveCrawler"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GoogleDriveCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let mut content_url = input.url.trim().to_string();
        if content_url.len() >= 7 && content_url[..7].eq_ignore_ascii_case("http://") {
            content_url = format!("https://{}", &content_url[7..]);
        }
        if is_open_redirect_url(&content_url)
            && resolve_open_redirect(&content_url, cx, &input).await?
        {
            return Ok(());
        }
        check_cancel(cx)?;
        if let Some(api_key) = config_string(
            cx,
            &["google_drive_api_key", "GoogleDriveAPIKey", "api_key"],
        ) {
            crawl_api_folder(&content_url, &input, &api_key, cx).await
        } else {
            crawl_website_folder(&content_url, &input, cx).await
        }
    }
}

async fn resolve_open_redirect(
    content_url: &str,
    cx: &CrawlContext,
    input: &CryptedLink,
) -> Result<bool, PluginError> {
    let mut profile = decrypter_profile(true);
    let mut current = content_url.to_string();
    let mut redirect_counter = 1usize;
    loop {
        check_cancel(cx)?;
        let parsed = Url::parse(&current).map_err(|_| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "invalid drive url")
        })?;
        let response = fetch(
            cx,
            &mut profile,
            RequestSpec::get(parsed.clone()).follow_redirects(false),
        )
        .await?;
        let Some(location) = response.header("location").map(str::to_string) else {
            return Err(decrypter_error(
                DecrypterRetryReason::FileNotFound,
                "drive open redirect target missing",
            ));
        };
        let next = parsed
            .join(location.trim())
            .map(|url| url.to_string())
            .unwrap_or(location);
        if is_hoster_file_url(&next) {
            let mut next_id = 1;
            let mut link = next_link(cx, &mut next_id, next.clone(), hoster_for(&next));
            link.url_origin = Some(input.url.clone());
            cx.distribute(vec![link]);
            return Ok(true);
        }
        if !is_open_redirect_url(&next) && is_folder_crawl_url(&next) {
            return Ok(false);
        }
        if redirect_counter > 3 {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "drive redirect loop or unknown redirect target",
            ));
        }
        current = next;
        redirect_counter += 1;
    }
}

async fn crawl_api_folder(
    content_url: &str,
    input: &CryptedLink,
    api_key: &str,
    cx: &CrawlContext,
) -> Result<(), PluginError> {
    let folder_id = find_folder_id(content_url).ok_or_else(|| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "missing drive folder id",
        )
    })?;
    let resource_key = find_resource_key(content_url);
    let subfolder_path = adopted_folder_path(input);
    let mut profile = decrypter_profile(true);
    let mut website_profile = decrypter_profile(true);
    let mut next_id = 1u64;
    let mut dupes: HashSet<String> = HashSet::new();
    let mut page_links_total = 0usize;
    let mut current_title: Option<String> = None;
    let mut page_token: Option<String> = None;
    let mut page = 0usize;
    loop {
        check_cancel(cx)?;
        let mut pairs = vec![
            (
                "q".to_string(),
                percent_encode(&format!("'{folder_id}' in parents")),
            ),
            ("supportsAllDrives".to_string(), "true".to_string()),
            ("includeItemsFromAllDrives".to_string(), "true".to_string()),
            ("pageSize".to_string(), "200".to_string()),
            (
                "fields".to_string(),
                percent_encode(&format!(
                    "kind,nextPageToken,incompleteSearch,files({GDRIVE_API_FIELDS})"
                )),
            ),
            ("key".to_string(), api_key.to_string()),
        ];
        if let Some(token) = &page_token {
            pairs.push(("pageToken".to_string(), percent_encode(token)));
        }
        let url = format!(
            "https://www.googleapis.com/drive/v3/files?{}",
            build_query(&pairs)
        );
        let mut spec = RequestSpec::get(
            Url::parse(&url)
                .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "bad api url"))?,
        )
        .header("Accept", "application/json");
        if let Some(key) = &resource_key {
            spec = spec.header("X-Goog-Drive-Resource-Keys", format!("{folder_id}/{key}"));
        }
        let response = fetch(cx, &mut profile, spec).await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        map_drive_status(status)?;
        let entries: Value = serde_json::from_str(&body).map_err(|_| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "invalid drive api json")
        })?;
        let Some(entries) = entries.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid drive api json",
            ));
        };
        let some_files = entries
            .get("files")
            .and_then(Value::as_array)
            .filter(|files| !files.is_empty());
        let Some(files) = some_files else {
            let title = match &subfolder_path {
                Some(path) => format!("{folder_id}_{path}"),
                None => folder_id.clone(),
            };
            return Err(decrypter_error(
                DecrypterRetryReason::EmptyFolder,
                format!("empty, private or shortcut drive folder {title}"),
            ));
        };
        if page == 0 && subfolder_path.is_none() {
            current_title = Some(
                api_current_folder_title(content_url, &folder_id, cx, &mut website_profile).await?,
            );
        }
        let page_links = parse_items_page(
            cx,
            &mut next_id,
            files,
            &DriveItemContext {
                website: false,
                subfolder_base: subfolder_path.as_deref(),
                current_title: current_title.as_deref(),
                origin: &input.url,
            },
            &mut dupes,
        )?;
        let new_items = page_links.len();
        page_links_total += new_items;
        if !page_links.is_empty() {
            check_cancel(cx)?;
            cx.distribute(page_links);
        }
        if page == 0 && page_links_total == 0 {
            let title = match &subfolder_path {
                Some(path) => format!("{folder_id}_{path}"),
                None => folder_id.clone(),
            };
            return Err(decrypter_error(
                DecrypterRetryReason::EmptyFolder,
                format!("empty drive folder {title}"),
            ));
        }
        let next_token = entries
            .get("nextPageToken")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string);
        match next_token {
            None => break,
            Some(_) if new_items == 0 => break,
            Some(token) => {
                page_token = Some(token);
                page += 1;
            }
        }
    }
    Ok(())
}

async fn api_current_folder_title(
    content_url: &str,
    folder_id: &str,
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
) -> Result<String, PluginError> {
    let Ok(url) = Url::parse(content_url) else {
        return Ok(folder_id.to_string());
    };
    let response = match fetch(cx, profile, RequestSpec::get(url)).await {
        Ok(response) => response,
        Err(error) if matches!(error.kind, rd_plugin_api::PluginErrorKind::Stopped) => {
            return Err(error);
        }
        Err(_) => return Ok(folder_id.to_string()),
    };
    if !(200..=299).contains(&response.status) {
        return Ok(folder_id.to_string());
    }
    let body = body_text(cx, response).await?;
    Ok(current_folder_title(&body).unwrap_or_else(|| folder_id.to_string()))
}

async fn crawl_website_folder(
    content_url: &str,
    input: &CryptedLink,
    cx: &CrawlContext,
) -> Result<(), PluginError> {
    let mut folder_id = find_folder_id(content_url).ok_or_else(|| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "missing drive folder id",
        )
    })?;
    let resource_key = find_resource_key(content_url);
    let subfolder_path = adopted_folder_path(input);
    let mut profile = decrypter_profile(true);
    let folder_url = generate_folder_url(&folder_id, resource_key.as_deref());
    let parsed_folder_url = Url::parse(&folder_url)
        .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "bad drive url"))?;
    let response = fetch(cx, &mut profile, RequestSpec::get(parsed_folder_url)).await?;
    let status = response.status;
    let final_url = response.url.to_string();
    let page = body_text(cx, response).await?;
    if final_url.contains("accounts.google.com") {
        return Err(decrypter_error(
            DecrypterRetryReason::NoAccount,
            "private google drive folder requires account",
        ));
    }
    map_drive_status(status)?;
    if let Some(new_folder_id) = find_folder_id(&final_url) {
        if new_folder_id != folder_id {
            folder_id = new_folder_id;
        }
    }
    let current_title = current_folder_title(&page);
    let key = extract_website_key(&page).ok_or_else(|| {
        decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "failed to find google drive website api key",
        )
    })?;
    let team_drive_id = extract_team_drive_id(&page);
    let mut next_id = 1u64;
    let mut dupes: HashSet<String> = HashSet::new();
    let mut page_token: Option<String> = None;
    let mut page_no = 0usize;
    loop {
        check_cancel(cx)?;
        let mut pairs = vec![
            ("openDrive".to_string(), "false".to_string()),
            ("reason".to_string(), "102".to_string()),
            ("syncType".to_string(), "0".to_string()),
            ("errorRecovery".to_string(), "false".to_string()),
            (
                "q".to_string(),
                percent_encode(&format!("trashed = false and '{folder_id}' in parents")),
            ),
            (
                "fields".to_string(),
                percent_encode(&format!(
                    "kind,nextPageToken,incompleteSearch,items({GDRIVE_WEBSITE_FIELDS})"
                )),
            ),
            ("appDataFilter".to_string(), "NO_APP_DATA".to_string()),
            ("spaces".to_string(), "drive".to_string()),
            ("maxResults".to_string(), "50".to_string()),
            (
                "orderBy".to_string(),
                "folder%2Ctitle_natural%20asc".to_string(),
            ),
            ("retryCount".to_string(), "0".to_string()),
            ("key".to_string(), key.clone()),
        ];
        if let Some(rk) = &resource_key {
            pairs.push(("resourcekey".to_string(), rk.clone()));
        }
        pairs.push(("supportsTeamDrives".to_string(), "true".to_string()));
        if let Some(team) = &team_drive_id {
            pairs.push(("includeTeamDriveItems".to_string(), "true".to_string()));
            pairs.push(("teamDriveId".to_string(), team.clone()));
            pairs.push(("corpora".to_string(), "teamDrive".to_string()));
        }
        if let Some(token) = &page_token {
            pairs.push(("pageToken".to_string(), percent_encode(token)));
        }
        let url = format!(
            "https://clients6.google.com/drive/v2beta/files?{}",
            build_query(&pairs)
        );
        let spec =
            RequestSpec::get(Url::parse(&url).map_err(|_| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "bad webapi url")
            })?)
            .header("Accept", "*/*")
            .header("Origin", "https://drive.google.com")
            .header("Referer", "https://drive.google.com/")
            .header("X-Requested-With", "XMLHttpRequest")
            .header(
                "X-Javascript-User-Agent",
                "google-api-javascript-client/1.1.0",
            );
        let response = fetch(cx, &mut profile, spec).await?;
        let status = response.status;
        let body = body_text(cx, response).await?;
        map_drive_status(status)?;
        let entries: Value = serde_json::from_str(&body).map_err(|_| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid drive webapi json",
            )
        })?;
        let Some(entries) = entries.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid drive webapi json",
            ));
        };
        let Some(items) = entries.get("items").and_then(Value::as_array) else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "drive webapi response missing items",
            ));
        };
        if items.is_empty() {
            if page_no == 0 && dupes.is_empty() {
                let title = match &subfolder_path {
                    Some(path) => format!("{folder_id}_{path}"),
                    None => folder_id.clone(),
                };
                return Err(decrypter_error(
                    DecrypterRetryReason::EmptyFolder,
                    format!("empty drive folder {title}"),
                ));
            }
            break;
        }
        let page_links = parse_items_page(
            cx,
            &mut next_id,
            items,
            &DriveItemContext {
                website: true,
                subfolder_base: subfolder_path.as_deref(),
                current_title: current_title.as_deref(),
                origin: &input.url,
            },
            &mut dupes,
        )?;
        let new_items = page_links.len();
        if !page_links.is_empty() {
            check_cancel(cx)?;
            cx.distribute(page_links);
        }
        let next_token = entries
            .get("nextPageToken")
            .and_then(value_as_string)
            .filter(|token| !token.is_empty());
        match next_token {
            None => break,
            Some(_) if new_items == 0 => break,
            Some(token) => {
                page_token = Some(token);
                page_no += 1;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GoogleDriveDirectoryIndexCrawler
// ---------------------------------------------------------------------------

/// Native port of the legacy `read()` + `gdidecode()` JS helpers: strip 24/20 wrapper
/// chars around a reversed base64 payload, base64-decode, then UTF-8 percent-decode.
fn gdi_read_transformed(input: &str) -> String {
    let reversed: Vec<char> = input.chars().rev().collect();
    if reversed.len() <= 44 {
        return String::new();
    }
    reversed[24..reversed.len() - 20].iter().collect()
}

fn gdi_decode_percent_bytes(bytes: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = (bytes[index + 1] as char).to_digit(16)?;
            let low = (bytes[index + 2] as char).to_digit(16)?;
            out.push(((high << 4) | low) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn gdi_decode(input: &str) -> Option<String> {
    let transformed = gdi_read_transformed(input);
    if transformed.is_empty() {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(transformed.as_bytes()).ok()?;
    let mut percent = String::with_capacity(decoded.len() * 3);
    for byte in &decoded {
        use std::fmt::Write as _;
        let _ = write!(percent, "%{byte:02x}");
    }
    gdi_decode_percent_bytes(percent.as_bytes())
}

fn gdi_decode_json(body: &str) -> Option<String> {
    static RAW_OBJECT_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)^\s*\{.*\}\s*$").expect("raw json regex is valid"));
    if RAW_OBJECT_RE.is_match(body) {
        Some(body.to_string())
    } else {
        gdi_decode(body)
    }
}

fn gdi_parse_error() -> PluginError {
    decrypter_error(
        DecrypterRetryReason::NoAccount,
        "account required or invalid drive index response",
    )
}

fn gdi_status_error(status: u16) -> Option<PluginError> {
    match status {
        200..=299 => None,
        401 => Some(gdi_parse_error()),
        404 | 410 | 500 => Some(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "drive index folder not found",
        )),
        429 => Some(decrypter_error(
            DecrypterRetryReason::HostRateLimit,
            "drive index rate limit",
        )),
        _ => Some(decrypter_error(
            DecrypterRetryReason::Host,
            format!("drive index status {status}"),
        )),
    }
}

fn map_gdi_body_error(body: &str) -> Option<PluginError> {
    if body.contains("\"rateLimitExceeded\"") {
        Some(decrypter_error(
            DecrypterRetryReason::HostRateLimit,
            "drive index rate limit",
        ))
    } else {
        None
    }
}

fn looks_like_downloadable(
    status: u16,
    content_type: Option<&str>,
    content_length: Option<u64>,
) -> bool {
    if matches!(status, 401 | 404 | 409 | 440) {
        return false;
    }
    if content_length.is_none() {
        return false;
    }
    let content_type = content_type
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    !(content_type.contains("text") || content_type.contains("html"))
}

fn gdi_post_spec(url: &Url, body: String, json_body: bool, content_url: &str) -> RequestSpec {
    let mut spec = RequestSpec::post(url.clone())
        .header("X-Requested-With", "XMLHttpRequest")
        .header("Referer", content_url)
        .body(body);
    if json_body {
        spec = spec.header("Content-Type", "application/json");
    } else {
        spec = spec.header("Content-Type", "application/x-www-form-urlencoded");
    }
    spec
}

fn gdi_old_body(page_index: usize, page_token: &str) -> String {
    // Legacy builds this with raw appendEncoded for the token.
    format!("password=&page_index={page_index}&page_token={page_token}")
}

fn gdi_json_body(page_index: usize, page_token: &str) -> String {
    let body = json!({
        "q": "",
        "password": Value::Null,
        "page_token": page_token,
        "page_index": page_index,
    });
    body.to_string()
}

async fn gdi_send(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    spec: RequestSpec,
) -> Result<(u16, Url, String), PluginError> {
    let response = fetch(cx, profile, spec).await?;
    let status = response.status;
    let final_url = response.url.clone();
    let body = body_text(cx, response).await?;
    Ok((status, final_url, body))
}

/// Crawls Google-Drive-Index (goindex) style directory listings.
pub struct GoogleDriveDirectoryIndexCrawler {
    id: PluginId,
}

impl Default for GoogleDriveDirectoryIndexCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleDriveDirectoryIndexCrawler {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GoogleDriveDirectoryIndexCrawler"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GoogleDriveDirectoryIndexCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn max_concurrent(&self) -> usize {
        1
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let content_url = input.url.trim().to_string();
        let parsed_url = Url::parse(&content_url).map_err(|_| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid drive index url",
            )
        })?;
        let host = url_host(&content_url);
        let host_plugin = PluginId::hoster(if host.is_empty() {
            "drive-index"
        } else {
            &host
        });
        let mut use_old_post = input
            .properties
            .get("folder_use_old_post_request")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut profile = decrypter_profile(true);
        let initial = fetch(cx, &mut profile, RequestSpec::get(parsed_url.clone())).await?;
        if looks_like_downloadable(
            initial.status,
            initial.header("content-type"),
            initial.content_length(),
        ) {
            let final_url = initial.url.to_string();
            let mut next_id = 1u64;
            let mut link = next_link(
                cx,
                &mut next_id,
                format!("directhttp://{final_url}"),
                PluginId::hoster("directhttp"),
            );
            if let Some(name) = initial.content_disposition_filename() {
                link.name = name;
            }
            if let Some(size) = initial.content_length().filter(|size| *size > 0) {
                link.size = Some(size as i64);
            }
            link.availability = Availability::Online;
            link.url_origin = Some(input.url.clone());
            cx.distribute(vec![link]);
            return Ok(());
        }
        let mut current_url = parsed_url;
        let mut page_body = if use_old_post {
            let spec = gdi_post_spec(&current_url, gdi_old_body(0, ""), false, &content_url);
            let (status, final_url, body) = gdi_send(cx, &mut profile, spec).await?;
            if let Some(error) = gdi_status_error(status) {
                return Err(error);
            }
            if let Some(error) = map_gdi_body_error(&body) {
                return Err(error);
            }
            current_url = final_url;
            body
        } else {
            let spec = gdi_post_spec(&current_url, gdi_json_body(0, ""), true, &content_url);
            let (status, final_url, body) = gdi_send(cx, &mut profile, spec).await?;
            if status == 500 {
                use_old_post = true;
                let spec = gdi_post_spec(&current_url, gdi_old_body(0, ""), false, &content_url);
                let (status, final_url, body) = gdi_send(cx, &mut profile, spec).await?;
                if let Some(error) = gdi_status_error(status) {
                    return Err(error);
                }
                if let Some(error) = map_gdi_body_error(&body) {
                    return Err(error);
                }
                current_url = final_url;
                body
            } else {
                if let Some(error) = gdi_status_error(status) {
                    return Err(error);
                }
                if let Some(error) = map_gdi_body_error(&body) {
                    return Err(error);
                }
                current_url = final_url;
                body
            }
        };

        let is_parameter_file = !content_url.ends_with('/');
        let (sub_folder_path, fp_name) = match adopted_folder_path(&input) {
            Some(adopted) => {
                let name = adopted
                    .rsplit('/')
                    .next()
                    .unwrap_or(adopted.as_str())
                    .trim_matches('/')
                    .to_string();
                (adopted, name)
            }
            None => {
                static TYPICAL_RE: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"(?i)https?://[^/]+/0:(/.*)")
                        .expect("drive index typical url regex is valid")
                });
                let path = if let Some(caps) = TYPICAL_RE.captures(&content_url) {
                    html::percent_decode(&caps[1])
                } else {
                    let parts = java_split_trimmed(&content_url, '/');
                    let offset = if is_parameter_file { 2 } else { 1 };
                    parts
                        .len()
                        .checked_sub(offset)
                        .and_then(|index| parts.get(index))
                        .map(|segment| html::percent_decode(segment))
                        .unwrap_or_default()
                };
                let fp = path.trim_matches('/').to_string();
                (path, fp)
            }
        };
        // Deliberate port fix: legacy encoded the whole URL when it lacked %XX, which
        // corrupted scheme/host; the already valid crawl URL is kept as the base.
        let base_url = content_url.clone();

        let mut next_id = 1u64;
        let mut total_links = 0usize;
        let mut page = 0usize;
        loop {
            check_cancel(cx)?;
            let decoded = gdi_decode_json(&page_body).ok_or_else(gdi_parse_error)?;
            let entries: Value = serde_json::from_str(&decoded).map_err(|_| gdi_parse_error())?;
            let Some(entries) = entries.as_object() else {
                return Err(gdi_parse_error());
            };
            let next_page_token = entries
                .get("nextPageToken")
                .and_then(value_as_string)
                .filter(|token| !token.is_empty());
            let files_array = entries
                .get("data")
                .and_then(|data| data.get("files"))
                .and_then(Value::as_array)
                .or_else(|| entries.get("files").and_then(Value::as_array));
            let resources: Vec<Value> = if let Some(files) = files_array {
                if files.is_empty() {
                    if total_links == 0 {
                        return Err(decrypter_error(
                            DecrypterRetryReason::EmptyFolder,
                            format!("empty drive index folder {sub_folder_path}"),
                        ));
                    }
                    break;
                }
                files.clone()
            } else {
                vec![Value::Object(entries.clone())]
            };
            let mut page_links = Vec::new();
            for resource in resources {
                let Some(entry) = resource.as_object() else {
                    continue;
                };
                let name = entry
                    .get("name")
                    .and_then(value_as_string)
                    .unwrap_or_default();
                let file_type = entry
                    .get("mimeType")
                    .and_then(value_as_string)
                    .unwrap_or_default();
                if name.is_empty() || file_type.is_empty() {
                    continue;
                }
                let mut url = base_url.clone();
                let folder_like = file_type.to_ascii_lowercase().ends_with(".folder");
                if folder_like {
                    url.push_str(&percent_encode(&name));
                    url.push('/');
                } else if !is_parameter_file {
                    url.push_str(&percent_encode(&name));
                }
                if file_type.ends_with(".folder") {
                    let mut link = next_link(cx, &mut next_id, url, host_plugin.clone());
                    let this_folder = format!("{sub_folder_path}/{name}");
                    link.properties
                        .insert("destinationFolder".to_string(), Value::String(this_folder));
                    if use_old_post {
                        link.properties
                            .insert("folder_use_old_post_request".to_string(), Value::Bool(true));
                    }
                    page_links.push(link);
                } else {
                    let mut link = next_link(cx, &mut next_id, url, host_plugin.clone());
                    link.name = name;
                    link.availability = Availability::Online;
                    if let Some(size) = entry
                        .get("size")
                        .and_then(value_as_i64)
                        .filter(|size| *size > 0)
                    {
                        link.size = Some(size);
                    }
                    if !sub_folder_path.is_empty() {
                        link.properties.insert(
                            "destinationFolder".to_string(),
                            Value::String(sub_folder_path.clone()),
                        );
                    }
                    if !fp_name.is_empty() {
                        link.properties
                            .insert("packageName".to_string(), Value::String(fp_name.clone()));
                    }
                    link.url_origin = Some(input.url.clone());
                    page_links.push(link);
                }
            }
            let new_items = page_links.len();
            total_links += new_items;
            if !page_links.is_empty() {
                check_cancel(cx)?;
                cx.distribute(page_links);
            }
            let Some(token) = next_page_token else {
                break;
            };
            if new_items == 0 {
                break;
            }
            page += 1;
            let spec = if use_old_post {
                gdi_post_spec(
                    &current_url,
                    gdi_old_body(page, &token),
                    false,
                    &content_url,
                )
            } else {
                gdi_post_spec(
                    &current_url,
                    gdi_json_body(page, &token),
                    true,
                    &content_url,
                )
            };
            let (status, final_url, next_body) = gdi_send(cx, &mut profile, spec).await?;
            if let Some(error) = gdi_status_error(status) {
                return Err(error);
            }
            if let Some(error) = map_gdi_body_error(&next_body) {
                return Err(error);
            }
            current_url = final_url;
            page_body = next_body;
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
    use serde_json::json;

    use super::*;

    fn gdrive_harness(plugin: &GoogleDriveCrawler, api_key: Option<&str>) -> CrawlHarness {
        let store = Arc::new(MemoryPluginConfigStore::new());
        if let Some(key) = api_key {
            store
                .set("google_drive_api_key", json!(key))
                .expect("config set");
        }
        CrawlHarness::new(plugin.id().clone()).config(store)
    }

    fn wrap_gdi_response(json_text: &str) -> String {
        let encoded = BASE64_STANDARD.encode(json_text.as_bytes());
        format!(
            "{}{}{}",
            "P".repeat(20),
            encoded.chars().rev().collect::<String>(),
            "S".repeat(24)
        )
    }

    #[test]
    fn manifests_validate_and_match_urls() {
        let gdrive = assert_manifest_valid(&google_drive_crawler_manifest());
        for raw in [
            "https://drive.google.com/drive/folders/FOLDER01",
            "https://drive.google.com/open?id=FILEID123",
            "https://docs.google.com/embeddedfolderview?id=abc",
            "https://docs.google.com/a/b/folders/folderID/sub",
        ] {
            assert!(
                gdrive.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        let gdi = assert_manifest_valid(&google_drive_directory_index_manifest());
        assert!(gdi.matches_url(&Url::parse("https://x.workers.dev/0:/a/").expect("url")));
        assert!(gdi.matches_url(&Url::parse("https://cdn.web-dl.eu.org/a").expect("url")));
        assert!(!gdi.matches_url(&Url::parse("https://invalid.invalid/a").expect("url")));
    }

    #[tokio::test]
    async fn gdrive_website_flow_parses_items_and_pagination() {
        let plugin = GoogleDriveCrawler::new();
        let harness = gdrive_harness(&plugin, None);
        let page = r#"<html><head><title>My Folder – Google Drive</title></head><body><script>var keys = [["AbCdEf123456","AbCdEf123456XYZ",null]];</script></body></html>"#;
        harness.expect(
            Method::Get,
            "https://drive.google.com/drive/folders/FOLDER01",
            FixtureResponse::ok().text(page),
        );
        harness.expect(
            Method::Get,
            "https://clients6.google.com/drive/v2beta/files?*",
            FixtureResponse::ok().text(
                &json!({
                    "nextPageToken": "tok2",
                    "items": [
                        {"kind": "drive#file", "id": "fileA", "title": "notes.txt", "mimeType": "text/plain", "fileSize": "2048", "resourceKey": "rk1"},
                        {"kind": "drive#file", "id": "subFold", "title": "Sub", "mimeType": "application/vnd.google-apps.folder"}
                    ]
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://clients6.google.com/drive/v2beta/files?*",
            FixtureResponse::ok().text(
                &json!({
                    "items": [
                        {"kind": "drive#file", "id": "fileB", "title": "movie.mp4", "mimeType": "video/mp4", "fileSize": "4096"}
                    ],
                    "nextPageToken": ""
                })
                .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://drive.google.com/drive/folders/FOLDER01"),
                &mut cx,
            )
            .await
            .expect("crawl website");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 3, "links: {links:?}");
        assert_eq!(links[0].name, "notes.txt");
        assert_eq!(links[0].size, Some(2048));
        assert_eq!(
            links[0].url,
            "https://drive.google.com/file/d/fileA?resourcekey=rk1"
        );
        assert_eq!(
            links[0]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("My Folder")
        );
        assert_eq!(
            links[0]
                .properties
                .get("packageName")
                .and_then(Value::as_str),
            Some("My Folder")
        );
        assert_eq!(
            links[1].url,
            "https://drive.google.com/drive/folders/subFold"
        );
        assert_eq!(
            links[1]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("My Folder/Sub")
        );
        assert_eq!(links[2].name, "movie.mp4");
        assert_eq!(links[2].size, Some(4096));

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        let page2 = recorded[2].url.as_str();
        assert!(page2.contains("pageToken=tok2"), "page2 url: {page2}");
        assert!(page2.contains("key=AbCdEf123456"), "page2 url: {page2}");
        assert!(page2.contains("maxResults=50"), "page2 url: {page2}");
        assert_eq!(recorded[0].header("referer"), None);
        let api_req = &recorded[1];
        assert_eq!(
            api_req.header("x-javascript-user-agent"),
            Some("google-api-javascript-client/1.1.0")
        );
    }

    #[tokio::test]
    async fn gdrive_api_flow_parses_pagination_and_title_workaround() {
        let plugin = GoogleDriveCrawler::new();
        let harness = gdrive_harness(&plugin, Some("APIKEY"));
        harness.expect(
            Method::Get,
            "https://www.googleapis.com/drive/v3/files?*",
            FixtureResponse::ok().text(
                &json!({
                    "nextPageToken": "p2",
                    "files": [
                        {"kind": "drive#file", "id": "file1", "name": "api.txt", "size": "1024", "mimeType": "text/plain"},
                        {"kind": "drive#file", "id": "folderX", "name": "Child", "mimeType": "application/vnd.google-apps.folder"}
                    ]
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://drive.google.com/drive/folders/FOLDER02",
            FixtureResponse::ok().text("<html><title>API Folder - Google Drive</title></html>"),
        );
        harness.expect(
            Method::Get,
            "https://www.googleapis.com/drive/v3/files?*",
            FixtureResponse::ok().text(
                &json!({
                    "files": [
                        {"kind": "drive#file", "id": "file2", "name": "two.bin", "size": "2048", "mimeType": "application/octet-stream"}
                    ]
                })
                .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://drive.google.com/drive/folders/FOLDER02"),
                &mut cx,
            )
            .await
            .expect("crawl api");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 3, "links: {links:?}");
        assert_eq!(links[0].name, "api.txt");
        assert_eq!(links[0].size, Some(1024));
        assert_eq!(
            links[1].url,
            "https://drive.google.com/drive/folders/folderX"
        );
        assert_eq!(
            links[1]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("API Folder/Child")
        );
        assert_eq!(links[2].name, "two.bin");
        assert_eq!(
            links[2]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("API Folder")
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert!(recorded[0].url.as_str().contains("key=APIKEY"));
        assert!(recorded[2].url.as_str().contains("pageToken=p2"));
    }

    #[tokio::test]
    async fn gdrive_maps_empty_private_and_open_redirect_file() {
        let plugin = GoogleDriveCrawler::new();

        let empty = gdrive_harness(&plugin, Some("KEY"));
        empty.expect(
            Method::Get,
            "https://www.googleapis.com/drive/v3/files?*",
            FixtureResponse::ok().text(r#"{"files":[]}"#),
        );
        let mut cx = empty.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://drive.google.com/drive/folders/EMPTY001"),
                &mut cx,
            )
            .await
            .expect_err("empty folder");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let private = gdrive_harness(&plugin, None);
        private.expect(
            Method::Get,
            "https://drive.google.com/drive/folders/PRIVATE1",
            FixtureResponse::new(403),
        );
        let mut cx = private.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://drive.google.com/drive/folders/PRIVATE1"),
                &mut cx,
            )
            .await
            .expect_err("private folder");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        ));

        let redirect = gdrive_harness(&plugin, None);
        redirect.expect(
            Method::Get,
            "https://drive.google.com/open?id=FILEID123",
            FixtureResponse::new(302).location("https://drive.google.com/file/d/FILEID123/view"),
        );
        let mut cx = redirect.context();
        plugin
            .decrypt(
                CryptedLink::new("http://drive.google.com/open?id=FILEID123"),
                &mut cx,
            )
            .await
            .expect("open redirect file");
        let links = redirect.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://drive.google.com/file/d/FILEID123/view"
        );
    }

    #[tokio::test]
    async fn gdi_crawls_raw_json_and_directory_links() {
        let plugin = GoogleDriveDirectoryIndexCrawler::new();
        assert_eq!(plugin.max_concurrent(), 1);
        let url = "https://drive-index.workers.dev/0:/docs/";
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>listing</html>"),
        );
        harness.expect(
            Method::Post,
            url,
            FixtureResponse::ok().text(
                &json!({
                    "files": [
                        {"name": "one.txt", "mimeType": "text/plain", "size": "123"},
                        {"name": "sub", "mimeType": "application/vnd.google-apps.folder"}
                    ]
                })
                .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("raw json crawl");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 2, "links: {links:?}");
        assert_eq!(
            links[0].url,
            "https://drive-index.workers.dev/0:/docs/one.txt"
        );
        assert_eq!(links[0].name, "one.txt");
        assert_eq!(links[0].size, Some(123));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("/docs/")
        );
        assert_eq!(
            links[0]
                .properties
                .get("packageName")
                .and_then(Value::as_str),
            Some("docs")
        );
        assert_eq!(links[1].url, "https://drive-index.workers.dev/0:/docs/sub/");
        assert_eq!(
            links[1]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("/docs//sub")
        );
        let recorded = harness.recorded();
        let post =
            String::from_utf8(recorded[1].body.clone().expect("post body").to_vec()).expect("utf8");
        assert_eq!(
            post,
            r#"{"q":"","password":null,"page_token":"","page_index":0}"#
        );
        assert_eq!(
            recorded[1].header("x-requested-with"),
            Some("XMLHttpRequest")
        );
        assert_eq!(recorded[1].header("referer"), Some(url));
    }

    #[tokio::test]
    async fn gdi_decodes_legacy_wrapped_base64_and_paginates() {
        let plugin = GoogleDriveDirectoryIndexCrawler::new();
        let url = "https://drive-index.workers.dev/0:/docs/";
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>listing</html>"),
        );
        let page1 = wrap_gdi_response(
            &json!({
                "files": [{"name": "page1.bin", "mimeType": "application/octet-stream", "size": 10}],
                "nextPageToken": "next-token"
            })
            .to_string(),
        );
        harness.expect(Method::Post, url, FixtureResponse::ok().text(&page1));
        harness.expect(
            Method::Post,
            url,
            FixtureResponse::ok().text(
                &json!({"data": {"files": [{"name": "page2.bin", "mimeType": "application/octet-stream", "size": 20}]}})
                    .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("encoded crawl");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "page1.bin");
        assert_eq!(links[1].name, "page2.bin");
        assert_eq!(links[1].size, Some(20));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        let second_post =
            String::from_utf8(recorded[2].body.clone().expect("body").to_vec()).expect("utf8");
        assert_eq!(
            second_post,
            r#"{"q":"","password":null,"page_token":"next-token","page_index":1}"#
        );
    }

    #[tokio::test]
    async fn gdi_falls_back_to_old_form_post_and_maps_errors() {
        let plugin = GoogleDriveDirectoryIndexCrawler::new();
        let url = "https://drive-index.workers.dev/0:/docs/";
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>listing</html>"),
        );
        harness.expect(Method::Post, url, FixtureResponse::new(500));
        harness.expect(
            Method::Post,
            url,
            FixtureResponse::ok().text(
                &json!({"files": [{"name": "fallback.bin", "mimeType": "application/octet-stream", "size": 5}]})
                    .to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("fallback");
        harness.assert_all_consumed();
        assert_eq!(harness.links()[0].name, "fallback.bin");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[1].header("content-type"), Some("application/json"));
        assert_eq!(
            recorded[2].header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        let old_body =
            String::from_utf8(recorded[2].body.clone().expect("body").to_vec()).expect("utf8");
        assert_eq!(old_body, "password=&page_index=0&page_token=");

        // Direct file response is wrapped as a directhttp link.
        let direct = CrawlHarness::new(plugin.id().clone());
        direct.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "application/zip")
                .header("Content-Length", "42")
                .header("Content-Disposition", "attachment; filename=\"file.zip\"")
                .body(vec![0u8; 42]),
        );
        let mut cx = direct.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("direct file");
        let links = direct.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, format!("directhttp://{url}"));
        assert_eq!(links[0].name, "file.zip");
        assert_eq!(links[0].size, Some(42));
        assert_eq!(links[0].plugin_id, PluginId::hoster("directhttp"));

        // 401 status maps to account required.
        let unauthorized = CrawlHarness::new(plugin.id().clone());
        unauthorized.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>listing</html>"),
        );
        unauthorized.expect(Method::Post, url, FixtureResponse::new(401));
        let mut cx = unauthorized.context();
        let error = plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect_err("401");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        ));

        // Non-JSON login page maps to account required as in legacy catch fallback.
        let login = CrawlHarness::new(plugin.id().clone());
        login.expect(
            Method::Get,
            url,
            FixtureResponse::ok()
                .header("Content-Type", "text/html")
                .text("<html>listing</html>"),
        );
        login.expect(
            Method::Post,
            url,
            FixtureResponse::ok().text("<html>please login</html>"),
        );
        let mut cx = login.context();
        let error = plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect_err("login page");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        ));
    }
}
