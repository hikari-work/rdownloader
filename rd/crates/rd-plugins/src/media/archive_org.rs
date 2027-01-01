//! `ArchiveOrgCrawler` port (`jd/plugins/decrypter/ArchiveOrgCrawler.java`, revision 52769).
//!
//! Native core: metadata JSON file enumeration, beta search API pagination (search, collection,
//! profile uploads), and `view_archive.php` listing. Legacy book-reader and audio/video segment
//! playlist extras are not ported; see the slice report.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use super::common::{
    check_cancel, derr, encode_uri_component, filename_from_url_str, html_unescape, json_i64,
    json_scalar, json_string, json_walk, new_link, parse_json_text, parse_url, percent_decode,
    response_text, send,
};

/// Legacy `ArchiveOrgCrawler` URL patterns (annotation order).
pub const ARCHIVE_ORG_PATTERNS: [&str; 2] = [
    r"https?://(?:www\.)?archive\.org/((?:details|download|stream|embed)/.+|search\?query=.+)",
    r"https?://[^/]+\.archive\.org/view_archive\.php\?archive=[^\&]+(?:\&file=[^\&]+)?",
];

/// Default legacy `ArchiveOrgConfig.getSearchTermCrawlerMaxResultsLimit`.
const DEFAULT_SEARCH_MAX_RESULTS: i64 = 100;
/// Default legacy `defaultMaxNumberofItemsPerPage`.
const SEARCH_PER_PAGE: usize = 100;

static IDENTIFIER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:details|embed|download|metadata|stream)/(@?[A-Za-z0-9\-_\.]{2,})")
        .expect("identifier regex compiles")
});
static SEARCH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/search\?query=.+").expect("search regex compiles"));
static DOWNLOAD_PAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/download/.+").expect("download page regex compiles")
});
static RANGE_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/start/\d+/end/\d+$").expect("range suffix regex compiles"));
static ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<tr><td>(.*?)</tr>").expect("row regex compiles"));
static ROW_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(/download/[^"']+)"#).expect("row url regex compiles"));
static ROW_DATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r">(\d{4}-\d{2}-\d{2} \d{2}:\d{2})<").expect("row date regex compiles")
});
static ROW_SIZE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"id="size">(\d+)"#).expect("row size regex compiles"));
static FILTER_VALUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(.*?)\s*:\s*"(.*?)""#).expect("filter value regex compiles"));
static FILTER_RANGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(.*?)\s*:\s*\[\s*(\d+)(?:\+\s*)?TO\s*(?:\+\s*)?(\d+)\s*\]")
        .expect("filter range regex compiles")
});
static ARCHIVE_ORG_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    ARCHIVE_ORG_PATTERNS
        .iter()
        .map(|pattern| Regex::new(pattern).expect("archive.org pattern compiles"))
        .collect()
});

/// Decrypter for archive.org item, search, collection and archive-listing URLs.
pub struct ArchiveOrgCrawler {
    id: PluginId,
}

impl Default for ArchiveOrgCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveOrgCrawler {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("ArchiveOrgCrawler"),
        }
    }
}

/// Manifest for `ArchiveOrgCrawler`.
pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:ArchiveOrgCrawler",
        "ArchiveOrgCrawler",
        ARCHIVE_ORG_PATTERNS
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        PluginFeatures::empty(),
    )
}

/// Legacy `getIdentifierFromURL`.
pub fn get_identifier_from_url(raw: &str) -> Option<String> {
    let decoded = html_unescape(&percent_decode(raw));
    IDENTIFIER_RE
        .captures(&decoded)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn is_compressed_archive_url(raw: &str) -> bool {
    raw.to_ascii_lowercase().contains("view_archive.php")
}

fn direct_http_url(raw: &str) -> String {
    if raw
        .get(..13)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("directhttp://"))
    {
        raw.to_string()
    } else {
        format!("directhttp://{raw}")
    }
}

fn archive_org_link(
    index: usize,
    url: &str,
    name: Option<String>,
    size: Option<i64>,
    cx: &CrawlContext,
) -> CrawledLink {
    let mut link = new_link(index, url, PluginId::hoster("archive.org"), cx);
    if let Some(name) = name {
        link.name = name;
    }
    link.size = size;
    link.availability = Availability::Online;
    link
}

fn looks_downloadable(resp: &rd_http::Response) -> bool {
    if !(200..=299).contains(&resp.status) {
        return false;
    }
    if resp.content_disposition_filename().is_some() {
        return true;
    }
    let content_type = resp
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.is_empty() {
        return false;
    }
    !content_type.contains("text/html") && !content_type.contains("application/xhtml")
}

fn response_size(resp: &rd_http::Response) -> Option<i64> {
    resp.content_length()
        .and_then(|length| i64::try_from(length).ok())
}

async fn fetch_json(
    cx: &CrawlContext,
    url: Url,
    not_found_message: &str,
) -> Result<Value, PluginError> {
    let resp = send(cx, RequestSpec::get(url)).await?;
    if resp.status == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            not_found_message.to_string(),
        ));
    }
    let body = response_text(resp).await?;
    parse_json_text(&body)
}

/// Extract `[folder, filename]` like legacy `extractPathAndFilename`.
fn extract_path_and_filename(input: &str, identifier: &str) -> (String, String) {
    if let Some((folder, filename)) = input.rsplit_once('/') {
        (folder.to_string(), filename.to_string())
    } else {
        (identifier.to_string(), input.to_string())
    }
}

fn parse_filter_map(source: &Url) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut filter_map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let rename = |key: &str| -> String {
        match key {
            "lending" => "lending___status".to_string(),
            other => other.to_string(),
        }
    };
    for (key, value) in source.query_pairs() {
        if key != "and[]" && key != "not[]" {
            continue;
        }
        let value = value.as_ref();
        if !value.contains(':') {
            continue;
        }
        if key == "and[]" {
            if let Some(caps) = FILTER_VALUE_RE.captures(value) {
                let field = rename(caps.get(1).map(|m| m.as_str()).unwrap_or_default().trim());
                let val = caps
                    .get(2)
                    .map(|m| m.as_str())
                    .unwrap_or_default()
                    .to_string();
                filter_map
                    .entry(field)
                    .or_default()
                    .insert(val, "inc".to_string());
                continue;
            }
            if let Some(caps) = FILTER_RANGE_RE.captures(value) {
                let field = rename(caps.get(1).map(|m| m.as_str()).unwrap_or_default().trim());
                let low = caps
                    .get(2)
                    .map(|m| m.as_str())
                    .unwrap_or_default()
                    .to_string();
                let high = caps
                    .get(3)
                    .map(|m| m.as_str())
                    .unwrap_or_default()
                    .to_string();
                let entry = filter_map.entry(field).or_default();
                entry.insert(low, "gte".to_string());
                entry.insert(high, "lte".to_string());
            }
        } else if let Some(caps) = FILTER_VALUE_RE.captures(value) {
            let field = rename(caps.get(1).map(|m| m.as_str()).unwrap_or_default().trim());
            let val = caps
                .get(2)
                .map(|m| m.as_str())
                .unwrap_or_default()
                .to_string();
            filter_map
                .entry(field)
                .or_default()
                .insert(val, "exc".to_string());
        }
    }
    filter_map
}

/// Crawl the archive.org beta search API for search/collection/profile URLs.
///
/// Results are streamed per page through `cx.distribute`; returns `Ok(())` so callers do not
/// re-distribute the same links.
async fn crawl_beta_search(
    cx: &CrawlContext,
    sourceurl: &str,
    identifier: Option<String>,
    item_type: Option<&str>,
    allow_search_limit: bool,
) -> Result<(), PluginError> {
    let source = parse_url(sourceurl)?;
    let identifier = identifier.or_else(|| get_identifier_from_url(sourceurl));
    let is_user_profile = identifier
        .as_deref()
        .is_some_and(|value| value.starts_with('@'));
    let is_collection = item_type.is_some_and(|value| value.eq_ignore_ascii_case("collection"));
    let max_results = if allow_search_limit {
        DEFAULT_SEARCH_MAX_RESULTS
    } else {
        -1
    };
    if max_results == 0 {
        return Ok(());
    }
    let per_page = if max_results == -1 {
        SEARCH_PER_PAGE
    } else if max_results < SEARCH_PER_PAGE as i64 {
        usize::try_from(max_results).unwrap_or(SEARCH_PER_PAGE)
    } else {
        SEARCH_PER_PAGE
    };
    let user_search_query = source
        .query_pairs()
        .find(|(key, _)| key == "query")
        .map(|(_, value)| value.to_string())
        .unwrap_or_default();
    let start_page = source
        .query_pairs()
        .find(|(key, _)| key == "page")
        .and_then(|(_, value)| value.parse::<u32>().ok())
        .filter(|page| *page > 0)
        .unwrap_or(1);

    let mut params: Vec<(String, String)> = Vec::new();
    params.push((
        "user_query".to_string(),
        encode_uri_component(&user_search_query),
    ));
    if let Some(identifier) = identifier.as_deref() {
        if is_user_profile {
            params.push(("page_type".to_string(), "account_details".to_string()));
            params.push(("page_target".to_string(), encode_uri_component(identifier)));
            params.push((
                "page_elements".to_string(),
                "%5B%22uploads%22%5D".to_string(),
            ));
        } else if is_collection {
            params.push(("page_type".to_string(), "collection_details".to_string()));
            params.push(("page_target".to_string(), encode_uri_component(identifier)));
        }
    }
    params.push(("hits_per_page".to_string(), per_page.to_string()));
    let filter_map = parse_filter_map(&source);
    if !filter_map.is_empty() {
        let json = serde_json::to_string(&filter_map).map_err(|_| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "filter map encode failed",
            )
        })?;
        params.push(("filter_map".to_string(), encode_uri_component(&json)));
    }
    params.push(("aggregations".to_string(), "false".to_string()));
    params.push(("client_url".to_string(), encode_uri_component(sourceurl)));

    let mut page = start_page;
    let mut dupes: HashSet<String> = HashSet::new();
    loop {
        check_cancel(cx)?;
        params.retain(|(key, _)| key != "page");
        params.push(("page".to_string(), page.to_string()));
        let query: String = params
            .iter()
            .map(|(key, value)| format!("{}={}", encode_uri_component(key), value))
            .collect::<Vec<_>>()
            .join("&");
        let url = Url::parse(&format!(
            "https://archive.org/services/search/beta/page_production/?{query}"
        ))
        .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid search url"))?;
        let resp = send(cx, RequestSpec::get(url)).await?;
        if resp.status == 400 {
            if dupes.is_empty() {
                return Err(derr(
                    DecrypterRetryReason::FileNotFound,
                    "invalid search query",
                ));
            }
            break;
        }
        let body = response_text(resp).await?;
        let entries = parse_json_text(&body)?;
        let hits_path = if is_user_profile {
            "response/body/page_elements/uploads/hits"
        } else {
            "response/body/hits"
        };
        let Some(hits_map) = json_walk(&entries, hits_path) else {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "search response missing hits",
            ));
        };
        let total = json_i64(hits_map, "total").ok_or_else(|| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "search response missing total",
            )
        })?;
        if total == 0 {
            return Err(derr(
                if is_user_profile {
                    DecrypterRetryReason::EmptyProfile
                } else {
                    DecrypterRetryReason::EmptyFolder
                },
                format!("no search results for {user_search_query}"),
            ));
        }
        let hits = json_walk(hits_map, "hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut batch: Vec<CrawledLink> = Vec::new();
        let mut new_items = 0usize;
        let mut limit_reached = false;
        for hit in &hits {
            let Some(this_identifier) = json_string(hit, "fields/identifier") else {
                continue;
            };
            if !dupes.insert(this_identifier.clone()) {
                continue;
            }
            new_items += 1;
            let raw = format!("https://archive.org/download/{this_identifier}");
            let mut link =
                archive_org_link(batch.len(), &raw, filename_from_url_str(&raw), None, cx);
            link.name = this_identifier;
            batch.push(link);
            if max_results != -1 && dupes.len() as i64 >= max_results {
                limit_reached = true;
                break;
            }
        }
        if !batch.is_empty() {
            cx.distribute(batch);
        }
        if limit_reached || hits.len() < per_page || dupes.len() as i64 >= total || new_items == 0 {
            break;
        }
        page += 1;
    }
    Ok(())
}

/// Crawl archive.org metadata JSON for an item identifier.
async fn crawl_metadata_json(
    cx: &CrawlContext,
    identifier: &str,
    sourceurl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    if identifier.starts_with('@') {
        crawl_beta_search(cx, sourceurl, Some(identifier.to_string()), None, true).await?;
        return Ok(Vec::new());
    }
    let metadata_url = Url::parse(&format!(
        "https://archive.org/metadata/{}",
        encode_uri_component(identifier)
    ))
    .map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid metadata url"))?;
    let root = fetch_json(cx, metadata_url, "archive.org item not found").await?;
    let files = root
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if files.is_empty() {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "archive.org item not found",
        ));
    }
    let metadata = root.get("metadata").cloned().unwrap_or(Value::Null);
    let Some(mediatype) = json_string(&metadata, "mediatype") else {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "archive.org metadata missing mediatype",
        ));
    };
    if mediatype.eq_ignore_ascii_case("collection") {
        crawl_beta_search(
            cx,
            sourceurl,
            Some(identifier.to_string()),
            Some("collection"),
            false,
        )
        .await?;
        return Ok(Vec::new());
    }

    let mut sourceurl_for_handling = sourceurl.split('?').next().unwrap_or(sourceurl).to_string();
    sourceurl_for_handling = RANGE_SUFFIX_RE
        .replace(&sourceurl_for_handling, "")
        .into_owned();
    let desired_subpath = sourceurl_for_handling
        .find(&format!("/{identifier}/"))
        .map(|pos| sourceurl_for_handling[pos + 1..].to_string());
    let mut allow_archive_contents = false;
    let mut desired_subpath_decoded2: Option<String> = None;
    let desired_subpath_decoded = desired_subpath.map(|mut path| {
        path = html_unescape(&path);
        if path.ends_with('/') {
            let trimmed = path.trim_end_matches('/').to_string();
            allow_archive_contents = true;
            let segments: Vec<&str> = trimmed.split('/').collect();
            if segments.len() >= 3 {
                desired_subpath_decoded2 =
                    segments.get(segments.len() - 2).map(|s| (*s).to_string());
            }
            trimmed
        } else {
            path
        }
    });

    let mut selected_items: Vec<CrawledLink> = Vec::new();
    let mut desired_items: Vec<CrawledLink> = Vec::new();
    let mut single_desired_file: Option<CrawledLink> = None;
    let mut single_desired_file2: Option<CrawledLink> = None;
    let mut desired_file_archive_file_count: Option<i64> = None;

    for (index, filemap) in files.iter().enumerate() {
        check_cancel(cx)?;
        let is_old_version = json_string(filemap, "old_version")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let Some(name) = json_scalar(filemap.get("name").unwrap_or(&Value::Null)) else {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "archive.org file missing name",
            ));
        };
        if is_old_version {
            continue;
        }
        let path_with_filename = if name.contains('&') && name.contains(';') {
            html_unescape(&name)
        } else {
            name.clone()
        };
        let (path_to_folder, filename) = extract_path_and_filename(&path_with_filename, identifier);
        let mut url = format!("https://archive.org/download/{identifier}");
        if path_with_filename.starts_with('/') {
            url.push_str(&encode_uri_component(&path_with_filename));
        } else {
            url.push('/');
            url.push_str(&encode_uri_component(&path_with_filename));
        }
        let mut link = archive_org_link(
            index,
            &url,
            Some(filename.clone()),
            json_i64(filemap, "size"),
            cx,
        );
        link.properties
            .insert("filename".to_string(), Value::String(filename.clone()));
        for key in ["artist", "title", "genre"] {
            if let Some(value) = filemap.get(key).and_then(json_scalar) {
                link.properties
                    .insert(key.to_string(), Value::String(value));
            }
        }
        for key in ["crc32", "md5", "sha1"] {
            if let Some(value) = filemap.get(key).and_then(json_scalar) {
                link.properties
                    .insert(key.to_string(), Value::String(value));
            }
        }
        if let Some(value) = filemap.get("mtime").and_then(json_scalar) {
            link.properties.insert(
                "timestamp_from_api_last_modified".to_string(),
                Value::String(value),
            );
        }
        if json_string(filemap, "private").is_some_and(|value| value.eq_ignore_ascii_case("true")) {
            link.properties
                .insert("is_account_required".to_string(), Value::Bool(true));
        }
        link.properties.insert(
            "relativeDownloadFolderPath".to_string(),
            Value::String(path_to_folder.clone()),
        );
        link.properties.insert(
            "directhttp_owner".to_string(),
            Value::String("archive.org".to_string()),
        );

        let full_path = format!("{identifier}/{path_with_filename}");
        if let Some(desired) = desired_subpath_decoded.as_deref() {
            if full_path.ends_with(desired) {
                single_desired_file = Some(link.clone());
                desired_file_archive_file_count = json_i64(filemap, "filecount");
            } else if full_path.starts_with(desired) {
                desired_items.push(link.clone());
            }
        }
        if let Some(desired2) = desired_subpath_decoded2.as_deref() {
            if full_path.ends_with(desired2) {
                desired_file_archive_file_count = json_i64(filemap, "filecount");
                single_desired_file2 = Some(link.clone());
            }
        }
        selected_items.push(link);
    }

    let is_download_page = DOWNLOAD_PAGE_RE.is_match(sourceurl);
    if is_download_page {
        if let Some(desired) = desired_subpath_decoded.as_deref() {
            if let Some(single) = single_desired_file.clone() {
                if allow_archive_contents
                    && desired_file_archive_file_count.is_some_and(|count| count > 1)
                {
                    return crawl_archive_content(cx, &sourceurl_for_handling, None).await;
                }
                return Ok(vec![single]);
            }
            if let (Some(desired2), Some(single2)) = (
                desired_subpath_decoded2.as_deref(),
                single_desired_file2.clone(),
            ) {
                if desired_file_archive_file_count.is_some_and(|count| count > 1) {
                    return crawl_archive_content(cx, &sourceurl_for_handling, Some(desired2))
                        .await;
                }
                return Ok(vec![single2]);
            }
            if !desired_items.is_empty() {
                return Ok(desired_items);
            }
            /* SingleFilePathNotFoundMode default ADD_ALL: add offline placeholder plus all items. */
            let mut placeholder = new_link(
                selected_items.len(),
                &direct_http_url(sourceurl),
                PluginId::hoster("directhttp"),
                cx,
            );
            placeholder.availability = Availability::Offline;
            placeholder.properties.insert(
                "relativeDownloadFolderPath".to_string(),
                Value::String(format!("{identifier}/{desired}")),
            );
            selected_items.push(placeholder);
        }
    }
    Ok(selected_items)
}

/// Crawl a `view_archive.php` listing or the contents of an archive file URL.
async fn crawl_archive_content(
    cx: &CrawlContext,
    input: &str,
    desired_file_path: Option<&str>,
) -> Result<Vec<CrawledLink>, PluginError> {
    let mut contenturl = input.to_string();
    let desired_file_name = if let Some(path) = desired_file_path {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        let encoded = encode_uri_component(&name);
        if contenturl.ends_with(&encoded) {
            contenturl.truncate(contenturl.len() - encoded.len());
        }
        Some(name)
    } else {
        let parsed = parse_url(&contenturl)?;
        let file_param = parsed
            .query_pairs()
            .find(|(key, _)| key == "file")
            .map(|(_, value)| html_unescape(value.as_ref()));
        if file_param.is_some() {
            let remaining: Vec<(String, String)> = parsed
                .query_pairs()
                .filter(|(key, _)| key != "file")
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            let mut without_params = parsed.clone();
            without_params.set_query(None);
            let query = remaining
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{}={}",
                        encode_uri_component(key),
                        encode_uri_component(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            contenturl = format!("{without_params}?{query}");
        }
        file_param
    };
    let request_url = parse_url(&contenturl)?;
    let resp = send(cx, RequestSpec::get(request_url.clone())).await?;
    if resp.status == 403 {
        return Err(derr(
            DecrypterRetryReason::NoAccount,
            "archive.org account required",
        ));
    }
    if resp.status == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "archive.org file not found",
        ));
    }
    let final_url = resp.url.clone();
    if looks_downloadable(&resp) {
        let name = resp
            .content_disposition_filename()
            .map(|raw| super::common::sanitize_filename(&raw))
            .or_else(|| filename_from_url_str(final_url.as_str()))
            .or_else(|| filename_from_url_str(&contenturl));
        let link = archive_org_link(0, &contenturl, name, response_size(&resp), cx);
        return Ok(vec![link]);
    }
    if !is_compressed_archive_url(final_url.as_str()) {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "archive.org redirect to unsupported url",
        ));
    }
    let body = response_text(resp).await?;
    let mut results: Vec<CrawledLink> = Vec::new();
    for caps in ROW_RE.captures_iter(&body) {
        let row = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let Some(url) = ROW_URL_RE
            .captures(row)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
        else {
            continue;
        };
        let full = format!("https://archive.org{url}");
        let size = ROW_SIZE_RE
            .captures(row)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<i64>().ok());
        let mtime = ROW_DATE_RE
            .captures(row)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let mut link =
            archive_org_link(results.len(), &full, filename_from_url_str(&full), size, cx);
        if let Some(mtime) = mtime {
            link.properties
                .insert("last_modified".to_string(), Value::String(mtime));
        }
        if let Some(desired) = desired_file_name.as_deref() {
            if html_unescape(&full).ends_with(desired) {
                return Ok(vec![link]);
            }
        }
        results.push(link);
    }
    if desired_file_name.is_some() {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "archive.org desired file not found",
        ));
    }
    Ok(results)
}

async fn decrypt_inner(
    cx: &CrawlContext,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    if SEARCH_RE.is_match(contenturl) {
        crawl_beta_search(cx, contenturl, None, None, true).await?;
        return Ok(Vec::new());
    }
    if let Some(identifier) = get_identifier_from_url(contenturl) {
        return crawl_metadata_json(cx, &identifier, contenturl).await;
    }
    if is_compressed_archive_url(contenturl) {
        return crawl_archive_content(cx, contenturl, None).await;
    }
    Err(derr(
        DecrypterRetryReason::PluginDefect,
        "unsupported archive.org url",
    ))
}

#[async_trait]
impl DecrypterPlugin for ArchiveOrgCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        ARCHIVE_ORG_RES
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let url = parse_url(&input.url)?;
        let links = decrypt_inner(cx, url.as_str()).await?;
        check_cancel(cx)?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn metadata_json_enumerates_files_with_properties() {
        let plugin = ArchiveOrgCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let metadata = json!({
            "files": [
                {"name": "folder/a b.mp4", "source": "original", "size": 1234, "md5": "abc", "mtime": "1700000000"},
                {"name": "old.txt", "source": "original", "old_version": "true", "size": 10},
                {"name": "private.bin", "source": "original", "size": "99", "private": "true"}
            ],
            "metadata": {"mediatype": "movies", "title": "Testing"}
        })
        .to_string();
        harness.expect(
            Method::Get,
            "https://archive.org/metadata/demo",
            FixtureResponse::ok().text(&metadata),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://archive.org/details/demo"),
                &mut cx,
            )
            .await
            .expect("metadata");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0].url,
            "https://archive.org/download/demo/folder%2Fa%20b.mp4"
        );
        assert_eq!(links[0].name, "a b.mp4");
        assert_eq!(links[0].size, Some(1234));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0].properties.get("md5"),
            Some(&Value::String("abc".to_string()))
        );
        assert_eq!(
            links[1].url,
            "https://archive.org/download/demo/private.bin"
        );
        assert_eq!(
            links[1].properties.get("is_account_required"),
            Some(&Value::Bool(true))
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn metadata_json_filters_single_desired_file_and_folder_path() {
        let plugin = ArchiveOrgCrawler::new();
        let metadata = json!({
            "files": [
                {"name": "dir/one.txt", "source": "original", "size": 1},
                {"name": "dir/two.txt", "source": "original", "size": 2},
                {"name": "other/three.txt", "source": "original", "size": 3}
            ],
            "metadata": {"mediatype": "texts", "title": "Testing"}
        })
        .to_string();

        let single = CrawlHarness::new(plugin.id().clone());
        single.expect(
            Method::Get,
            "https://archive.org/metadata/demo",
            FixtureResponse::ok().text(&metadata),
        );
        let mut cx = single.context();
        plugin
            .decrypt(
                CryptedLink::new("https://archive.org/download/demo/dir/one.txt"),
                &mut cx,
            )
            .await
            .expect("single file");
        let links = single.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "one.txt");

        let folder = CrawlHarness::new(plugin.id().clone());
        folder.expect(
            Method::Get,
            "https://archive.org/metadata/demo",
            FixtureResponse::ok().text(&metadata),
        );
        let mut cx = folder.context();
        plugin
            .decrypt(
                CryptedLink::new("https://archive.org/download/demo/dir/"),
                &mut cx,
            )
            .await
            .expect("folder");
        let names: Vec<String> = folder.links().into_iter().map(|l| l.name).collect();
        assert_eq!(names, vec!["one.txt", "two.txt"]);
    }

    #[tokio::test]
    async fn collection_and_search_urls_use_beta_search_api_pagination() {
        let plugin = ArchiveOrgCrawler::new();
        let search = CrawlHarness::new(plugin.id().clone());
        search.expect(
            Method::Get,
            "https://archive.org/services/search/beta/page_production/?*page=1*",
            FixtureResponse::ok().text(
                &json!({
                    "response": {"body": {"hits": {
                        "total": 2,
                        "hits": [
                            {"fields": {"identifier": "item1"}},
                            {"fields": {"identifier": "item1"}}
                        ]
                    }}}
                })
                .to_string(),
            ),
        );
        let mut cx = search.context();
        plugin
            .decrypt(
                CryptedLink::new("https://archive.org/search?query=space"),
                &mut cx,
            )
            .await
            .expect("search");
        let urls: Vec<String> = search.links().into_iter().map(|l| l.url).collect();
        assert_eq!(urls, vec!["https://archive.org/download/item1"]);
        search.assert_all_consumed();

        let collection = CrawlHarness::new(plugin.id().clone());
        collection.expect(
            Method::Get,
            "https://archive.org/metadata/coll1",
            FixtureResponse::ok().text(
                &json!({
                    "files": [{"name": "x", "source": "original"}],
                    "metadata": {"mediatype": "collection"}
                })
                .to_string(),
            ),
        );
        collection.expect(
            Method::Get,
            "https://archive.org/services/search/beta/page_production/?*page_type=collection_details*",
            FixtureResponse::ok().text(
                &json!({
                    "response": {"body": {"hits": {
                        "total": 1,
                        "hits": [{"fields": {"identifier": "member1"}}]
                    }}}
                })
                .to_string(),
            ),
        );
        let mut cx = collection.context();
        plugin
            .decrypt(
                CryptedLink::new("https://archive.org/details/coll1"),
                &mut cx,
            )
            .await
            .expect("collection");
        assert_eq!(
            collection.links()[0].url,
            "https://archive.org/download/member1"
        );
        collection.assert_all_consumed();
    }

    #[tokio::test]
    async fn view_archive_listing_filters_by_file_parameter() {
        let plugin = ArchiveOrgCrawler::new();
        /* Rows embed the date/url/size fields in realistic markup. */
        let html = "<table>\
            <tr><td><span>2024-01-01 10:00</span><a href=\"/download/a.zip\">a</a><span id=\"size\">100</span></tr>\
            <tr><td><span>2024-01-02 11:30</span><a href=\"/download/b.zip\">b</a><span id=\"size\">200</span></tr>\
            </table>";
        let all = CrawlHarness::new(plugin.id().clone());
        all.expect(
            Method::Get,
            "https://a.archive.org/view_archive.php?archive=x.zip",
            FixtureResponse::ok().text(html),
        );
        let mut cx = all.context();
        plugin
            .decrypt(
                CryptedLink::new("https://a.archive.org/view_archive.php?archive=x.zip"),
                &mut cx,
            )
            .await
            .expect("archive listing");
        let urls: Vec<String> = all.links().into_iter().map(|l| l.url).collect();
        assert_eq!(
            urls,
            vec![
                "https://archive.org/download/a.zip",
                "https://archive.org/download/b.zip"
            ]
        );
        assert_eq!(all.links()[0].size, Some(100));
        all.assert_all_consumed();

        let one = CrawlHarness::new(plugin.id().clone());
        one.expect(
            Method::Get,
            "https://a.archive.org/view_archive.php?archive=x.zip",
            FixtureResponse::ok().text(html),
        );
        let mut cx = one.context();
        plugin
            .decrypt(
                CryptedLink::new("https://a.archive.org/view_archive.php?archive=x.zip&file=b.zip"),
                &mut cx,
            )
            .await
            .expect("desired file");
        let links = one.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://archive.org/download/b.zip");
        one.assert_all_consumed();

        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://a.archive.org/view_archive.php?archive=x.zip",
            FixtureResponse::ok().text(html),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new(
                    "https://a.archive.org/view_archive.php?archive=x.zip&file=absent.zip",
                ),
                &mut cx,
            )
            .await
            .expect_err("desired missing");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        missing.assert_all_consumed();
    }

    #[tokio::test]
    async fn offline_metadata_and_empty_search_errors() {
        let plugin = ArchiveOrgCrawler::new();
        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://archive.org/metadata/gone",
            FixtureResponse::ok().text(r#"{"files":[]}"#),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://archive.org/details/gone"),
                &mut cx,
            )
            .await
            .expect_err("missing item");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let empty = CrawlHarness::new(plugin.id().clone());
        empty.expect(
            Method::Get,
            "https://archive.org/services/search/beta/page_production/?*",
            FixtureResponse::ok().text(
                &json!({"response": {"body": {"hits": {"total": 0, "hits": []}}}}).to_string(),
            ),
        );
        let mut cx = empty.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://archive.org/search?query=empty"),
                &mut cx,
            )
            .await
            .expect_err("empty search");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        );
    }

    #[test]
    fn identifier_helper_matches_legacy() {
        assert_eq!(
            get_identifier_from_url("https://archive.org/details/demo").as_deref(),
            Some("demo")
        );
        assert_eq!(
            get_identifier_from_url("https://archive.org/stream/%40user").as_deref(),
            Some("@user")
        );
        assert_eq!(
            get_identifier_from_url("https://archive.org/search?query=x"),
            None
        );
    }
}
