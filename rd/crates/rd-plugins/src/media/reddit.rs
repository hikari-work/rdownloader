//! `RedditComCrawler` port (`jd/plugins/decrypter/RedditComCrawler.java`, revision 54017).
//!
//! Native JSON listing/media extraction. Legacy requires a logged-in Reddit account before any
//! JSON API request (`ACCOUNT_REQUIRED_FOR_ANY_CRAWL_ACTIVITY`, lines 130/197-198); this port
//! keeps the extraction logic and maps 401/403 responses to `NO_ACCOUNT` because the Rust
//! decrypter context has no account provider yet.

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, PluginId};
use rd_http::Method;
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use super::common::{
    check_cancel, derr, extract_http_links, filename_from_url_str, hoster_for_url, html_unescape,
    json_i64, json_string, json_walk, new_link, parse_json_text, parse_url, response_text, send,
};

/// Legacy selfhosted video annotation alternative.
pub const SELFHOSTED_VIDEO_PATTERN: &str = r"(?i)https?://v\.redd\.it/([a-z0-9]+)";
/// Full legacy combined `reddit.com` annotation body (subreddit, gallery, user).
const REDDIT_COMBINED_PATTERN: &str = r"https?://(?:(?:www|old)\.)?reddit\.com/(?:r/([\w\-]+)(/(best|hot|new|top|rising))?.*|gallery/([a-z0-9]+)|(?:user|u)/([\w\-]+)(/saved)?.*)";
/// Legacy `PATTERN_POST`.
const POST_PATTERN: &str = r"/(r|user|u)/([\w\-\.]+)/comments/([a-z0-9]+)(/([^/\?]+)/?)?";
/// Default legacy `RedditConfig` max pages for subreddit/profile crawler.
const DEFAULT_MAX_PAGES: usize = 1;
/// Legacy `maxItemsPerCall`.
const MAX_ITEMS_PER_CALL: usize = 100;

static COMBINED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(REDDIT_COMBINED_PATTERN).expect("combined reddit pattern"));
static VIDEO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(SELFHOSTED_VIDEO_PATTERN).expect("reddit video pattern"));
static POST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(POST_PATTERN).expect("reddit post pattern compiles"));
static SELFHOSTED_IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://i\.redd\.it/([a-z0-9]+)\.[A-Za-z]{2,5}")
        .expect("reddit image pattern compiles")
});
static USER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/(?:user|u)/([\w\-]+)(/saved)?.*").expect("reddit user pattern compiles")
});
static GALLERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"gallery/([a-z0-9]+)").expect("reddit gallery pattern compiles"));
static SUBREDDIT_EXTRACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/r/([\w\-]+)(/(best|hot|new|top|rising))?.*").expect("subreddit extract pattern")
});

/// Decrypter for reddit subreddit/user/post/gallery URLs.
pub struct RedditComCrawler {
    id: PluginId,
}

impl Default for RedditComCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl RedditComCrawler {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("RedditComCrawler"),
        }
    }
}

/// Manifest for `RedditComCrawler`.
pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:RedditComCrawler",
        "RedditComCrawler",
        vec![
            REDDIT_COMBINED_PATTERN.to_string(),
            SELFHOSTED_VIDEO_PATTERN.to_string(),
        ],
        PluginFeatures::IMAGE_GALLERY,
    )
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

fn can_handle_reddit(raw: &str) -> bool {
    COMBINED_RE.is_match(raw) || VIDEO_RE.is_match(raw)
}

fn format_date_ms(epoch_ms: i64) -> String {
    let days = epoch_ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn extension_from_url(raw: &str) -> String {
    let Ok(url) = Url::parse(raw) else {
        return String::new();
    };
    let Some(segment) = url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
    else {
        return String::new();
    };
    match segment.rfind('.') {
        Some(dot) if dot + 1 < segment.len() => segment[dot..].to_string(),
        _ => String::new(),
    }
}

fn server_filename_without_ext(raw: &str) -> Option<String> {
    let filename = filename_from_url_str(raw)?;
    match filename.rfind('.') {
        Some(dot) => Some(filename[..dot].to_string()),
        None => Some(filename),
    }
}

fn get_extension_from_mime(mime: &str) -> Option<String> {
    let (_, subtype) = mime.split_once('/')?;
    let subtype = subtype.trim().to_ascii_lowercase();
    if subtype.is_empty() {
        return None;
    }
    Some(if subtype == "jpg" {
        "jpeg".to_string()
    } else {
        subtype
    })
}

fn video_fallback_map(source: &Value) -> Option<Value> {
    let fallback_url = json_string(source, "fallback_url")?;
    Some(serde_json::json!({
        "fallback_url": fallback_url,
        "height": json_i64(source, "height").unwrap_or(0),
        "width": json_i64(source, "width").unwrap_or(0),
        "bitrate_kbps": json_i64(source, "bitrate_kbps").unwrap_or(0),
    }))
}

fn make_link(index: usize, raw_url: &str, plugin_id: PluginId, cx: &CrawlContext) -> CrawledLink {
    new_link(index, raw_url, plugin_id, cx)
}

fn mark_online(link: &mut CrawledLink) {
    link.availability = Availability::Online;
}

fn set_property(link: &mut CrawledLink, key: &str, value: Option<String>) {
    if let Some(value) = value.filter(|text| !text.is_empty()) {
        link.properties
            .insert(key.to_string(), Value::String(value));
    }
}

/// Extract media links from one listing response map (`data.children`).
fn crawl_listing(root: &Value, cx: &CrawlContext) -> Result<Vec<CrawledLink>, PluginError> {
    let children = json_walk(root, "data/children")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut output: Vec<CrawledLink> = Vec::new();
    let mut next_index = 0usize;
    for post in &children {
        check_cancel(cx)?;
        let kind = json_string(post, "kind").unwrap_or_default();
        if !kind.eq_ignore_ascii_case("t3") {
            continue;
        }
        let original_data = post.get("data").cloned().unwrap_or(Value::Null);
        let crosspost = original_data
            .get("crosspost_parent_list")
            .and_then(Value::as_array)
            .filter(|list| list.len() == 1)
            .and_then(|list| list.first())
            .cloned();
        let data = crosspost.unwrap_or(original_data);
        let post_id = json_string(&data, "id").unwrap_or_default();
        let author = json_string(&data, "author").unwrap_or_default();
        let created_seconds = json_i64(&data, "created").unwrap_or(0);
        let created_ms = created_seconds.saturating_mul(1000);
        let date_formatted = format_date_ms(created_ms);
        let title = json_string(&data, "title").unwrap_or_default();
        let subreddit = json_string(&data, "subreddit").unwrap_or_default();
        let permalink_path = json_string(&data, "permalink").unwrap_or_default();
        let post_text = json_string(&data, "selftext").unwrap_or_default();
        if title.is_empty() || subreddit.is_empty() {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "reddit post missing title or subreddit",
            ));
        }
        let url_slug = POST_RE
            .captures(&permalink_path)
            .and_then(|caps| caps.get(5))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| {
                derr(
                    DecrypterRetryReason::PluginDefect,
                    "reddit permalink missing slug",
                )
            })?;

        let preview = data.get("preview").cloned().unwrap_or(Value::Null);
        let reddit_video_preview = preview.get("reddit_video_preview");
        let mut video_fallback = reddit_video_preview.and_then(video_fallback_map);

        let mut selfhosted_links: Vec<CrawledLink> = Vec::new();
        let mut external_links: Vec<CrawledLink> = Vec::new();
        let mut preview_video_links: Vec<CrawledLink> = Vec::new();
        let mut added_selfhosted_video = false;

        /* Selfhosted video previews from media/secure_media. */
        for media_type in ["media", "secure_media"] {
            let media_info = data.get(media_type).and_then(Value::as_object);
            let Some(media_info) = media_info.filter(|map| !map.is_empty()) else {
                continue;
            };
            let Some(reddit_video) = media_info.get("reddit_video") else {
                continue;
            };
            let Some(hls_url) = json_string(reddit_video, "hls_url").filter(|url| !url.is_empty())
            else {
                continue;
            };
            let hls_url = html_unescape(&hls_url);
            if video_fallback.is_none() {
                video_fallback = video_fallback_map(reddit_video);
            }
            if let Some(caps) = VIDEO_RE.captures(&hls_url) {
                let video_id = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
                let raw = format!("https://v.redd.it/{video_id}");
                let mut link = make_link(next_index, &raw, hoster_for_url(&raw), cx);
                next_index += 1;
                link.properties
                    .insert("type".to_string(), Value::String("video".to_string()));
                if let Some(fallback) = &video_fallback {
                    link.properties
                        .insert("video_fallback".to_string(), fallback.clone());
                }
                mark_online(&mut link);
                preview_video_links.push(link);
                added_selfhosted_video = true;
            } else {
                let link = make_link(next_index, &hls_url, hoster_for_url(&hls_url), cx);
                next_index += 1;
                preview_video_links.push(link);
            }
            break;
        }

        /* External `url` field. */
        let maybe_external_url = json_string(&data, "url")
            .filter(|url| !url.is_empty())
            .map(|url| html_unescape(&url));
        let mut maybe_external_url = maybe_external_url;
        if let Some(raw) = maybe_external_url.as_mut() {
            if raw.starts_with('/') {
                if let Ok(base) = Url::parse("https://www.reddit.com") {
                    if let Ok(joined) = base.join(raw) {
                        *raw = joined.to_string();
                    }
                }
            }
            let is_selfhosted_image = SELFHOSTED_IMAGE_RE.is_match(raw);
            let is_selfhosted_video = VIDEO_RE.is_match(raw);
            if is_selfhosted_image || is_selfhosted_video {
                let url = raw.clone();
                let mut link = make_link(next_index, &url, hoster_for_url(&url), cx);
                next_index += 1;
                set_property(
                    &mut link,
                    "server_filename_without_ext",
                    server_filename_without_ext(&url),
                );
                if is_selfhosted_video {
                    link.properties
                        .insert("type".to_string(), Value::String("video".to_string()));
                    if let Some(fallback) = &video_fallback {
                        link.properties
                            .insert("video_fallback".to_string(), fallback.clone());
                    }
                    added_selfhosted_video = true;
                } else {
                    link.properties
                        .insert("type".to_string(), Value::String("image".to_string()));
                }
                mark_online(&mut link);
                selfhosted_links.push(link);
            } else if !can_handle_reddit(raw) {
                let raw = raw.clone();
                external_links.push(make_link(next_index, &raw, hoster_for_url(&raw), cx));
                next_index += 1;
            }
        }

        /* Preview images and gif/mp4 variants. */
        if let Some(images) = preview.get("images").and_then(Value::as_array) {
            for image in images {
                let variants = image.get("variants");
                let gif = variants
                    .and_then(|v| json_string(v, "gif/source/url"))
                    .filter(|url| !url.is_empty());
                let mp4 = variants
                    .and_then(|v| json_string(v, "mp4/source/url"))
                    .filter(|url| !url.is_empty());
                let external_is_gif = maybe_external_url
                    .as_deref()
                    .is_some_and(|url| url.to_ascii_lowercase().contains(".gif"));
                let external_is_mp4 = maybe_external_url
                    .as_deref()
                    .is_some_and(|url| url.to_ascii_lowercase().contains(".mp4"));
                if let Some(gif) = gif.filter(|_| !external_is_gif) {
                    let gif_url = direct_http_url(&html_unescape(&gif));
                    let mut link =
                        make_link(next_index, &gif_url, PluginId::hoster("directhttp"), cx);
                    next_index += 1;
                    mark_online(&mut link);
                    selfhosted_links.push(link);
                }
                if let Some(mp4) = mp4.filter(|_| !external_is_mp4) {
                    let decoded = html_unescape(&mp4);
                    let direct = direct_http_url(&decoded);
                    let mut link =
                        make_link(next_index, &direct, PluginId::hoster("directhttp"), cx);
                    next_index += 1;
                    if let Some(filename) = filename_from_url_str(&decoded) {
                        if let Some(stem) = filename.strip_suffix(".gif") {
                            link.name = format!("{stem}.gif.mp4");
                        }
                        set_property(
                            &mut link,
                            "server_filename_without_ext",
                            server_filename_without_ext(&decoded),
                        );
                    }
                    if decoded.to_ascii_lowercase().ends_with(".gif") {
                        link.properties
                            .insert("video_source".to_string(), Value::String("gif".to_string()));
                    }
                    link.properties
                        .insert("type".to_string(), Value::String("video".to_string()));
                    mark_online(&mut link);
                    selfhosted_links.push(link);
                }
            }
        }

        if let Some(video_preview) = reddit_video_preview.filter(|_| !added_selfhosted_video) {
            if let Some(hls_url) = json_string(video_preview, "hls_url") {
                if let Some(caps) = VIDEO_RE.captures(&hls_url) {
                    let video_id = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
                    let raw = format!("https://v.redd.it/{video_id}");
                    let mut link = make_link(next_index, &raw, hoster_for_url(&raw), cx);
                    next_index += 1;
                    link.properties.insert(
                        "server_filename_without_ext".to_string(),
                        Value::String(video_id.to_string()),
                    );
                    link.properties
                        .insert("type".to_string(), Value::String("video".to_string()));
                    if let Some(fallback) = &video_fallback {
                        link.properties
                            .insert("video_fallback".to_string(), fallback.clone());
                    }
                    mark_online(&mut link);
                    selfhosted_links.push(link);
                    added_selfhosted_video = true;
                } else {
                    let link = make_link(next_index, &hls_url, hoster_for_url(&hls_url), cx);
                    next_index += 1;
                    selfhosted_links.push(link);
                }
            }
        }

        /* Gallery / embedded-content branch. */
        let is_gallery = data
            .get("is_gallery")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let gallery_data = data.get("gallery_data");
        let media_metadata = data.get("media_metadata");
        let gallery_special_offline =
            is_gallery && gallery_data.is_some() && media_metadata.is_none();
        if is_gallery && gallery_data.is_some() && media_metadata.is_some() {
            let gallery_items = gallery_data
                .and_then(|gallery| gallery.get("items"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let max_items = gallery_items.len();
            let mut image_number = 1usize;
            for item in &gallery_items {
                let Some(media_id) = json_string(item, "media_id") else {
                    continue;
                };
                let media_info = media_metadata
                    .and_then(|meta| meta.get(&media_id))
                    .cloned()
                    .unwrap_or(Value::Null);
                if json_string(&media_info, "status").as_deref() != Some("valid") {
                    continue;
                }
                let Some(mime) = json_string(&media_info, "m") else {
                    continue;
                };
                let Some(extension) = get_extension_from_mime(&mime) else {
                    return Err(derr(
                        DecrypterRetryReason::PluginDefect,
                        "reddit gallery media missing mime type",
                    ));
                };
                let raw = format!("https://i.redd.it/{media_id}.{extension}");
                let mut link = make_link(next_index, &raw, hoster_for_url(&raw), cx);
                next_index += 1;
                link.properties.insert(
                    "server_filename_without_ext".to_string(),
                    Value::String(media_id.clone()),
                );
                link.properties
                    .insert("type".to_string(), Value::String("image".to_string()));
                link.properties
                    .insert("index".to_string(), Value::from(image_number));
                link.properties
                    .insert("index_max".to_string(), Value::from(max_items));
                mark_online(&mut link);
                selfhosted_links.push(link);
                image_number += 1;
            }
        } else {
            if let Some(embed_content) = data
                .get("media_embed")
                .and_then(|embed| embed.get("content"))
                .and_then(Value::as_str)
                .filter(|content| !content.is_empty())
            {
                for raw in extract_http_links(embed_content, None) {
                    external_links.push(make_link(next_index, &raw, hoster_for_url(&raw), cx));
                    next_index += 1;
                }
            }
            if !added_selfhosted_video {
                selfhosted_links.append(&mut preview_video_links);
            }
            if selfhosted_links.is_empty() {
                if let Some(images) = preview.get("images").and_then(Value::as_array) {
                    let max_items = images.len();
                    let mut image_number = 1usize;
                    for image in images {
                        let Some(best) =
                            json_string(image, "source/url").filter(|url| !url.is_empty())
                        else {
                            continue;
                        };
                        let best = best.replace("&amp;", "&");
                        let direct = direct_http_url(&best);
                        let mut link =
                            make_link(next_index, &direct, PluginId::hoster("directhttp"), cx);
                        next_index += 1;
                        link.properties
                            .insert("type".to_string(), Value::String("image".to_string()));
                        set_property(
                            &mut link,
                            "server_filename_without_ext",
                            server_filename_without_ext(&best),
                        );
                        link.properties
                            .insert("index".to_string(), Value::from(image_number));
                        link.properties
                            .insert("index_max".to_string(), Value::from(max_items));
                        mark_online(&mut link);
                        selfhosted_links.push(link);
                        image_number += 1;
                    }
                }
            }
            let removed_by_category =
                json_string(&data, "removed_by_category").filter(|value| !value.is_empty());
            let mut skipped_urls = 0usize;
            if !post_text.is_empty() && removed_by_category.is_none() {
                let urls = extract_http_links(&post_text, None);
                /* Default RedditConfig.isCrawlUrlsInsidePostText = false. */
                skipped_urls += urls.len();
                /* Default TextCrawlerMode.ALWAYS -> emit text download link. */
                let raw = format!("reddidtext://{post_id}");
                let mut link = make_link(next_index, &raw, PluginId::hoster("reddit.com"), cx);
                next_index += 1;
                link.properties
                    .insert("type".to_string(), Value::String("text".to_string()));
                link.size = Some(post_text.len() as i64);
                mark_online(&mut link);
                selfhosted_links.push(link);
            }
            if selfhosted_links.is_empty() && external_links.is_empty() && skipped_urls == 0 {
                if let Some(category) = removed_by_category {
                    let permalink_url = format!("https://reddit.com{permalink_path}");
                    let mut link = make_link(
                        next_index,
                        &permalink_url,
                        PluginId::hoster("reddit.com"),
                        cx,
                    );
                    next_index += 1;
                    link.name = format!("REMOVED_BY_{category}_{post_id}");
                    link.availability = Availability::Offline;
                    link.properties
                        .insert("postid".to_string(), Value::String(post_id.clone()));
                    selfhosted_links.push(link);
                } else if gallery_special_offline {
                    let permalink_url = format!("https://reddit.com{permalink_path}");
                    let mut link = make_link(
                        next_index,
                        &permalink_url,
                        PluginId::hoster("reddit.com"),
                        cx,
                    );
                    next_index += 1;
                    link.name = format!("EMPTY_OR_BROKEN_GALLERY_{post_id}");
                    link.availability = Availability::Offline;
                    link.properties
                        .insert("postid".to_string(), Value::String(post_id.clone()));
                    selfhosted_links.push(link);
                }
            }
        }

        /* Apply Reddit properties and the default filename scheme to selfhosted links. */
        for link in &mut selfhosted_links {
            set_property(link, "title", Some(title.clone()));
            set_property(link, "username", Some(author.clone()));
            set_property(link, "date", Some(date_formatted.clone()));
            link.properties
                .insert("date_timestamp".to_string(), Value::from(created_ms));
            set_property(link, "subreddit", Some(subreddit.clone()));
            set_property(link, "post_id", Some(post_id.clone()));
            set_property(link, "slug", Some(url_slug.clone()));
            if !post_text.is_empty() {
                set_property(link, "post_text", Some(post_text.clone()));
            }
            if link.availability == Availability::Online {
                let link_type = link
                    .properties
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let extension = if link_type.eq_ignore_ascii_case("text") {
                    ".txt".to_string()
                } else if link_type.eq_ignore_ascii_case("video") {
                    if link
                        .properties
                        .get("video_source")
                        .and_then(Value::as_str)
                        .is_some_and(|value| value.eq_ignore_ascii_case("gif"))
                    {
                        ".gif.mp4".to_string()
                    } else {
                        ".mp4".to_string()
                    }
                } else {
                    extension_from_url(&link.url)
                };
                let original_without_ext = link
                    .properties
                    .get("server_filename_without_ext")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let index_max = link
                    .properties
                    .get("index_max")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let index = link
                    .properties
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                /* Default FilenameScheme.DATE_SUBREDDIT_POSTID_SLUG. */
                let mut filename =
                    format!("{date_formatted}_{subreddit}_{post_id}_{url_slug}{extension}");
                if !original_without_ext.is_empty() && !link_type.eq_ignore_ascii_case("text") {
                    /* Original filename is not part of the default slug scheme. */
                }
                if index_max > 1 && index > 0 {
                    let width = index_max.to_string().len();
                    let ext_with_index = format!("_{index:0width$}{extension}");
                    filename = format!(
                        "{date_formatted}_{subreddit}_{post_id}_{url_slug}{ext_with_index}"
                    );
                }
                link.name = filename.clone();
                link.properties
                    .insert("crawler_filename".to_string(), Value::String(filename));
            }
        }

        output.append(&mut selfhosted_links);
        output.append(&mut external_links);
    }
    Ok(output)
}

async fn fetch_json(cx: &CrawlContext, url: Url) -> Result<Value, PluginError> {
    let resp = send(cx, RequestSpec::get(url)).await?;
    match resp.status {
        401 | 403 => Err(derr(
            DecrypterRetryReason::NoAccount,
            "reddit account required",
        )),
        404 => Err(derr(
            DecrypterRetryReason::FileNotFound,
            "reddit content not found",
        )),
        429 => Err(derr(
            DecrypterRetryReason::HostRateLimit,
            "reddit api rate limit",
        )),
        _ => {
            let body = response_text(resp).await?;
            parse_json_text(&body)
        }
    }
}

async fn crawl_pagination(
    cx: &CrawlContext,
    base_url: &str,
    sorting: Option<&str>,
    max_pages: usize,
) -> Result<(), PluginError> {
    let base = parse_url(base_url)?;
    let mut after: Option<String> = None;
    let mut visited_tokens: HashSet<String> = HashSet::new();
    let mut page = 1usize;
    loop {
        check_cancel(cx)?;
        let mut pairs: Vec<(String, String)> = base
            .query_pairs()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let set_pair = |pairs: &mut Vec<(String, String)>, key: &str, value: String| {
            pairs.retain(|(existing, _)| existing != key);
            pairs.push((key.to_string(), value));
        };
        set_pair(&mut pairs, "limit", MAX_ITEMS_PER_CALL.to_string());
        set_pair(&mut pairs, "raw_json", "1".to_string());
        set_pair(&mut pairs, "sr_detail", "1".to_string());
        if let Some(sorting) = sorting {
            set_pair(&mut pairs, "sort", sorting.to_string());
        }
        if let Some(after) = &after {
            set_pair(&mut pairs, "after", after.clone());
        }
        let query: String = pairs
            .iter()
            .map(|(key, value)| {
                format!(
                    "{}={}",
                    super::common::encode_uri_component(key),
                    super::common::encode_uri_component(value)
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        let mut url = base.clone();
        url.set_query(Some(&query));
        let root = fetch_json(cx, url).await?;
        let data = root.get("data").cloned().unwrap_or(Value::Null);
        let page_results = crawl_listing(&root, cx)?;
        let mut batch: Vec<CrawledLink> = Vec::new();
        let mut seen_urls: HashSet<String> = HashSet::new();
        for link in page_results {
            if seen_urls.insert(link.url.clone()) {
                batch.push(link);
            }
        }
        if !batch.is_empty() {
            cx.distribute(batch);
        }
        let next_token = json_string(&data, "after").filter(|value| !value.is_empty());
        let Some(next_token) = next_token else {
            break;
        };
        if !visited_tokens.insert(next_token.clone()) {
            break;
        }
        if page >= max_pages {
            break;
        }
        after = Some(next_token);
        page += 1;
    }
    Ok(())
}

async fn crawl_comments(
    cx: &CrawlContext,
    comment_id: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let url = Url::parse(&format!(
        "https://www.reddit.com/comments/{comment_id}/.json"
    ))
    .map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid reddit comment url",
        )
    })?;
    let root = fetch_json(cx, url).await?;
    let Some(entries) = root.as_array().and_then(|list| list.first()) else {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "reddit comments response malformed",
        ));
    };
    crawl_listing(entries, cx)
}

async fn crawl_subreddit(
    cx: &CrawlContext,
    contenturl: &str,
    subreddit: &str,
    sorting: Option<&str>,
) -> Result<(), PluginError> {
    let mut base = format!("https://www.reddit.com/r/{subreddit}.json");
    if let Ok(url) = Url::parse(contenturl) {
        if let Some((_, time_range)) = url.query_pairs().find(|(key, _)| key == "t") {
            base.push_str(&format!("&t={time_range}"));
        }
    }
    let sorting = sorting.unwrap_or("new");
    crawl_pagination(cx, &base, Some(sorting), DEFAULT_MAX_PAGES).await
}

async fn crawl_user(
    cx: &CrawlContext,
    contenturl: &str,
    username: &str,
) -> Result<(), PluginError> {
    let mut base = format!("https://www.reddit.com/user/{username}/submitted.json");
    let mut sorting = None;
    if let Ok(url) = Url::parse(contenturl) {
        for (key, value) in url.query_pairs() {
            if key == "t" {
                base.push_str(&format!("&t={value}"));
            } else if key == "sort" {
                sorting = Some(value.to_string());
            }
        }
    }
    crawl_pagination(cx, &base, sorting.as_deref(), DEFAULT_MAX_PAGES).await
}

async fn crawl_single_video(
    cx: &CrawlContext,
    video_id: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let url = Url::parse(&format!("https://www.reddit.com/video/{video_id}")).map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid reddit video url",
        )
    })?;
    let resp = send(
        cx,
        RequestSpec::new(Method::Get, url).follow_redirects(false),
    )
    .await?;
    let Some(location) = resp
        .header("location")
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "reddit video redirect missing",
        ));
    };
    let comment_id = POST_RE
        .captures(location)
        .and_then(|caps| caps.get(3))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| {
            derr(
                DecrypterRetryReason::FileNotFound,
                "reddit video redirect unsupported",
            )
        })?;
    crawl_comments(cx, &comment_id).await
}

async fn decrypt_inner(cx: &CrawlContext, raw_url: &str) -> Result<Vec<CrawledLink>, PluginError> {
    let parsed = parse_url(raw_url)?;
    let url = parsed.as_str().to_string();
    if let Some(caps) = VIDEO_RE.captures(&url) {
        let video_id = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        return crawl_single_video(cx, video_id).await;
    }
    if let Some(caps) = USER_RE.captures(&url) {
        let username = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        if caps.get(2).is_some() {
            /* Own saved objects require a logged-in account. */
            return Err(derr(
                DecrypterRetryReason::NoAccount,
                "reddit saved objects require an account",
            ));
        }
        crawl_user(cx, &url, username).await?;
        return Ok(Vec::new());
    }
    if let Some(caps) = POST_RE.captures(&url) {
        let comment_id = caps.get(3).map(|m| m.as_str()).unwrap_or_default();
        return crawl_comments(cx, comment_id).await;
    }
    if let Some(caps) = GALLERY_RE.captures(&url) {
        let comment_id = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        return crawl_comments(cx, comment_id).await;
    }
    if let Some(caps) = SUBREDDIT_EXTRACT_RE.captures(&url) {
        let subreddit = caps.get(1).map(|m| m.as_str()).unwrap_or_default();
        let sorting = caps.get(3).map(|m| m.as_str());
        crawl_subreddit(cx, &url, subreddit, sorting).await?;
        return Ok(Vec::new());
    }
    Err(derr(
        DecrypterRetryReason::PluginDefect,
        "unsupported reddit url",
    ))
}

#[async_trait]
impl DecrypterPlugin for RedditComCrawler {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::IMAGE_GALLERY
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        can_handle_reddit(url.as_str())
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let links = decrypt_inner(cx, input.url.trim()).await?;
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

    use super::*;

    fn listing(posts: Vec<Value>) -> Value {
        serde_json::json!({"data": {"children": posts}})
    }

    fn post(data: Value) -> Value {
        serde_json::json!({"kind": "t3", "data": data})
    }

    #[tokio::test]
    async fn comment_listing_extracts_selfhosted_gallery_video_and_text() {
        let plugin = RedditComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let body = serde_json::json!([
            listing(vec![
                post(serde_json::json!({
                    "id": "gallery1",
                    "author": "tester",
                    "created": 1704067200,
                    "title": "Gallery Post",
                    "subreddit": "pics",
                    "permalink": "/r/pics/comments/gallery1/gallery-post/",
                    "url": "https://www.reddit.com/gallery/gallery1",
                    "is_gallery": true,
                    "gallery_data": {"items": [
                        {"media_id": "m1", "caption": "first"},
                        {"media_id": "m2"}
                    ]},
                    "media_metadata": {
                        "m1": {"status": "valid", "m": "image/jpeg"},
                        "m2": {"status": "valid", "m": "image/png"}
                    }
                })),
                post(serde_json::json!({
                    "id": "video1",
                    "author": "tester",
                    "created": 1704067200,
                    "title": "Video Post",
                    "subreddit": "videos",
                    "permalink": "/r/videos/comments/video1/video-post/",
                    "url": "https://v.redd.it/vid123",
                    "media": {"reddit_video": {
                        "hls_url": "https://v.redd.it/vid123/HLSPlaylist.m3u8",
                        "fallback_url": "https://v.redd.it/vid123/DASH_720.mp4",
                        "height": 720, "width": 1280, "bitrate_kbps": 2400
                    }}
                })),
                post(serde_json::json!({
                    "id": "text1",
                    "author": "writer",
                    "created": 1704067200,
                    "title": "Text Post",
                    "subreddit": "self",
                    "permalink": "/r/self/comments/text1/text-post/",
                    "url": "https://www.reddit.com/r/self/comments/text1/text-post/",
                    "selftext": "hello https://example.test/link"
                }))
            ]),
            {"data": {"children": []}}
        ])
        .to_string();
        harness.expect(
            Method::Get,
            "https://www.reddit.com/comments/gallery1/.json",
            FixtureResponse::ok().text(&body),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.reddit.com/r/pics/comments/gallery1/gallery-post/"),
                &mut cx,
            )
            .await
            .expect("comments listing");
        let links = harness.links();
        let urls: Vec<&str> = links.iter().map(|link| link.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://i.redd.it/m1.jpeg",
                "https://i.redd.it/m2.png",
                "https://v.redd.it/vid123",
                "reddidtext://text1",
            ]
        );
        assert_eq!(
            links[0].name,
            "2024-01-01_pics_gallery1_gallery-post_1.jpeg"
        );
        assert_eq!(
            links[0].properties.get("type"),
            Some(&Value::String("image".to_string()))
        );
        assert_eq!(links[0].properties.get("index_max"), Some(&Value::from(2)));
        assert_eq!(
            links[1].properties.get("crawler_filename"),
            Some(&Value::String(
                "2024-01-01_pics_gallery1_gallery-post_2.png".to_string()
            ))
        );
        assert_eq!(links[2].name, "2024-01-01_videos_video1_video-post.mp4");
        assert!(links[2].properties.contains_key("video_fallback"));
        assert_eq!(
            links[3].size,
            Some("hello https://example.test/link".len() as i64)
        );
        assert_eq!(links[3].name, "2024-01-01_self_text1_text-post.txt");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn subreddit_pagination_streams_unique_posts() {
        let plugin = RedditComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let page1 = serde_json::json!({
            "data": {
                "after": "t3_next",
                "children": [post(serde_json::json!({
                    "id": "p1",
                    "author": "a",
                    "created": 1704067200,
                    "title": "One",
                    "subreddit": "aww",
                    "permalink": "/r/aww/comments/p1/one/",
                    "url": "https://example.test/one.jpg"
                }))]
            }
        })
        .to_string();
        harness.expect(
            Method::Get,
            "https://www.reddit.com/r/aww.json?*",
            FixtureResponse::ok().text(&page1),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://www.reddit.com/r/aww"), &mut cx)
            .await
            .expect("subreddit page");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/one.jpg");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn account_required_and_missing_post_errors() {
        let plugin = RedditComCrawler::new();
        let saved = CrawlHarness::new(plugin.id().clone());
        let mut cx = saved.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.reddit.com/u/tester/saved"),
                &mut cx,
            )
            .await
            .expect_err("saved requires account");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        );

        let forbidden = CrawlHarness::new(plugin.id().clone());
        forbidden.expect(
            Method::Get,
            "https://www.reddit.com/comments/abc/.json",
            FixtureResponse::new(403).text("blocked"),
        );
        let mut cx = forbidden.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.reddit.com/r/pics/comments/abc/title/"),
                &mut cx,
            )
            .await
            .expect_err("403");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        );

        let missing = CrawlHarness::new(plugin.id().clone());
        missing.expect(
            Method::Get,
            "https://www.reddit.com/comments/gone/.json",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.reddit.com/r/pics/comments/gone/title/"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[tokio::test]
    async fn selfhosted_video_redirect_resolves_comment_id() {
        let plugin = RedditComCrawler::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        harness.expect(
            Method::Get,
            "https://www.reddit.com/video/vid123",
            FixtureResponse::new(302)
                .location("https://www.reddit.com/r/videos/comments/abc123/title/"),
        );
        let body = serde_json::json!([
            listing(vec![post(serde_json::json!({
                "id": "abc123",
                "author": "a",
                "created": 1704067200,
                "title": "Title",
                "subreddit": "videos",
                "permalink": "/r/videos/comments/abc123/title/",
                "url": "https://example.test/video.mp4"
            }))]),
            {"data": {"children": []}}
        ])
        .to_string();
        harness.expect(
            Method::Get,
            "https://www.reddit.com/comments/abc123/.json",
            FixtureResponse::ok().text(&body),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://v.redd.it/vid123"), &mut cx)
            .await
            .expect("video redirect");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/video.mp4");
        harness.assert_all_consumed();
    }

    #[test]
    fn date_formatter_matches_utc_dates() {
        assert_eq!(format_date_ms(0), "1970-01-01");
        assert_eq!(format_date_ms(1_704_067_200_000), "2024-01-01");
        assert_eq!(format_date_ms(1_735_689_600_000), "2025-01-01");
    }
}
