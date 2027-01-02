//! `SoundCloudComDecrypter` port (`jd/plugins/decrypter/SoundCloudComDecrypter.java`,
//! revision 53829) with the public client_id/app-version discovery from
//! `jd/plugins/hoster/SoundcloudCom.java` (revision 53515).

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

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
    check_cancel, derr, encode_uri_component, hoster_for_url, html_unescape, json_i64, json_scalar,
    json_string, new_link, parse_json_text, parse_url, response_text, send,
};

/// Legacy `SoundCloudComDecrypter` URL pattern.
pub const SOUNDCLOUD_PATTERN: &str = r#"https?://((?:www\.|m\.)?soundcloud\.com/[^<>"']+(?:\?format=html\&page=\d+|\?page=\d+)?|api\.soundcloud\.com/tracks/\d+(?:\?secret_token=[A-Za-z0-9\-_]+)?|api\.soundcloud\.com/playlists/\d+(?:\?|.*?\&)secret_token=[A-Za-z0-9\-_]+)"#;

const API_BASEV2: &str = "https://api-v2.soundcloud.com";
const API_BASE: &str = "https://api.soundcloud.com";
const SOUNDCLOUD_HOME: &str = "https://soundcloud.com/";
const MAX_ITEMS_PER_CALL: usize = 200;
const MAX_SET_TRACK_IDS_PER_REQUEST: usize = 50;

static INVALID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/(tour|signup|logout|login|premium|messages|settings|imprint|community\-guidelines|videos|terms\-of\-use|sounds|jobs|press|mobile|#?search|upload|people|dashboard|#/)($|/.*?)").expect("invalid url regex")
});
static API_PLAYLIST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://(www\.|m\.)?api\.soundcloud\.com/playlists/\d+(?:\?|.*?&)secret_token=[A-Za-z0-9\-_]+").expect("api playlist regex")
});
static SINGLE_SET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/sets/([A-Za-z0-9\-_]+)")
        .expect("single set regex")
});
static USER_SETS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/sets").expect("user sets regex")
});
static USER_IN_PLAYLIST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/([A-Za-z0-9\-_]+)/sets")
        .expect("user in playlist regex")
});
static USER_LIKES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/likes").expect("user likes regex")
});
static USER_LIKES_SELF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)https?://[^/]+/you/likes").expect("user likes self regex"));
static USER_SETS_SELF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)https?://[^/]+/you/sets").expect("user sets self regex"));
static USER_TRACKS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/tracks").expect("user tracks regex")
});
static USER_POPULAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/popular-tracks").expect("user popular regex")
});
static USER_ALBUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/albums").expect("user albums regex")
});
static USER_REPOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/([A-Za-z0-9\-_]+)/repost").expect("user repost regex")
});
static GROUPS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/groups/([A-Za-z0-9\-_]+)").expect("groups regex")
});
static SET_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/[^/]+/sets/[^/]+/s-([A-Za-z0-9]+)$").expect("set secret regex")
});
static MOBILE_FB_SHARE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)https?://[^/]+/[A-Za-z0-9\-_]+/[A-Za-z0-9\-_]+\?fb_action_ids=.+")
        .expect("mobile fb share regex")
});
static FB_TRACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)soundcloud\.com/([A-Za-z0-9\-_]+/[A-Za-z0-9\-_]+)").expect("fb track regex")
});
static LIST_TRACKS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i).*?soundcloud\.com/[a-z\-_0-9]+/(tracks|favorites)(\?page=\d+)?")
        .expect("list tracks regex")
});
static LIST_GROUPS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[^?]+/groups/.*").expect("list groups regex"));
static LIST_SETS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[^?]+/sets.*").expect("list sets regex"));
static SINGLE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i).*?soundcloud\.com(/[A-Za-z\-_0-9]+){2,3}/?(\?.+)?")
        .expect("single path regex")
});
static USERNAME_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https?://[^/]+/([^/\?#]+)").expect("username url regex"));
static STREAM_SECRET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"secret_token=([A-Za-z0-9\-_]+)").expect("stream secret regex"));
static OFFSET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"offset=([^&]+)").expect("offset regex"));
static SC_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"window\.__sc_version\s*=\s*"(\d+)""#).expect("sc version regex")
});
static APP_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<script\b[^>]*\bsrc\s*=\s*["']([^"']*/app-[^>"']*\.js)["']"#)
        .expect("app script regex")
});
static CLIENT_ID_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Legacy pattern used a quote backreference (`\1`), unsupported by Rust `regex`.
    Regex::new(r#"[^a-zA-Z0-9_-]+client_id\s*:\s*["']([a-zA-Z0-9]+)["']"#)
        .expect("client id script regex")
});
static CLIENT_ID_GENERIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"client_id\s*:\s*"([a-zA-Z0-9]+)""#).expect("client id generic regex")
});
static ASSET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(https?://[a-z0-9\-]+\.sndcdn\.com/assets/[^"]*?\.js)"#).expect("asset regex")
});

/// Cached public SoundCloud API credentials.
#[derive(Debug, Clone)]
struct Credentials {
    client_id: String,
    app_version: String,
}

/// Decrypter for SoundCloud tracks, sets, users, likes and groups.
pub struct SoundCloudComDecrypter {
    id: PluginId,
    creds: Mutex<Option<Credentials>>,
}

impl Default for SoundCloudComDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl SoundCloudComDecrypter {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("SoundCloudComDecrypter"),
            creds: Mutex::new(None),
        }
    }

    async fn credentials(&self, cx: &CrawlContext) -> Result<Credentials, PluginError> {
        if let Some(creds) = self
            .creds
            .lock()
            .expect("soundcloud credentials lock poisoned")
            .clone()
        {
            return Ok(creds);
        }
        let home = parse_url(SOUNDCLOUD_HOME)?;
        let resp = send(cx, RequestSpec::get(home.clone())).await?;
        let main_body = response_text(resp).await?;
        let app_version = SC_VERSION_RE
            .captures(&main_body)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| {
                derr(
                    DecrypterRetryReason::PluginDefect,
                    "soundcloud page missing __sc_version",
                )
            })?;
        let mut client_id: Option<String> = None;
        if let Some(script) = APP_SCRIPT_RE
            .captures(&main_body)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
        {
            if let Ok(url) = home.join(&script) {
                check_cancel(cx)?;
                let resp = send(cx, RequestSpec::get(url)).await?;
                let js = response_text(resp).await?;
                client_id = CLIENT_ID_SCRIPT_RE
                    .captures(&js)
                    .and_then(|caps| caps.get(1))
                    .map(|m| m.as_str().to_string());
            }
        }
        if client_id.is_none() {
            let mut seen = HashSet::new();
            for caps in ASSET_RE.captures_iter(&main_body) {
                let Some(raw) = caps.get(1) else { continue };
                let asset = raw.as_str().to_string();
                if !seen.insert(asset.clone()) {
                    continue;
                }
                let Ok(url) = home.join(&asset) else {
                    continue;
                };
                check_cancel(cx)?;
                let resp = send(cx, RequestSpec::get(url)).await?;
                let js = response_text(resp).await?;
                if let Some(found) = CLIENT_ID_GENERIC_RE
                    .captures(&js)
                    .and_then(|caps| caps.get(1))
                    .map(|m| m.as_str().to_string())
                {
                    client_id = Some(found);
                    break;
                }
            }
        }
        let Some(client_id) = client_id else {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "failed to find soundcloud client_id",
            ));
        };
        let creds = Credentials {
            client_id,
            app_version,
        };
        *self
            .creds
            .lock()
            .expect("soundcloud credentials lock poisoned") = Some(creds.clone());
        Ok(creds)
    }
}

pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:SoundCloudComDecrypter",
        "SoundCloudComDecrypter",
        vec![SOUNDCLOUD_PATTERN.to_string()],
        PluginFeatures::AUDIO_STREAMING,
    )
}

/// Legacy `getContentURL` normalization.
fn content_url(raw: &str) -> String {
    let mut url = raw.split('#').next().unwrap_or(raw).trim().to_string();
    if url.ends_with('/') {
        url.pop();
    }
    if url
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        url = format!("https://{}", &url[7..]);
    }
    url = url.replace("/download", "").replace('\\', "");
    if let Some(rest) = url
        .strip_prefix("https://www.")
        .or_else(|| url.strip_prefix("https://m."))
    {
        url = format!("https://{rest}");
    }
    if MOBILE_FB_SHARE_RE.is_match(&url) {
        let decoded = html_unescape(&url);
        if let Some(caps) = FB_TRACK_RE.captures(&decoded) {
            if let Some(track) = caps.get(1) {
                url = format!("https://soundcloud.com/{}", track.as_str());
            }
        }
    }
    url
}

fn is_list(url: &str) -> bool {
    let is_known_list = LIST_TRACKS_RE.is_match(url)
        || LIST_GROUPS_RE.is_match(url)
        || LIST_SETS_RE.is_match(url)
        || USER_LIKES_RE.is_match(url)
        || USER_REPOST_RE.is_match(url)
        || USER_TRACKS_RE.is_match(url)
        || USER_ALBUMS_RE.is_match(url)
        || USER_POPULAR_RE.is_match(url)
        || API_PLAYLIST_RE.is_match(url);
    is_known_list || !SINGLE_PATH_RE.is_match(url)
}

fn is_user_sets(url: &str) -> bool {
    USER_SETS_RE
        .captures(url)
        .and_then(|caps| caps.get(1))
        .is_some_and(|m| !m.as_str().eq_ignore_ascii_case("you"))
}

async fn api_json(cx: &CrawlContext, url: &str) -> Result<Value, PluginError> {
    let parsed = Url::parse(url).map_err(|_| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "invalid soundcloud api url",
        )
    })?;
    let resp = send(cx, RequestSpec::get(parsed)).await?;
    match resp.status {
        401 => Err(derr(
            DecrypterRetryReason::Host,
            "soundcloud api unauthorized",
        )),
        403 => Err(derr(
            DecrypterRetryReason::NoAccount,
            "soundcloud api forbidden",
        )),
        404 => Err(derr(
            DecrypterRetryReason::FileNotFound,
            "soundcloud resource not found",
        )),
        429 => Err(derr(
            DecrypterRetryReason::HostRateLimit,
            "soundcloud api rate limit",
        )),
        _ => {
            let body = response_text(resp).await?;
            if body.contains("\"404 - Not Found\"") {
                return Err(derr(
                    DecrypterRetryReason::FileNotFound,
                    "soundcloud resource not found",
                ));
            }
            parse_json_text(&body)
        }
    }
}

async fn resolve(cx: &CrawlContext, creds: &Credentials, url: &str) -> Result<Value, PluginError> {
    let request = format!(
        "{API_BASEV2}/resolve?url={}&_status_code_map%5B302%5D=10&_status_format=json&client_id={}",
        encode_uri_component(url),
        creds.client_id
    );
    api_json(cx, &request).await
}

fn parse_file_info(link: &mut CrawledLink, track: &Value, creds: &Credentials) {
    let title = json_string(track, "title").unwrap_or_default();
    let user = track.get("user").cloned().unwrap_or(Value::Null);
    let user_permalink = json_string(&user, "permalink");
    let username = json_string(&user, "username");
    let stream_url = json_string(track, "stream_url");
    let secret_token = stream_url
        .as_deref()
        .and_then(|url| {
            STREAM_SECRET_RE
                .captures(url)
                .and_then(|caps| caps.get(1))
                .map(|m| m.as_str().to_string())
        })
        .or_else(|| json_string(track, "secret_token"));
    let id = json_scalar(track.get("id").unwrap_or(&Value::Null)).unwrap_or_default();
    let duration = json_i64(track, "duration");
    let download_url = json_string(track, "download_url");
    if let Some(url) = download_url.filter(|url| !url.is_empty()) {
        link.properties.insert(
            "directurl".to_string(),
            Value::String(format!("{url}?client_id={}", creds.client_id)),
        );
    }
    if let Some(username) = username.filter(|value| !value.is_empty()) {
        link.properties
            .insert("channel".to_string(), Value::String(username));
    }
    link.properties
        .insert("plainfilename".to_string(), Value::String(title.clone()));
    if let Some(created_at) = json_string(track, "created_at") {
        link.properties
            .insert("originaldate".to_string(), Value::String(created_at));
    }
    if !id.is_empty() {
        link.properties
            .insert("track_id".to_string(), Value::String(id));
    }
    if let Some(token) = secret_token.filter(|value| !value.is_empty()) {
        link.properties
            .insert("secret_token_v2".to_string(), Value::String(token));
    }
    if let Some(permalink) = user_permalink.filter(|value| !value.is_empty()) {
        link.properties
            .insert("url_username".to_string(), Value::String(permalink));
    }
    if let Some(duration) = duration {
        link.properties
            .insert("duration_seconds".to_string(), Value::from(duration));
    }
    if let Some(state) = json_string(track, "state") {
        link.properties
            .insert("state".to_string(), Value::String(state));
    }
    link.properties.insert(
        "client_id".to_string(),
        Value::String(creds.client_id.clone()),
    );
    link.properties.insert(
        "app_version".to_string(),
        Value::String(creds.app_version.clone()),
    );
    if let Some(authorization) =
        json_string(track, "track_authorization").filter(|value| !value.is_empty())
    {
        link.properties.insert(
            "track_authorization".to_string(),
            Value::String(authorization),
        );
    }
    if !title.is_empty() {
        link.availability = Availability::Online;
    }
}

fn make_track_links(
    cx: &CrawlContext,
    creds: &Credentials,
    track: &Value,
    playlist_position: Option<i64>,
    playlist_id: Option<&str>,
    start_index: usize,
) -> Result<Vec<CrawledLink>, PluginError> {
    let permalink_url = json_string(track, "permalink_url").ok_or_else(|| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "soundcloud track missing permalink_url",
        )
    })?;
    let raw = permalink_url.replace("soundcloud", "soundclouddecrypted");
    let mut link = new_link(start_index, &raw, hoster_for_url(&raw), cx);
    if let Some(position) = playlist_position {
        link.properties
            .insert("setsposition".to_string(), Value::from(position));
    }
    if let Some(playlist_id) = playlist_id {
        link.properties.insert(
            "playlist_id".to_string(),
            Value::String(playlist_id.to_string()),
        );
    }
    parse_file_info(&mut link, track, creds);
    if let Some(title) = json_string(track, "title") {
        if !title.is_empty() {
            link.name = title;
        }
    }
    Ok(vec![link])
}

async fn crawl_single_track(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let trackmap = resolve(cx, creds, contenturl).await?;
    let trackmap = ensure_track_object(&trackmap)?;
    make_track_links(cx, creds, &trackmap, None, None, 0)
}

fn ensure_track_object(value: &Value) -> Result<Value, PluginError> {
    if value.is_object() {
        Ok(value.clone())
    } else {
        Err(derr(
            DecrypterRetryReason::PluginDefect,
            "soundcloud expected json object",
        ))
    }
}

async fn crawl_set(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let mut playlist_secret_token = SET_SECRET_RE
        .captures(contenturl)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string());
    if playlist_secret_token.is_none() && API_PLAYLIST_RE.is_match(contenturl) {
        if let Ok(url) = Url::parse(contenturl) {
            playlist_secret_token = url
                .query_pairs()
                .find(|(key, _)| key == "secret_token")
                .map(|(_, value)| value.to_string());
        }
    }
    let entries = resolve(cx, creds, contenturl).await?;
    let playlist_id = json_scalar(entries.get("id").unwrap_or(&Value::Null)).unwrap_or_default();
    let playlist_uri = json_string(&entries, "uri").unwrap_or_default();
    let created_at = json_string(&entries, "created_at").unwrap_or_default();
    if playlist_uri.is_empty() || playlist_id.is_empty() || created_at.is_empty() {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "soundcloud playlist metadata incomplete",
        ));
    }
    let mut query: Vec<(String, String)> = vec![
        ("representation".to_string(), "full".to_string()),
        ("client_id".to_string(), creds.client_id.clone()),
        ("app_version".to_string(), creds.app_version.clone()),
        ("format".to_string(), "json".to_string()),
    ];
    if let Some(token) = &playlist_secret_token {
        query.push(("secret_token".to_string(), token.clone()));
    }
    let query_string: String = query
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
    let playlistmap = api_json(
        cx,
        &format!("{API_BASEV2}/playlists/{playlist_id}?{query_string}"),
    )
    .await?;
    let tracks_value = playlistmap.get("tracks");
    let tracks = match tracks_value.and_then(Value::as_array) {
        Some(tracks) if !tracks.is_empty() => tracks.clone(),
        Some(_) => {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "soundcloud playlist empty or geo blocked",
            ));
        }
        None => {
            if json_scalar(playlistmap.get("duration").unwrap_or(&Value::Null)).as_deref()
                == Some("0")
            {
                return Err(derr(
                    DecrypterRetryReason::FileNotFound,
                    "soundcloud playlist not found",
                ));
            }
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "soundcloud playlist missing tracks",
            ));
        }
    };
    let mut track_items_found: Vec<Value> = Vec::new();
    let mut track_ids_for_pagination: Vec<String> = Vec::new();
    let mut force_items_to_queue = false;
    for item in &tracks {
        let Some(track_id) = json_scalar(item.get("id").unwrap_or(&Value::Null)) else {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "soundcloud playlist track missing id",
            ));
        };
        if track_id.is_empty() {
            return Err(derr(
                DecrypterRetryReason::PluginDefect,
                "soundcloud playlist track missing id",
            ));
        }
        let has_permalink = item.get("permalink").is_some_and(|value| !value.is_null());
        if !has_permalink || force_items_to_queue {
            force_items_to_queue = true;
            track_ids_for_pagination.push(track_id);
        } else {
            track_items_found.push(item.clone());
        }
    }
    if !track_ids_for_pagination.is_empty() {
        let mut unsorted: Vec<Value> = Vec::new();
        for chunk in track_ids_for_pagination.chunks(MAX_SET_TRACK_IDS_PER_REQUEST) {
            check_cancel(cx)?;
            let ids = chunk.join(",");
            let mut query: Vec<(String, String)> = vec![
                ("playlistId".to_string(), playlist_id.clone()),
                ("ids".to_string(), ids),
                ("client_id".to_string(), creds.client_id.clone()),
                ("app_version".to_string(), creds.app_version.clone()),
                ("format".to_string(), "json".to_string()),
            ];
            if let Some(token) = &playlist_secret_token {
                query.push(("playlistSecretToken".to_string(), token.clone()));
            }
            let query_string: String = query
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
            let response = api_json(cx, &format!("{API_BASEV2}/tracks?{query_string}")).await?;
            if let Some(array) = response.as_array() {
                unsorted.extend(array.iter().cloned());
            }
        }
        for sorted_id in &track_ids_for_pagination {
            if let Some(found) = unsorted.iter().find(|track| {
                json_scalar(track.get("id").unwrap_or(&Value::Null)).as_deref()
                    == Some(sorted_id.as_str())
            }) {
                track_items_found.push(found.clone());
            }
        }
    }
    let mut results = Vec::new();
    for (counter, track) in track_items_found.iter().enumerate() {
        check_cancel(cx)?;
        let mut links = make_track_links(
            cx,
            creds,
            track,
            Some(counter as i64 + 1),
            Some(&playlist_id),
            results.len(),
        )?;
        results.append(&mut links);
    }
    Ok(results)
}

fn process_tracklist(
    cx: &CrawlContext,
    creds: &Credentials,
    items: &[Value],
    start_index: usize,
) -> Result<Vec<CrawledLink>, PluginError> {
    let mut results = Vec::new();
    for item in items {
        check_cancel(cx)?;
        let trackmap = item.get("track").filter(|value| !value.is_null());
        let playlist = item.get("playlist").filter(|value| !value.is_null());
        let kind = json_string(item, "type")
            .filter(|value| !value.is_empty())
            .or_else(|| json_string(item, "kind").filter(|value| !value.is_empty()))
            .unwrap_or_default();
        if let Some(playlist) = playlist {
            let user = playlist.get("user").cloned().unwrap_or(Value::Null);
            let user_permalink = json_string(&user, "permalink").unwrap_or_default();
            let permalink = json_string(playlist, "permalink").unwrap_or_default();
            let raw = format!("https://soundcloud.com/{user_permalink}/sets/{permalink}");
            results.push(new_link(
                start_index + results.len(),
                &raw,
                hoster_for_url(&raw),
                cx,
            ));
        } else if kind.eq_ignore_ascii_case("playlist-repost")
            || kind.eq_ignore_ascii_case("playlist")
        {
            let Some(raw) = json_string(item, "permalink_url") else {
                return Err(derr(
                    DecrypterRetryReason::PluginDefect,
                    "soundcloud playlist entry missing permalink_url",
                ));
            };
            results.push(new_link(
                start_index + results.len(),
                &raw,
                hoster_for_url(&raw),
                cx,
            ));
        } else {
            let track = match trackmap {
                Some(track) => track.clone(),
                None if item.get("permalink_url").is_some() => item.clone(),
                None => {
                    return Err(derr(
                        DecrypterRetryReason::PluginDefect,
                        "soundcloud track entry missing track data",
                    ));
                }
            };
            let mut links =
                make_track_links(cx, creds, &track, None, None, start_index + results.len())?;
            results.append(&mut links);
        }
    }
    Ok(results)
}

fn collection_items(data: &Value) -> Vec<Value> {
    data.get("collection")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

async fn crawl_user(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    if USER_LIKES_SELF_RE.is_match(contenturl) || USER_SETS_SELF_RE.is_match(contenturl) {
        return Err(derr(
            DecrypterRetryReason::NoAccount,
            "soundcloud own likes require an account",
        ));
    }
    let Some(username) = USERNAME_URL_RE
        .captures(contenturl)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
    else {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "soundcloud user url missing username",
        ));
    };
    let user = resolve(cx, creds, &format!("https://soundcloud.com/{username}")).await?;
    let Some(user_id) = json_scalar(user.get("id").unwrap_or(&Value::Null)) else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "soundcloud user not found",
        ));
    };
    if user_id.is_empty() {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "soundcloud user not found",
        ));
    }
    let url_base = if USER_REPOST_RE.is_match(contenturl) {
        format!("{API_BASEV2}/stream/users/{user_id}/reposts")
    } else if USER_LIKES_RE.is_match(contenturl) {
        format!("{API_BASEV2}/users/{user_id}/likes")
    } else if USER_TRACKS_RE.is_match(contenturl) {
        format!("{API_BASEV2}/users/{user_id}/tracks")
    } else if USER_POPULAR_RE.is_match(contenturl) {
        format!("{API_BASEV2}/users/{user_id}/toptracks")
    } else if USER_ALBUMS_RE.is_match(contenturl) {
        format!("{API_BASEV2}/users/{user_id}/albums")
    } else if USER_SETS_RE.is_match(contenturl) {
        format!("{API_BASEV2}/users/{user_id}/playlists_without_albums")
    } else {
        format!("{API_BASEV2}/stream/users/{user_id}")
    };
    let mut offset = "0".to_string();
    let mut seen_offsets = HashSet::new();
    let mut results: Vec<CrawledLink> = Vec::new();
    loop {
        check_cancel(cx)?;
        let request = format!(
            "{url_base}?client_id={}&linked_partitioning=1&app_version={}&limit={MAX_ITEMS_PER_CALL}&offset={offset}",
            creds.client_id, creds.app_version
        );
        let data = api_json(cx, &request).await?;
        let collection = collection_items(&data);
        if collection.is_empty() {
            break;
        }
        let mut page_links = process_tracklist(cx, creds, &collection, results.len())?;
        results.append(&mut page_links);
        let Some(next_href) = json_string(&data, "next_href").filter(|value| !value.is_empty())
        else {
            break;
        };
        let Some(next_offset) = OFFSET_RE
            .captures(&next_href)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
        else {
            break;
        };
        if !seen_offsets.insert(next_offset.clone()) {
            break;
        }
        offset = next_offset;
    }
    Ok(results)
}

async fn crawl_user_in_playlists(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let user = resolve(cx, creds, contenturl).await?;
    let Some(user_id) =
        json_scalar(user.get("id").unwrap_or(&Value::Null)).filter(|id| !id.is_empty())
    else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "soundcloud user not found",
        ));
    };
    let max_entries = 5usize;
    let mut page = 1usize;
    let mut offset = 0usize;
    let mut results = Vec::new();
    loop {
        check_cancel(cx)?;
        let request = format!(
            "{API_BASE}/tracks/{user_id}/playlists?limit={max_entries}&linked_partitioning=1&offset={offset}&order=favorited_at&page_number={page}&page_size={max_entries}&client_id={}",
            creds.client_id
        );
        let data = api_json(cx, &request).await?;
        let collection = collection_items(&data);
        if collection.is_empty() {
            break;
        }
        let mut page_links = process_tracklist(cx, creds, &collection, results.len())?;
        results.append(&mut page_links);
        if collection.len() < max_entries {
            break;
        }
        page += 1;
        offset += collection.len();
    }
    Ok(results)
}

async fn crawl_groups(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    if !GROUPS_RE.is_match(contenturl) {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "invalid soundcloud group url",
        ));
    }
    let data = resolve(cx, creds, contenturl).await?;
    let Some(group_id) =
        json_scalar(data.get("id").unwrap_or(&Value::Null)).filter(|id| !id.is_empty())
    else {
        return Err(derr(
            DecrypterRetryReason::PluginDefect,
            "soundcloud group missing id",
        ));
    };
    let max_entries = 100usize;
    let mut offset = 0usize;
    let mut results = Vec::new();
    loop {
        check_cancel(cx)?;
        let request = format!(
            "{API_BASE}/groups/{group_id}/tracks?app_version={}&client_id={}&limit={max_entries}&linked_partitioning=1&offset={offset}&order=approved_at",
            creds.app_version, creds.client_id
        );
        let data = api_json(cx, &request).await?;
        let collection = collection_items(&data);
        if collection.is_empty() {
            break;
        }
        let mut page_links = process_tracklist(cx, creds, &collection, results.len())?;
        results.append(&mut page_links);
        if collection.len() < max_entries {
            break;
        }
        offset += collection.len();
    }
    Ok(results)
}

async fn decrypt_inner(
    cx: &CrawlContext,
    creds: &Credentials,
    contenturl: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    if is_list(contenturl) {
        if SINGLE_SET_RE.is_match(contenturl) || API_PLAYLIST_RE.is_match(contenturl) {
            crawl_set(cx, creds, contenturl).await
        } else if is_user_sets(contenturl) {
            crawl_user(cx, creds, contenturl).await
        } else if USER_IN_PLAYLIST_RE.is_match(contenturl) {
            crawl_user_in_playlists(cx, creds, contenturl).await
        } else if GROUPS_RE.is_match(contenturl) {
            crawl_groups(cx, creds, contenturl).await
        } else {
            crawl_user(cx, creds, contenturl).await
        }
    } else {
        crawl_single_track(cx, creds, contenturl).await
    }
}

#[async_trait]
impl DecrypterPlugin for SoundCloudComDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::AUDIO_STREAMING
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        if INVALID_RE.is_match(&input.url) {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "unsupported soundcloud page",
            ));
        }
        let contenturl = content_url(&input.url);
        let creds = self.credentials(cx).await?;
        let links = decrypt_inner(cx, &creds, &contenturl).await?;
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

    fn expect_credentials(harness: &CrawlHarness) {
        harness.expect(
            Method::Get,
            "https://soundcloud.com/",
            FixtureResponse::ok().text(
                r#"<html><script src="https://a-v2.sndcdn.com/assets/app-123456.js"></script><script>window.__sc_version = "1700000000";</script></html>"#,
            ),
        );
        harness.expect(
            Method::Get,
            "https://a-v2.sndcdn.com/assets/app-123456.js",
            FixtureResponse::ok().text(r#"{client_id:"abc123clientid"}"#),
        );
    }

    fn track_json(id: u64, title: &str) -> Value {
        serde_json::json!({
            "id": id,
            "title": title,
            "permalink": format!("song-{id}"),
            "permalink_url": format!("https://soundcloud.com/user/song-{id}"),
            "created_at": "2024-01-01T00:00:00Z",
            "duration": 120000,
            "state": "finished",
            "stream_url": format!("https://api.soundcloud.com/tracks/{id}/stream?secret_token=tok{id}"),
            "user": {"permalink": "user", "username": "User Name"}
        })
    }

    #[tokio::test]
    async fn single_track_resolves_and_sets_legacy_properties() {
        let plugin = SoundCloudComDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        expect_credentials(&harness);
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/resolve?*",
            FixtureResponse::ok().text(&track_json(123, "Song").to_string()),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://soundcloud.com/user/song-123"),
                &mut cx,
            )
            .await
            .expect("single track");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://soundclouddecrypted.com/user/song-123"
        );
        assert_eq!(
            links[0].properties.get("track_id"),
            Some(&Value::String("123".to_string()))
        );
        assert_eq!(
            links[0].properties.get("secret_token_v2"),
            Some(&Value::String("tok123".to_string()))
        );
        assert_eq!(
            links[0].properties.get("plainfilename"),
            Some(&Value::String("Song".to_string()))
        );
        assert_eq!(
            links[0].properties.get("channel"),
            Some(&Value::String("User Name".to_string()))
        );
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[0].name, "Song");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn set_crawls_tracks_with_positions_and_paginates_missing_permalinks() {
        let plugin = SoundCloudComDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        expect_credentials(&harness);
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/resolve?*",
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "id": 555,
                    "uri": "https://api.soundcloud.com/playlists/555",
                    "title": "My Set",
                    "created_at": "2024-01-01T00:00:00Z",
                    "user": {"permalink": "user", "username": "User Name"},
                    "tracks": [track_json(1, "First"), {"id": 2}, {"id": 3}]
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/playlists/555?*",
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "duration": 360000,
                    "tracks": [track_json(1, "First"), {"id": 2}, {"id": 3}]
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/tracks?*",
            FixtureResponse::ok().text(
                &serde_json::json!([track_json(3, "Third"), track_json(2, "Second")]).to_string(),
            ),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://soundcloud.com/user/sets/my-set"),
                &mut cx,
            )
            .await
            .expect("set");
        let links = harness.links();
        assert_eq!(links.len(), 3);
        let titles: Vec<&str> = links.iter().map(|link| link.name.as_str()).collect();
        assert_eq!(titles, vec!["First", "Second", "Third"]);
        assert_eq!(
            links[0].properties.get("setsposition"),
            Some(&Value::from(1))
        );
        assert_eq!(
            links[2].properties.get("setsposition"),
            Some(&Value::from(3))
        );
        assert_eq!(
            links[1].properties.get("playlist_id"),
            Some(&Value::String("555".to_string()))
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn user_likes_paginates_and_own_likes_require_account() {
        let plugin = SoundCloudComDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        expect_credentials(&harness);
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/resolve?*",
            FixtureResponse::ok().text(
                &serde_json::json!({"id": 77, "username": "Other", "permalink": "other"})
                    .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/users/77/likes?*",
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "collection": [{"type": "track", "track": track_json(9, "Liked")}],
                    "next_href": "https://api-v2.soundcloud.com/users/77/likes?offset=abc&limit=200"
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/users/77/likes?*offset=abc*",
            FixtureResponse::ok().text(&serde_json::json!({"collection": []}).to_string()),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://soundcloud.com/other/likes"),
                &mut cx,
            )
            .await
            .expect("likes");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "Liked");
        harness.assert_all_consumed();

        let own = CrawlHarness::new(plugin.id().clone());
        let mut cx = own.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://soundcloud.com/you/likes"),
                &mut cx,
            )
            .await
            .expect_err("own likes");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::NoAccount)
        );
        assert!(own.recorded().is_empty());
    }

    #[tokio::test]
    async fn invalid_soundcloud_pages_and_missing_track_are_file_not_found() {
        let plugin = SoundCloudComDecrypter::new();
        let invalid = CrawlHarness::new(plugin.id().clone());
        let mut cx = invalid.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://soundcloud.com/tour"), &mut cx)
            .await
            .expect_err("invalid");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        assert!(invalid.recorded().is_empty());

        let missing = CrawlHarness::new(plugin.id().clone());
        expect_credentials(&missing);
        missing.expect(
            Method::Get,
            "https://api-v2.soundcloud.com/resolve?*",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://soundcloud.com/user/missing"),
                &mut cx,
            )
            .await
            .expect_err("missing track");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }
}
