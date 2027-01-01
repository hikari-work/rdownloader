//! Tier 2 first-wave hand ports for cloud and file-folder decrypters
//! (docs/rust-gpui/09-plugin-migration.md §6.2 items 2, 3, 4, 8, 9).
//!
//! Wired into `lib.rs` by the integration owner through [`builtin_decrypters`].

#[path = "first_wave_cloud/google_drive.rs"]
mod google_drive;
#[path = "first_wave_cloud/keep2share.rs"]
mod keep2share;
#[path = "first_wave_cloud/mediafire.rs"]
mod mediafire;
#[path = "first_wave_cloud/mega.rs"]
mod mega;
#[path = "first_wave_cloud/one_fichier.rs"]
mod one_fichier;

use std::fmt::Write as _;
use std::sync::{Arc, LazyLock};

use rd_core::{Clock, CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec, Response};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::http_util::{map_http_error, plugin_profile};

pub use google_drive::{GoogleDriveCrawler, GoogleDriveDirectoryIndexCrawler};
pub use keep2share::Keep2ShareCcDecrypter;
pub use mediafire::MediafireComFolder;
pub use mega::{MegaEncDecrypter, MegaNzFolder};
pub use one_fichier::OneFichierComFolder;

/// All Tier 2 first-wave cloud and file-folder decrypters with manifests.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![
        (
            mega::mega_nz_folder_manifest(),
            Arc::new(MegaNzFolder::new()),
        ),
        (mega::mega_enc_manifest(), Arc::new(MegaEncDecrypter::new())),
        (
            google_drive::google_drive_crawler_manifest(),
            Arc::new(GoogleDriveCrawler::new()),
        ),
        (
            google_drive::google_drive_directory_index_manifest(),
            Arc::new(GoogleDriveDirectoryIndexCrawler::new()),
        ),
        (
            one_fichier::one_fichier_com_folder_manifest(),
            Arc::new(OneFichierComFolder::new()),
        ),
        (
            keep2share::keep2share_cc_decrypter_manifest(),
            Arc::new(Keep2ShareCcDecrypter::new()),
        ),
        (
            mediafire::mediafire_com_folder_manifest(),
            Arc::new(MediafireComFolder::new()),
        ),
    ]
}

/// Build a native decrypter manifest with the shared defaults.
pub(crate) fn decrypter_manifest(id: &str, patterns: &[&str]) -> PluginManifest {
    let name = id.strip_prefix("decrypter:").unwrap_or(id).to_string();
    PluginManifest {
        id: id.to_string(),
        kind: PluginKind::Decrypter,
        name,
        display_name: None,
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: patterns.iter().map(|p| (*p).to_string()).collect(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Error for a decrypter-path failure.
pub(crate) fn decrypter_error(
    reason: DecrypterRetryReason,
    message: impl Into<String>,
) -> PluginError {
    PluginError::decrypter(reason, message)
}

/// Map cancellation state onto the plugin stop error.
pub(crate) fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

/// Browser profile used by the hand-ported decrypters (401 exposed for manual auth mapping).
pub(crate) fn decrypter_profile(allow_unauthorized: bool) -> BrowserProfile {
    let mut profile = plugin_profile();
    if allow_unauthorized {
        profile.allow_status(401);
    }
    profile
}

/// Send one request through `rd-http`, honoring crawl cancellation.
pub(crate) async fn fetch(
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
    spec: RequestSpec,
) -> Result<Response, PluginError> {
    check_cancel(cx)?;
    let result = tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = cx.http.request(profile, spec) => result,
    };
    match result {
        Ok(response) => Ok(response),
        Err(HttpError::Cancelled) => Err(PluginError::stopped()),
        Err(error) => Err(map_http_error(error)),
    }
}

/// Drain a response body as lossy UTF-8 while staying cancel-safe.
pub(crate) async fn body_text(
    cx: &CrawlContext,
    response: Response,
) -> Result<String, PluginError> {
    let bytes = tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
        result = response.body.bytes() => result,
    }
    .map_err(map_http_error)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Allocate the next deterministic crawl link id.
pub(crate) fn next_link(
    cx: &CrawlContext,
    next_id: &mut u64,
    url: impl Into<String>,
    plugin_id: PluginId,
) -> CrawledLink {
    let link = CrawledLink::new(LinkId(*next_id), url, plugin_id, cx.clock.now_ms());
    *next_id += 1;
    link
}

/// Lowercase host of an absolute URL, empty when it does not parse.
pub(crate) fn url_host(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|url| {
            url.host_str()
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or_default()
}

/// Hoster plugin id derived from the generated link URL.
pub(crate) fn hoster_for(url: &str) -> PluginId {
    let host = url_host(url);
    PluginId::hoster(if host.is_empty() { "unknown" } else { &host })
}

/// RFC 3986 unreserved encoding matching legacy `URLEncode.encodeURIComponent`.
pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// JSON scalar to legacy `toString` semantics (strings and numbers).
pub(crate) fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// JSON number or numeric string to `i64`.
pub(crate) fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Parse a human size token (`12.5 MB`, `512 KB`, `1024`) into binary bytes.
pub(crate) fn parse_size_token(raw: &str) -> Option<i64> {
    static SIZE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^\s*([0-9]+(?:[.,][0-9]+)?)\s*([kmgtp]?i?b|bytes?|b)?\s*$")
            .expect("size token regex is valid")
    });
    let caps = SIZE_RE.captures(raw)?;
    let value: f64 = caps[1].replace(',', ".").parse().ok()?;
    let unit = caps
        .get(2)
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_else(|| "b".to_string());
    let multiplier = match unit.as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0_f64.powi(4),
        "pb" | "pib" => 1024.0_f64.powi(5),
        _ => return None,
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes < 0.0 || bytes > i64::MAX as f64 {
        return None;
    }
    Some(bytes.round() as i64)
}

/// Java `String.split` semantics: trailing empty segments are dropped.
pub(crate) fn java_split_trimmed(input: &str, separator: char) -> Vec<&str> {
    let mut parts: Vec<&str> = input.split(separator).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// Cloud folder path propagated from a parent folder crawl.
pub(crate) fn adopted_folder_path(input: &CryptedLink) -> Option<String> {
    ["destinationFolder", "cloudFolderPath"]
        .into_iter()
        .find_map(|key| {
            input
                .properties
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        })
}

/// Read a non-empty string config value from the first matching key.
pub(crate) fn config_string(cx: &CrawlContext, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        cx.config
            .get(key)
            .and_then(|value| value.as_str().map(str::to_string))
            .filter(|value| !value.is_empty())
    })
}

/// Passwords from the job plus plugin presets, in deterministic order.
pub(crate) fn password_candidates(input: &CryptedLink, extras: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for key in [
        "crawlPassword",
        "password",
        "decryptionKey",
        "decryption_key",
    ] {
        if let Some(value) = input
            .properties
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            if !out.iter().any(|existing| existing == value) {
                out.push(value.to_string());
            }
        }
    }
    for value in extras {
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    }
    out
}
