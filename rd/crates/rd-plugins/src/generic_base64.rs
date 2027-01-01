//! `GenericBase64Decrypter`: decodes raw and host-wrapped base64 links
//! (`jd/plugins/decrypter/GenericBase64Decrypter.java`).

use std::sync::LazyLock;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use rd_core::PluginId;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use super::generic_common::distribute_urls;
use crate::html;

/// Stable GenericBase64Decrypter plugin id.
pub const BASE64_ID: &str = "decrypter:GenericBase64Decrypter";

/// Legacy `@DecrypterPlugin(names, urls)` table in annotation order.
const BASE64_PATTERNS: &[&str] = &[
    r"(^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$)",
    r"https?://(?:www\.)?noriskdomain\.com/[a-f0-9]{32}/analyze\?u=([a-zA-Z0-9_/\+\=\-%]+)",
    r"https?://(?:\w+\.)?hbrowse\.com/redirect/([a-zA-Z0-9_/\+\=\-%]+)",
    r"https?://(?:www\.)?bookgn\.com/engine/go\.php\?url=([a-zA-Z0-9_/\+\=\-%]+)",
    r"http://(?:www\.)?vip-files\.net/download\.php\?e=([a-zA-Z0-9_/\+\=\-%]+)",
    r"https?://(?:www\.)?psdkeys\.com/engine/go\.php\?url=([a-zA-Z0-9_/\+\=\-%]+)",
    r"https?://(?:www\.)?hovatek\.com/redirectcode\.php\?link=([a-zA-Z0-9_/\+\=\-%]+)",
    r"https?://(?:www\.)?ctvout\.buzz/#([a-zA-Z0-9_/\+\=\-%]+)",
];

const MAX_BASE64_ITERATIONS: usize = 20;

static COMPILED_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    BASE64_PATTERNS
        .iter()
        .map(|pattern| Regex::new(pattern).expect("base64 URL pattern compiles"))
        .collect()
});
static URL_SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:ftp|https?)://").expect("url scheme regex compiles"));
static PERCENT_ESCAPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%[0-9A-Fa-f]{2}").expect("percent regex compiles"));
static PADDING_JUNK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(={1,2})[/\w\+]+$").expect("padding cleanup regex compiles"));

/// Manifest for `GenericBase64Decrypter`.
pub fn manifest() -> PluginManifest {
    PluginManifest {
        id: BASE64_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericBase64Decrypter".to_string(),
        display_name: Some("GenericBase64Decrypter".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: BASE64_PATTERNS
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Extract the base64 payload from a raw base64 string or a host wrapper URL.
pub fn extract_payload(url: &str) -> Option<String> {
    for pattern in COMPILED_PATTERNS.iter() {
        let Some(captures) = pattern.captures(url) else {
            continue;
        };
        let matched = captures
            .get(1)
            .or_else(|| captures.get(0))
            .map(|m| m.as_str())
            .unwrap_or_default();
        return Some(html::html_unescape(matched));
    }
    None
}

fn decode_base64_token(raw: &str) -> Option<String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    if let Some(decoded) = try_base64(&compact) {
        return Some(decoded);
    }
    if PERCENT_ESCAPE_RE.is_match(&compact) {
        let decoded_escape = html::percent_decode(&compact);
        return try_base64(&decoded_escape);
    }
    None
}

fn try_base64(input: &str) -> Option<String> {
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(input) {
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    None
}

/// Bounded extractor for concatenated or delimited `http(s)`/`ftp` links.
fn extract_links(input: &str) -> Vec<String> {
    let starts: Vec<usize> = URL_SCHEME_RE.find_iter(input).map(|m| m.start()).collect();
    let mut links = Vec::new();
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(input.len());
        let slice = &input[*start..end];
        let cut = slice
            .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\''))
            .unwrap_or(slice.len());
        let candidate = slice[..cut].trim_end_matches([',', ';']);
        if candidate.is_empty() || !URL_SCHEME_RE.is_match(candidate) {
            continue;
        }
        if !links.iter().any(|existing| existing == candidate) {
            links.push(candidate.to_string());
        }
    }
    links
}

/// Legacy `handleBase64Decode`: nested decode up to 20 rounds with padding cleanup,
/// URL decode and whitespace trim, then single or multi-link extraction.
pub fn handle_base64_decode(b64: &str) -> Result<Vec<String>, PluginError> {
    let mut current = b64.to_string();
    let mut decoded_any = false;
    let mut iterations = 0usize;
    while iterations < MAX_BASE64_ITERATIONS && !URL_SCHEME_RE.is_match(&current) {
        iterations += 1;
        // Remove junk after base64 padding before decoding; keep the padding itself.
        let cleaned = PADDING_JUNK_RE.replace(&current, "$1");
        let Some(mut decoded) = decode_base64_token(&cleaned) else {
            if !decoded_any {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::PluginDefect,
                    "invalid base64 payload",
                ));
            }
            break;
        };
        decoded_any = true;
        if PERCENT_ESCAPE_RE.is_match(&decoded) {
            decoded = html::percent_decode(&decoded);
        }
        current = decoded.trim().to_string();
    }
    if !decoded_any && !URL_SCHEME_RE.is_match(&current) {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "invalid base64 payload",
        ));
    }
    let occurrences = URL_SCHEME_RE.find_iter(&current).count();
    let links = if occurrences > 1 {
        extract_links(&current)
    } else if let Ok(url) = Url::parse(current.trim()) {
        if matches!(url.scheme(), "http" | "https" | "ftp") {
            vec![current.trim().to_string()]
        } else {
            Vec::new()
        }
    } else {
        extract_links(&current)
    };
    if links.is_empty() {
        return Err(PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "decoded payload contains no link",
        ));
    }
    Ok(links)
}

/// Decrypter resolving raw base64 strings and host-wrapped base64 links.
pub struct GenericBase64Decrypter {
    id: PluginId,
}

impl Default for GenericBase64Decrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericBase64Decrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericBase64Decrypter"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericBase64Decrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        super::generic_common::check_cancel(cx)?;
        let parameter = input.url.trim();
        let Some(payload) = extract_payload(parameter) else {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "url did not match base64 pattern",
            ));
        };
        let links = handle_base64_decode(&payload)?;
        super::generic_common::check_cancel(cx)?;
        distribute_urls(cx, links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use rd_plugin_api::testkit::CrawlHarness;
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    fn b64(input: &str) -> String {
        STANDARD.encode(input.as_bytes())
    }

    #[tokio::test]
    async fn manifest_covers_all_legacy_patterns() {
        let manifest = manifest();
        assert_eq!(manifest.url_patterns.len(), 8);
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        let validated = manifest.validate().expect("manifest validates");
        assert!(
            validated.matches_url(&Url::parse("https://bookgn.com/engine/go.php?url=a").unwrap())
        );
        assert!(validated.matches_url(&Url::parse("http://ctvout.buzz/#aaaa").unwrap()));
    }

    #[tokio::test]
    async fn decodes_raw_single_nested_urlencoded_and_padded_payloads() {
        let plugin = GenericBase64Decrypter::new();
        let single = b64("https://example.test/file.zip");
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(single), &mut cx)
            .await
            .expect("single");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/file.zip");
        assert_eq!(links[0].plugin_id, PluginId::hoster("example.test"));

        let nested = b64(&format!("  {}  ", b64("https://example.test/nested.bin")));
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(nested), &mut cx)
            .await
            .expect("nested");
        assert_eq!(harness.links()[0].url, "https://example.test/nested.bin");

        let urlencoded = b64("https%3A%2F%2Fexample.test%2Fencoded.zip");
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(urlencoded), &mut cx)
            .await
            .expect("urlencoded");
        assert_eq!(harness.links()[0].url, "https://example.test/encoded.zip");

        let padded = format!(
            "http://ctvout.buzz/#{}==junk",
            b64("https://example.test/pad.zip").trim_end_matches('=')
        );
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(padded), &mut cx)
            .await
            .expect("padded");
        assert_eq!(harness.links()[0].url, "https://example.test/pad.zip");
    }

    #[tokio::test]
    async fn decodes_multi_link_and_host_wrapped_payloads() {
        let plugin = GenericBase64Decrypter::new();
        let multi = b64("https://a.test/1 https://b.test/2");
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(multi), &mut cx)
            .await
            .expect("multi");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://a.test/1");
        assert_eq!(links[1].url, "https://b.test/2");

        let host_payload = b64("https://example.test/host.bin");
        let wrapped = format!(
            "http://noriskdomain.com/{}/analyze?u={}",
            "a".repeat(32),
            host_payload
        );
        let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(wrapped), &mut cx)
            .await
            .expect("host wrapper");
        assert_eq!(harness.links()[0].url, "https://example.test/host.bin");
    }

    #[tokio::test]
    async fn rejects_invalid_or_non_link_payloads_with_typed_error() {
        let plugin = GenericBase64Decrypter::new();
        for payload in ["not base64!!!", &b64("hello world")] {
            let harness = CrawlHarness::new(PluginId::decrypter("GenericBase64Decrypter"));
            let mut cx = harness.context();
            let err = plugin
                .decrypt(CryptedLink::new(payload), &mut cx)
                .await
                .expect_err("invalid payload");
            assert_eq!(
                err.kind,
                PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
            );
        }
    }
}
