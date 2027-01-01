//! Built-in generic decrypter plugins (docs/rust-gpui/08-plugin-system.md §7,
//! `09-plugin-migration.md` tier 0): redirectors, base64, auto container, HTTP directory
//! index, NZB and M3U8, plus the existing XFS folder placeholder.

// These modules are wired into `lib.rs` by the integration owner; keep them compiled and
// tested here without forcing an edit to `lib.rs`.
#[allow(dead_code)]
#[path = "generic_auto_container.rs"]
mod generic_auto_container;
#[allow(dead_code)]
#[path = "generic_base64.rs"]
mod generic_base64;
#[path = "generic_common.rs"]
mod generic_common;
#[allow(dead_code)]
#[path = "generic_directory_index.rs"]
mod generic_directory_index;
#[allow(dead_code)]
#[path = "generic_m3u8.rs"]
mod generic_m3u8;
#[allow(dead_code)]
#[path = "generic_nzb.rs"]
mod generic_nzb;

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::PluginId;
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest, MAX_PATTERN_BYTES, MAX_URL_PATTERNS,
};
use regex::Regex;
use url::Url;

use self::generic_common::{check_cancel, distribute_urls};
use crate::html;
use crate::http_util::{map_http_error, plugin_profile};
use crate::xfs;

/// Stable GenericRedirectors plugin id.
pub const REDIRECTORS_ID: &str = "decrypter:GenericRedirectors";
/// Stable XFS folder decrypter id.
pub const XFS_FOLDER_ID: &str = "decrypter:GenericXFileShareProFolder";

/// Maximum same-plugin redirect hops followed before a loop is reported.
const MAX_REDIRECT_HOPS: usize = 10;
/// Leave headroom under the manifest per-pattern byte cap when merging alternatives.
const MERGED_PATTERN_BUDGET: usize = MAX_PATTERN_BYTES - 16;

/// Full legacy `GenericRedirectors` URL table (90 legacy names).
///
/// Two legacy patterns used negative lookahead (`artofx.org` `(?!links)` and
/// `cutmy.name` `(?!#|.+\\.php)`) which Rust `regex` cannot express. They are recorded as
/// bounded rewrite exceptions in `docs/rust-gpui/_generated/url-dialect-exceptions.json`; the
/// excluded prefixes are rejected by the native [`excluded_overmatch`] matcher so behavior
/// stays bounded and documented.
const REDIRECTOR_LEGACY_PATTERNS: &[&str] = &[
    r#"https?://(?:www\.)?tma\.cx/[A-Za-z0-9]+"#,
    r#"https?://crop.dog/[a-zA-Z0-9_]+"#,
    r#"https?://sendurl\.me/[a-zA-Z0-9]+"#,
    r#"https?://xfile\.link/links/download/[0-9a-fA-F]+"#,
    r#"https?://(?:www\.)?lc\.cx/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?a\-s\.re/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?mydealz\.de/visit/threaddesc/\d+/\d+"#,
    r#"https?://(?:www\.)?lan\.wtf/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?cutl\.in/[A-Za-z0-9]+"#,
    r#"https?://(\w+\.)?yourserie\.com/l/\w+"#,
    r#"https?://(\w+\.)?linx\.cloud/download/[a-z0-9]+"#,
    r#"https?://(www\.)?ixxx\.com/out/\?l=[A-Za-z0-9&=%/]+"#,
    r#"https?://(www\.)?hbaz\.co/[A-Za-z0-9]+"#,
    r#"https?://(www\.)?8trx\.com/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?eepurl\.com/[A-Za-z0-9]+"#,
    r#"https://(?:www\.)?4shared.com/s/f[a-zA-Z0-9]+"#,
    r#"https?://(?:www\.)?youtubz\.link/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?securely\.link/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?upx\.nz/[a-zA-Z0-9]+"#,
    r#"https?://(?:www\.)?engt\.co/[a-zA-Z0-9]+"#,
    r#"https?://(?:www\.)?hungryleech\.com/redir/[a-zA-Z0-9]+(?:/[\w\-]+)?"#,
    r#"https?://soo\.gd/.+"#,
    r#"https?://(?:\w+\.)?afl\.to/[a-z0-9A-Z]{7}"#,
    r#"https?://noref\.co/\?id=\d+"#,
    r#"https?://(?:www\.)?somosmovies\.com/link/[A-Za-z0-9=]+/?"#,
    r#"https?://(?:www\.)?smv\.tv/link/[A-Za-z0-9=]+/?"#,
    r#"http://(?:www\.)?ligman\.me/[A-Za-z0-9]+"#,
    r#"https?://feedproxy\.google\.com/~r/.+"#,
    r#"http://cur\.bz/[A-Za-z0-9]+"#,
    r#"https?://(www\.)?pip\.bz/[A-Za-z0-9\-]+"#,
    r#"http://(www\.)?ovh\.to/[A-Za-z0-9]+"#,
    r#"http://(www\.)?po\.st/[A-Za-z0-9]+"#,
    r#"http://(www\.)?share-films\.net/redirect\.php\?url=[a-z0-9]+"#,
    r#"http://(www\.)?fburls\.com/\d+\-[A-Za-z0-9]+"#,
    r#"https?://go\.madmimi\.com/redirects/[a-zA-Z0-9]+\?pa=\d+"#,
    r#"http://[\w\.]*?alturl\.com/[a-z0-9]+"#,
    r#"http://(www\.)?rapidsky\.net/[A-Za-z0-9]+"#,
    r#"https?://(www\.)?yhoo\.it/[\w]+"#,
    r#"http://[\w\.]*smarturl\.it/[A-Za-z0-9]+"#,
    r#"http://[\w\.]*sharingdb\.com/[a-z0-9]+"#,
    r#"http://(www\.)?ift\.tt/[a-zA-Z0-9]+"#,
    r#"https?://(www\.)?urlm\.in/[a-zA-Z0-9]+"#,
    r#"http://(www\.)?cutmy\.name/(u/[a-f0-9]{6,8}|[a-z0-9]+)"#,
    r#"https?://(www\.)?tinyw\.in/[a-zA-Z0-9]+"#,
    r#"http://(www\.)?baidu\.com/link\?url=[A-Za-z0-9\-_]+"#,
    r#"http://(www\.)?clck\.ru/(d/[A-Za-z0-9\-_]+|[A-Za-z0-9\-_]+)"#,
    r#"https?://[\w\.]*youtu\.be/[a-z_A-Z0-9\-]+(?:\?\S+)?"#,
    r#"http://[\w\.]*redirects\.ca(/[a-zA-Z0-9]+)?"#,
    r#"http://[\w\.]*clickthru\.ca(/[a-zA-Z0-9]+)?"#,
    r#"http://[\w\.]*atu\.ca(/[a-zA-Z0-9]+)?"#,
    r#"http://[\w\.]*easyurl\.net(/[a-zA-Z0-9]+)?"#,
    r#"http://[\w\.]*smarturl\.eu/\?[a-zA-Z0-9]+"#,
    r#"http://[\w\.]*ow\.ly/[\w]+"#,
    r#"http://(www\.)?maticulo\.us/[\w]+"#,
    r#"https?://(www\.)?trib\.al/[\w]+"#,
    r#"http://(www\.)?ab\.co/[\w]+"#,
    r#"http://[\w\.]*budurl\.com/[a-zA-Z0-9]+"#,
    r#"http://[\w\.]*tiny\.pl/[\w]+"#,
    r#"http://[\w\.]*linkth\.at/[a-z]+"#,
    r#"http://[\w\.]*moourl\.com/[a-zA-Z0-9]+"#,
    r#"http://[\w\.]*ri\.ms/[a-z0-9]+"#,
    r#"http://[\w\.]*gelen\.org/[0-9]+"#,
    r#"http://[\w\.]*pettyurl\.com/[0-9a-z]+"#,
    r#"http://[\w\.]*\.decenturl\.com/[a-z0-9.-]+"#,
    r#"http://[\w\.]*f5y\.info/[a-zA-Z-]+"#,
    r#"http://[\w\.]*starturl\.com/[a-z_]+"#,
    r#"http://[\w\.]*wapurl\.co\.uk/\?[0-9A-Z]+"#,
    r#"http://short\.redirect\.am/\?[\w]+"#,
    r#"http://[\w\.]*2li\.ru//[a-z0-9]+"#,
    r#"http://(www\.)?u\.to/[A-Za-z0-9\-]+"#,
    r#"http://(www\.)?up\.ht/[A-Za-z0-9]+"#,
    r#"http://(www\.)?t\.ymlp\d+\.com/[a-z0-9]+/click\.php"#,
    r#"http://(www\.)?lowlifeinc\.us2\.list-manage\.com/track/click\?u=[a-z0-9]+\&id=[a-z0-9]+\&e=[a-z0-9]+"#,
    r#"https?://chilp\.it/\??\w{6}"#,
    r#"http://(www\.)?dai\.ly/[A-Za-z0-9]+"#,
    r#"http://(www\.)?db\.tt/[A-Za-z0-9]+"#,
    r#"http://(www\.)?artofx\.org/[a-z0-9]+"#,
    r#"https?://(?:www\.)?bit\.ly/[\w\-_]+"#,
    r#"https?://sth.gdn/[\w]+"#,
    r#"https?://cutt\.ly/[\w]+"#,
    r#"https?://(?:www\.)?gg\.gg/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?prfrtv\.co/links/[A-Za-z0-9]+/?"#,
    r#"https?://(www\.)?fvs\.io/redirector?.+"#,
    r#"https?://video\.nudevista\.com/video/.+"#,
    r#"https?://tbnvid\.com/v/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?cutt\.us/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?link-hs\.com/[A-Za-z0-9]+"#,
    r#"https?://(?:www\.)?rb\.gy/[A-Za-z0-9]+"#,
    r#"https://baffleswerv\.cc/\?bs=.*"#,
    r#"https?://(?:www\.)?bneo\.info/file-id=\d+/?"#,
];

/// Merge the legacy redirector table into at most 32 patterns of at most 4 KiB each.
fn merged_redirector_patterns() -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    let mut current = String::new();
    for pattern in REDIRECTOR_LEGACY_PATTERNS {
        if !current.is_empty() && current.len() + 1 + pattern.len() > MERGED_PATTERN_BUDGET {
            groups.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push('|');
        }
        current.push_str(pattern);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    debug_assert!(groups.len() <= MAX_URL_PATTERNS);
    groups
}

static REDIRECTOR_REGEXES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    merged_redirector_patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).expect("merged redirector pattern compiles"))
        .collect()
});
static IFRAME_SRC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#)
        .expect("iframe src regex compiles")
});
static BITLY_WARNING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^https?://bitly\.com/a/warning\?hash=[a-z0-9]+.+")
        .expect("bitly warning regex compiles")
});

/// Manifest for `GenericRedirectors`.
pub fn redirectors_manifest() -> PluginManifest {
    PluginManifest {
        id: REDIRECTORS_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericRedirectors".to_string(),
        display_name: Some("GenericRedirectors".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: merged_redirector_patterns(),
        extensions: Vec::new(),
        features: PluginFeatures::GENERIC,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest for the generic XFS folder decrypter (one folder pattern per configured host).
pub fn xfs_folder_manifest() -> PluginManifest {
    PluginManifest {
        id: XFS_FOLDER_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "GenericXFileShareProFolder".to_string(),
        display_name: Some("GenericXFileShareProFolder".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: xfs::xfs_hosts()
            .iter()
            .map(|config| config.folder_pattern.to_string())
            .collect(),
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// All Tier 0 simple generic decrypter plugins with their manifests.
#[allow(dead_code)]
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    vec![
        (redirectors_manifest(), Arc::new(GenericRedirectors::new())),
        (
            generic_base64::manifest(),
            Arc::new(generic_base64::GenericBase64Decrypter::new()),
        ),
        (
            generic_auto_container::manifest(),
            Arc::new(generic_auto_container::GenericAutoContainer::new()),
        ),
        (
            generic_directory_index::manifest(),
            Arc::new(generic_directory_index::GenericHTTPDirectoryIndexCrawler::new()),
        ),
        (
            generic_nzb::manifest(),
            Arc::new(generic_nzb::GenericNZBDecrypter::new()),
        ),
        (
            generic_m3u8::manifest(),
            Arc::new(generic_m3u8::GenericM3u8Decrypter::new()),
        ),
    ]
}

async fn fetch_page(cx: &CrawlContext, url: Url) -> Result<(Url, String), PluginError> {
    let mut profile = plugin_profile();
    let resp = cx
        .http
        .request(&mut profile, RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    match resp.status {
        404 | 410 => {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "page not found",
            ));
        }
        200..=299 => {}
        status => {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Host,
                format!("unexpected status {status}"),
            ));
        }
    }
    let final_url = resp.url.clone();
    let html = resp.body.text().await.map_err(map_http_error)?;
    Ok((final_url, html))
}

fn matches_supported(url: &Url) -> bool {
    REDIRECTOR_REGEXES
        .iter()
        .any(|pattern| pattern.is_match(url.as_str()))
}

/// Native bounded replacement for the two removed negative-lookahead patterns.
fn excluded_overmatch(url: &Url) -> bool {
    let raw = url.as_str();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://artofx.org/") || lower.starts_with("http://www.artofx.org/") {
        let rest = raw
            .split_once("artofx.org/")
            .map(|(_, rest)| rest)
            .unwrap_or_default();
        return rest.starts_with("links");
    }
    if lower.starts_with("http://cutmy.name/") || lower.starts_with("http://www.cutmy.name/") {
        let rest = raw
            .split_once("cutmy.name/")
            .map(|(_, rest)| rest)
            .unwrap_or_default();
        return rest.starts_with('#') || rest.contains(".php");
    }
    false
}

fn extract_iframe_target(body: &str, base: &Url) -> Option<String> {
    let captures = IFRAME_SRC_RE.captures(body)?;
    html::resolve_url(base, captures.get(1)?.as_str())
}

/// Decode bit.ly warning redirects (`https://bitly.com/a/warning?hash=...&url=...`).
fn unwrap_bitly_warning(target: &str) -> Option<String> {
    if !BITLY_WARNING_RE.is_match(target) {
        return None;
    }
    let (_, tail) = target.split_once("&url=")?;
    let decoded = html::percent_decode(tail.trim());
    (!decoded.is_empty()).then_some(decoded)
}

async fn fetch_no_follow(cx: &CrawlContext, url: Url) -> Result<Response, PluginError> {
    let mut profile = plugin_profile();
    let request = RequestSpec::get(url).follow_redirects(false);
    let resp = cx
        .http
        .request(&mut profile, request)
        .await
        .map_err(map_http_error)?;
    match resp.status {
        404 | 410 => Err(PluginError::decrypter(
            DecrypterRetryReason::FileNotFound,
            "page not found",
        )),
        200..=399 => Ok(resp),
        status => Err(PluginError::decrypter(
            DecrypterRetryReason::Host,
            format!("unexpected status {status}"),
        )),
    }
}

/// Decrypter resolving redirector pages to their target link.
pub struct GenericRedirectors {
    id: PluginId,
}

impl Default for GenericRedirectors {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericRedirectors {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericRedirectors"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for GenericRedirectors {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::GENERIC
    }

    fn can_handle(&self, url: &Url, _cx: &CrawlContext) -> bool {
        !excluded_overmatch(url) && matches_supported(url)
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let mut current = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url")
        })?;
        let mut visited = HashSet::new();
        visited.insert(current.as_str().to_string());
        let mut hops = 0usize;
        let target: Option<String> = loop {
            check_cancel(cx)?;
            let response = fetch_no_follow(cx, current.clone()).await?;
            check_cancel(cx)?;
            if let Some(location) = response.header("location").map(str::to_string) {
                let next = current.join(location.trim()).map_err(|_| {
                    PluginError::decrypter(
                        DecrypterRetryReason::PluginDefect,
                        "invalid redirect location",
                    )
                })?;
                if excluded_overmatch(&next) || !matches_supported(&next) {
                    break Some(next.to_string());
                }
                if next == current || visited.contains(next.as_str()) || hops >= MAX_REDIRECT_HOPS {
                    return Err(PluginError::decrypter(
                        DecrypterRetryReason::PluginDefect,
                        "redirect loop",
                    ));
                }
                visited.insert(next.as_str().to_string());
                hops += 1;
                current = next;
                continue;
            }
            let final_url = response.url.clone();
            let body = response.body.text().await.map_err(map_http_error)?;
            check_cancel(cx)?;
            if let Some(found) = extract_iframe_target(&body, &final_url)
                .or_else(|| html::extract_redirect_target(&body, &final_url))
            {
                let found = unwrap_bitly_warning(&found).unwrap_or(found);
                break Some(found);
            }
            if !excluded_overmatch(&final_url) && !matches_supported(&final_url) {
                break Some(final_url.to_string());
            }
            break None;
        };
        let Some(target) = target else {
            return Ok(());
        };
        let target = unwrap_bitly_warning(&target).unwrap_or(target);
        let target_url = Url::parse(target.trim()).map_err(|_| {
            PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "invalid redirect target",
            )
        })?;
        check_cancel(cx)?;
        distribute_urls(cx, vec![target_url.to_string()]);
        Ok(())
    }
}

/// Decrypter listing file links from an XFS folder page.
pub struct XfsFolderDecrypter {
    id: PluginId,
}

impl Default for XfsFolderDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl XfsFolderDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("GenericXFileShareProFolder"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for XfsFolderDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let url = Url::parse(input.url.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid url")
        })?;
        let (final_url, html) = fetch_page(cx, url).await?;
        let mut links = Vec::new();
        for anchor in html::extract_anchors(&html) {
            let Some(resolved) = html::resolve_url(&final_url, &anchor.href) else {
                continue;
            };
            let Ok(parsed) = Url::parse(&resolved) else {
                continue;
            };
            if xfs::match_file_url(&parsed).is_some() && !links.contains(&resolved) {
                links.push(resolved);
            }
        }
        if links.is_empty() {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::EmptyFolder,
                "folder contains no file links",
            ));
        }
        distribute_urls(cx, links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    #[test]
    fn redirector_manifest_merges_full_host_table_within_limits() {
        let manifest = redirectors_manifest();
        assert_eq!(REDIRECTOR_LEGACY_PATTERNS.len(), 90);
        let validated = manifest.validate().expect("manifest validates");
        assert!(manifest.url_patterns.len() <= MAX_URL_PATTERNS);
        assert_eq!(manifest.features, PluginFeatures::GENERIC);
        for pattern in &manifest.url_patterns {
            assert!(pattern.len() <= MAX_PATTERN_BYTES);
            assert!(!pattern.contains("(?!"), "lookaround must be rewritten");
        }
        // Every golden valid URL from the tracked fixture corpus must match the merged patterns.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/plugin_urls/decrypter%3AGenericRedirectors.json"
        ))
        .expect("fixture json");
        let patterns = fixture["patterns"].as_array().expect("fixture patterns");
        assert_eq!(patterns.len(), 90);
        for pattern in patterns {
            for valid in pattern["valid"].as_array().expect("valid array") {
                let url = Url::parse(valid.as_str().expect("valid string")).expect("valid url");
                assert!(
                    validated.matches_url(&url),
                    "golden valid url did not match: {url}"
                );
            }
            for invalid in pattern["invalid"].as_array().expect("invalid array") {
                let url =
                    Url::parse(invalid.as_str().expect("invalid string")).expect("invalid url");
                assert!(
                    !validated.matches_url(&url),
                    "golden invalid url matched: {url}"
                );
            }
        }
        assert!(RegistryLookup::can_handle("http://artofx.org/abc"));
        assert!(!RegistryLookup::can_handle("http://artofx.org/links/abc"));
        assert!(RegistryLookup::can_handle("http://cutmy.name/u/aaaaaa"));
        assert!(!RegistryLookup::can_handle("http://cutmy.name/index.php"));
    }

    struct RegistryLookup;

    impl RegistryLookup {
        fn can_handle(url: &str) -> bool {
            let parsed = Url::parse(url).expect("valid url");
            let harness = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
            let cx = harness.context();
            GenericRedirectors::new().can_handle(&parsed, &cx)
        }
    }

    #[tokio::test]
    async fn redirects_via_location_and_follows_same_plugin_redirect() {
        let harness = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        harness.expect(
            Method::Get,
            "https://bit.ly/abc123",
            FixtureResponse::new(302).location("https://example.test/final.zip"),
        );
        let plugin = GenericRedirectors::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/abc123"), &mut cx)
            .await
            .expect("location redirect");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://example.test/final.zip");
        assert_eq!(links[0].name, "final.zip");
        assert_eq!(links[0].plugin_id, PluginId::hoster("example.test"));
        harness.assert_all_consumed();

        let protocol = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        protocol.expect(
            Method::Get,
            "http://tma.cx/a",
            FixtureResponse::new(301).location("https://bit.ly/a"),
        );
        protocol.expect(
            Method::Get,
            "https://bit.ly/a",
            FixtureResponse::ok().text(
                r#"<html><head><meta http-equiv="refresh" content="0; url=https://example.test/proto.zip"></head></html>"#,
            ),
        );
        let mut cx = protocol.context();
        plugin
            .decrypt(CryptedLink::new("http://tma.cx/a"), &mut cx)
            .await
            .expect("protocol redirect");
        assert_eq!(protocol.links()[0].url, "https://example.test/proto.zip");
        assert_eq!(protocol.recorded().len(), 2);
        protocol.assert_all_consumed();
    }

    #[tokio::test]
    async fn extracts_iframe_meta_refresh_and_js_redirects() {
        let plugin = GenericRedirectors::new();
        let iframe = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        iframe.expect(
            Method::Get,
            "https://bit.ly/frame",
            FixtureResponse::ok()
                .text(r#"<iframe frameborder="0" src="https://example.test/frame.zip"></iframe>"#),
        );
        let mut cx = iframe.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/frame"), &mut cx)
            .await
            .expect("iframe");
        assert_eq!(iframe.links()[0].url, "https://example.test/frame.zip");

        let meta = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        meta.expect(
            Method::Get,
            "https://bit.ly/meta",
            FixtureResponse::ok().text(
                r#"<meta http-equiv="refresh" content="0; url=https://example.test/meta.zip">"#,
            ),
        );
        let mut cx = meta.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/meta"), &mut cx)
            .await
            .expect("meta");
        assert_eq!(meta.links()[0].url, "https://example.test/meta.zip");

        let js = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        js.expect(
            Method::Get,
            "https://tma.cx/go",
            FixtureResponse::ok().text(
                r#"<script type="text/javascript">window.location.href="https://example.test/js-target.iso";</script>"#,
            ),
        );
        let mut cx = js.context();
        plugin
            .decrypt(CryptedLink::new("https://tma.cx/go"), &mut cx)
            .await
            .expect("js");
        assert_eq!(js.links()[0].url, "https://example.test/js-target.iso");
    }

    #[tokio::test]
    async fn decodes_bitly_warning_redirect_and_final_url_fallback() {
        let plugin = GenericRedirectors::new();
        let warning = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        warning.expect(
            Method::Get,
            "https://bit.ly/warn",
            FixtureResponse::new(302).location(
                "https://bitly.com/a/warning?hash=abc123&url=https%3A%2F%2Fexample.test%2Fwarn.zip",
            ),
        );
        let mut cx = warning.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/warn"), &mut cx)
            .await
            .expect("warning");
        assert_eq!(warning.links()[0].url, "https://example.test/warn.zip");
        warning.assert_all_consumed();

        let fallback = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        fallback.expect(
            Method::Get,
            "https://example.test/cloudflare",
            FixtureResponse::ok().text("<html><body>challenge page</body></html>"),
        );
        let mut cx = fallback.context();
        plugin
            .decrypt(CryptedLink::new("https://example.test/cloudflare"), &mut cx)
            .await
            .expect("final url fallback");
        assert_eq!(fallback.links()[0].url, "https://example.test/cloudflare");
    }

    #[tokio::test]
    async fn bounds_redirect_loop_and_emits_nothing_for_plain_matching_page() {
        let plugin = GenericRedirectors::new();
        let loop_harness = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        loop_harness.expect(
            Method::Get,
            "https://bit.ly/a",
            FixtureResponse::new(302).location("https://bit.ly/b"),
        );
        loop_harness.expect(
            Method::Get,
            "https://bit.ly/b",
            FixtureResponse::new(302).location("https://bit.ly/a"),
        );
        let mut cx = loop_harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://bit.ly/a"), &mut cx)
            .await
            .expect_err("loop");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
        assert_eq!(loop_harness.recorded().len(), 2);
        loop_harness.assert_all_consumed();

        let plain = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        plain.expect(
            Method::Get,
            "https://bit.ly/none",
            FixtureResponse::ok().text("<html><body>no redirect here</body></html>"),
        );
        let mut cx = plain.context();
        plugin
            .decrypt(CryptedLink::new("https://bit.ly/none"), &mut cx)
            .await
            .expect("no target");
        assert!(plain.links().is_empty());
        plain.assert_all_consumed();

        let missing = CrawlHarness::new(PluginId::decrypter("GenericRedirectors"));
        missing.expect(
            Method::Get,
            "https://bit.ly/gone",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://bit.ly/gone"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[test]
    fn builtin_decrypters_register_all_tier0_generic_plugins() {
        let plugins = builtin_decrypters();
        let ids: Vec<String> = plugins
            .iter()
            .map(|(manifest, plugin)| {
                assert_eq!(manifest.id, plugin.id().as_str());
                manifest.validate().expect("manifest validates");
                manifest.id.clone()
            })
            .collect();
        assert_eq!(
            ids,
            vec![
                REDIRECTORS_ID.to_string(),
                generic_base64::BASE64_ID.to_string(),
                generic_auto_container::AUTO_CONTAINER_ID.to_string(),
                generic_directory_index::DIRECTORY_INDEX_ID.to_string(),
                generic_nzb::NZB_ID.to_string(),
                generic_m3u8::M3U8_ID.to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn xfs_folder_decrypter_lists_only_configured_file_links() {
        let page = r#"<html><body>
<a href="https://apkadmin.com/file/abc123">one</a>
<a href="/file/def456">two</a>
<a href="https://apkadmin.com/folder/other">folder</a>
<a href="https://other.test/file/zzz999">other</a>
</body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("GenericXFileShareProFolder"));
        harness.expect(
            Method::Get,
            "https://apkadmin.com/folder/abc",
            FixtureResponse::ok().text(page),
        );
        let plugin = XfsFolderDecrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://apkadmin.com/folder/abc"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://apkadmin.com/file/abc123");
        assert_eq!(links[1].url, "https://apkadmin.com/file/def456");
        assert!(links
            .iter()
            .all(|link| link.plugin_id == PluginId::hoster("apkadmin.com")));
        harness.assert_all_consumed();
    }
}
