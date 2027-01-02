//! Native `ModDbComDecrypter` and paired `ModDbCom` hoster for `moddbdecrypted.com` links.
//!
//! Ported from `jd/plugins/decrypter/ModDbComDecrypter.java` and
//! `jd/plugins/hoster/ModDbCom.java`.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{Availability, Clock, CrawledLink, DownloadLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpClient, RequestSpec};
use rd_plugin_api::{
    AccountHandle, CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason,
    DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext, PluginError,
    PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

pub const MODDB_DECRYPTER_ID: &str = "decrypter:ModDbComDecrypter";
pub const MODDB_HOST_ID: &str = "moddbdecrypted.com";

pub const MODDB_URL_PATTERN: &str = r"https?://(?:www\.)?(?:moddb\.com)/(games|mods|engines|groups)/([\w+\-]+)(/(addons|downloads)(/page/\d+|/[\w\-]+)?)?";

pub const MODDB_HOSTER_URL_PATTERN: &str = r"https?://(www\.)?moddbdecrypted\.com/(games|mods|engines|groups)/.*?/(addons|downloads)/[0-9a-z-]+";

pub fn decrypter_manifest() -> PluginManifest {
    PluginManifest {
        id: MODDB_DECRYPTER_ID.to_string(),
        kind: PluginKind::Decrypter,
        name: "ModDbComDecrypter".to_string(),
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
        url_patterns: vec![MODDB_URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

pub fn hoster_manifest() -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{MODDB_HOST_ID}"),
        kind: PluginKind::Host,
        name: "ModDbCom".to_string(),
        display_name: Some("moddb.com".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![MODDB_HOST_ID.to_string(), format!("*.{MODDB_HOST_ID}")],
        url_patterns: vec![MODDB_HOSTER_URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(MODDB_URL_PATTERN).expect("moddb decrypter url pattern regex is valid")
});
static SINGLE_ITEM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i).+/(addons|downloads)/([\w\-]+)$").expect("moddb single item regex is valid")
});
static NO_FILES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r">\s*No files were found matching the criteria specified")
        .expect("moddb no files regex is valid")
});
static WINDOW_OPEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"window\.open\('(.*?)'").expect("moddb window open regex is valid")
});
static MIRROR_ID_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"id="downloads(\d+)report""#,
        r#"siteareaid=(\d+)""#,
        r"start/(\d+)",
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("moddb mirror id regex is valid"))
    .collect()
});
static STANDARD_MIRROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"attr\("href", "(.*?)&amp;"#).expect("moddb standard mirror regex is valid")
});
static MIRROR_LINK_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"Mirror provided by FDCCDN.*?<a href="(.*?)""#,
        r#"http://www\.fdcservers\.net.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #4.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #5.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #6.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #8.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #10.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #11.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB #13.*?<a href="(.*?)""#,
        r#"Mirror provided by Mod DB.*?<a href="(.*?)""#,
        r#"Click to <a href="(.*?)</a>"#,
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("moddb mirror link regex is valid"))
    .collect()
});
static CLICK_TO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Click to <a href="(.*?)</a>"#).expect("moddb click-to regex is valid")
});
static MIRROR_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(/downloads/mirror/[^<>"]*?)""#).expect("moddb mirror path regex is valid")
});
static FILENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<h5>Filename</h5>.*?<span class="summary">(.*?)</span>"#)
        .expect("moddb filename regex is valid")
});
static SIZE_BYTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<h5>Size</h5>.*?<span class="summary">.*?\((.*?bytes)\)</span>"#)
        .expect("moddb size bytes regex is valid")
});
static SIZE_FALLBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<h5>Size</h5>.*?<span class="summary">(.*?)\("#)
        .expect("moddb size fallback regex is valid")
});
static DECIMAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]+)[.,:]([0-9]+)").expect("moddb decimal regex is valid"));
static INTEGER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([0-9]+)").expect("moddb integer regex is valid"));

fn invalid_file_item(slug: &str) -> bool {
    matches!(slug, "add" | "feed" | "page")
}

fn single_item_slug(url: &str) -> Option<String> {
    SINGLE_ITEM_RE.captures(url).map(|caps| caps[2].to_string())
}

struct FetchedPage {
    status: u16,
    url: Url,
    cf_mitigated: Option<String>,
    body: String,
}

fn cloudflare_challenge(page: &FetchedPage) -> bool {
    if page
        .cf_mitigated
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("challenge"))
    {
        return true;
    }
    if page.status != 403 && page.status != 503 {
        return false;
    }
    let body = page.body.to_ascii_lowercase();
    [
        "just a moment",
        "challenge-platform",
        "cf-chl",
        "window._cf_chl_opt",
    ]
    .iter()
    .any(|marker| body.contains(marker))
}

async fn fetch_page(
    http: &dyn HttpClient,
    cancel: &CancellationToken,
    profile: &mut BrowserProfile,
    url: Url,
) -> Result<FetchedPage, PluginError> {
    if cancel.is_cancelled() {
        return Err(PluginError::stopped());
    }
    let response = http
        .request(profile, RequestSpec::get(url))
        .await
        .map_err(map_http_error)?;
    let status = response.status;
    let url = response.url.clone();
    let cf_mitigated = response.header("cf-mitigated").map(str::to_string);
    let body = response.body.text().await.map_err(map_http_error)?;
    if cancel.is_cancelled() {
        return Err(PluginError::stopped());
    }
    Ok(FetchedPage {
        status,
        url,
        cf_mitigated,
        body,
    })
}

fn page_error(page: &FetchedPage) -> Option<PluginError> {
    if page.status == 404 {
        return Some(PluginError::decrypter(
            DecrypterRetryReason::FileNotFound,
            "moddb page not found (status 404)",
        ));
    }
    if cloudflare_challenge(page) {
        return Some(PluginError::decrypter(
            DecrypterRetryReason::Host,
            format!(
                "moddb blocked by Cloudflare challenge (status {})",
                page.status
            ),
        ));
    }
    if page.status == 503 {
        return Some(PluginError::decrypter(
            DecrypterRetryReason::HostRateLimit,
            "Server error 503 rate limit reached",
        ));
    }
    None
}

async fn get_single_mirror_page(
    http: &dyn HttpClient,
    cancel: &CancellationToken,
    profile: &mut BrowserProfile,
    body: &str,
    current_url: Url,
) -> Result<(Option<String>, String, Url), PluginError> {
    let singlemirrorpage = WINDOW_OPEN_RE
        .captures(body)
        .map(|caps| caps[1].to_string());
    let mirrorid = MIRROR_ID_RES
        .iter()
        .find_map(|regex| regex.captures(body).map(|caps| caps[1].to_string()));
    let mut body = body.to_string();
    let mut current_url = current_url;
    if let Some(mirrorid) = mirrorid {
        let url = Url::parse(&format!(
            "https://www.moddb.com/downloads/start/{mirrorid}/all"
        ))
        .map_err(|_| PluginError::defect("moddb invalid mirror url"))?;
        let page = fetch_page(http, cancel, profile, url).await?;
        body = page.body;
        current_url = page.url;
    } else if let Some(path) = STANDARD_MIRROR_RE
        .captures(&body)
        .map(|caps| caps[1].to_string())
    {
        let url = Url::parse(&format!("http://www.moddb.com{path}"))
            .map_err(|_| PluginError::defect("moddb invalid mirror url"))?;
        let page = fetch_page(http, cancel, profile, url).await?;
        body = page.body;
        current_url = page.url;
    }
    Ok((singlemirrorpage, body, current_url))
}

fn parse_file_info(body: &str) -> (Option<String>, Option<i64>) {
    let filename = FILENAME_RE.captures(body).and_then(|caps| {
        let decoded = html::html_unescape(&caps[1]);
        let trimmed = decoded.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    });
    let size_raw = SIZE_BYTES_RE
        .captures(body)
        .or_else(|| SIZE_FALLBACK_RE.captures(body))
        .map(|caps| caps[1].to_string());
    let size = size_raw.as_deref().and_then(parse_size_text);
    (filename, size)
}

fn parse_size_text(raw: &str) -> Option<i64> {
    let value = raw.replace(',', "");
    let lower = value.to_ascii_lowercase();
    let number = if let Some(caps) = DECIMAL_RE.captures(&value) {
        let whole: f64 = caps[1].parse().ok()?;
        let frac: f64 = caps[2].parse().ok()?;
        whole + frac / 10f64.powi(caps[2].len() as i32)
    } else {
        INTEGER_RE
            .captures(&value)
            .and_then(|caps| caps[1].parse::<f64>().ok())?
    };
    let base: i64 = if lower.contains("ib") || lower.contains("ig") {
        1024
    } else {
        1000
    };
    let multiplier = if lower.contains("tb") || lower.contains("tib") {
        base.pow(4)
    } else if lower.contains("gb") || lower.contains("gib") {
        base.pow(3)
    } else if lower.contains("mb") || lower.contains("mib") {
        base.pow(2)
    } else if lower.contains("kb") || lower.contains("kib") {
        base
    } else {
        1
    };
    Some((number * multiplier as f64).round() as i64)
}

/// `ModDbComDecrypter` decrypter.
pub struct ModDbComDecrypter {
    id: PluginId,
}

impl Default for ModDbComDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl ModDbComDecrypter {
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("ModDbComDecrypter"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for ModDbComDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        if cx.cancel.is_cancelled() {
            return Err(PluginError::stopped());
        }
        let contenturl = input.url.trim();
        let title_slug = URL_RE
            .captures(contenturl)
            .and_then(|caps| caps.get(2))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| {
                PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid moddb url")
            })?;
        let mut profile = plugin_profile();
        if SINGLE_ITEM_RE.is_match(contenturl) {
            let slug = single_item_slug(contenturl).ok_or_else(|| {
                PluginError::decrypter(
                    DecrypterRetryReason::FileNotFound,
                    "invalid moddb file item",
                )
            })?;
            if invalid_file_item(&slug) {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::FileNotFound,
                    "invalid moddb file item",
                ));
            }
            let url = Url::parse(contenturl).map_err(|_| {
                PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid moddb url")
            })?;
            let page = fetch_page(cx.http.as_ref(), &cx.cancel, &mut profile, url).await?;
            if let Some(err) = page_error(&page) {
                return Err(err);
            }
            get_single_mirror_page(
                cx.http.as_ref(),
                &cx.cancel,
                &mut profile,
                &page.body,
                page.url.clone(),
            )
            .await?;
            let output_url = contenturl.replace("moddb.com/", "moddbdecrypted.com/");
            let mut link = CrawledLink::new(
                LinkId(1),
                output_url,
                PluginId::hoster(MODDB_HOST_ID),
                cx.clock.now_ms(),
            );
            link.url_origin = Some(input.url.clone());
            if cx.cancel.is_cancelled() {
                return Err(PluginError::stopped());
            }
            cx.distribute(vec![link]);
            return Ok(());
        }

        let mut content_url = contenturl.to_string();
        let lower = content_url.to_ascii_lowercase();
        if !lower.contains("/addons") && !lower.contains("/downloads") {
            content_url.push_str("/downloads");
        }
        let url = Url::parse(&content_url).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid moddb url")
        })?;
        let page = fetch_page(cx.http.as_ref(), &cx.cancel, &mut profile, url).await?;
        if let Some(err) = page_error(&page) {
            return Err(err);
        }
        if NO_FILES_RE.is_match(&page.body) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "No files were found matching the criteria specified",
            ));
        }
        let item_re = Regex::new(&format!(
            r"(/[\w\-]+/{title_slug}/(addons|downloads)/([\w\-]+))"
        ))
        .map_err(|_| {
            PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "invalid moddb item regex",
            )
        })?;
        let package_name = title_slug.replace('-', " ").trim().to_string();
        let package_key = format!("moddb://slug/{title_slug}");
        let mut raw_matches = 0usize;
        let mut next_id = 1u64;
        let mut links = Vec::new();
        for caps in item_re.captures_iter(&page.body) {
            raw_matches += 1;
            let item = &caps[3];
            if item.starts_with("feed") || item.starts_with("page") {
                continue;
            }
            let downloadlink = &caps[1];
            let Some(slug) = single_item_slug(downloadlink) else {
                continue;
            };
            if invalid_file_item(&slug) {
                continue;
            }
            let fullurl = html::resolve_url(&page.url, downloadlink).ok_or_else(|| {
                PluginError::decrypter(
                    DecrypterRetryReason::PluginDefect,
                    "invalid moddb child url",
                )
            })?;
            let mut link = CrawledLink::new(
                LinkId(next_id),
                fullurl,
                PluginId::decrypter("ModDbComDecrypter"),
                cx.clock.now_ms(),
            );
            next_id += 1;
            link.url_origin = Some(input.url.clone());
            link.properties.insert(
                "packageName".to_string(),
                Value::String(package_name.clone()),
            );
            link.properties
                .insert("packageKey".to_string(), Value::String(package_key.clone()));
            links.push(link);
        }
        if raw_matches == 0 {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::PluginDefect,
                "moddb download list empty",
            ));
        }
        if cx.cancel.is_cancelled() {
            return Err(PluginError::stopped());
        }
        if !links.is_empty() {
            cx.distribute(links);
        }
        Ok(())
    }
}

/// All native ModDb decrypters with manifests.
pub fn builtin_decrypters() -> Vec<(PluginManifest, std::sync::Arc<dyn DecrypterPlugin>)> {
    vec![(
        decrypter_manifest(),
        std::sync::Arc::new(ModDbComDecrypter::new()),
    )]
}

enum HosterPageError {
    NotFound,
    RateLimited,
    Cloudflare(u16),
    Defect(String),
    Transport(PluginError),
}

impl HosterPageError {
    fn into_plugin_error(self, not_found: PluginError) -> PluginError {
        match self {
            Self::NotFound => not_found,
            Self::RateLimited => {
                PluginError::temp_unavailable("Server error 503 rate limit reached")
            }
            Self::Cloudflare(status) => PluginError::temp_unavailable(format!(
                "moddb blocked by Cloudflare challenge (status {status})"
            )),
            Self::Defect(message) => PluginError::defect(message),
            Self::Transport(error) => error,
        }
    }
}

fn page_url_from_link(raw: &str) -> Option<Url> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let rewritten = parsed.as_str().replace("moddbdecrypted.com/", "moddb.com/");
    let url = Url::parse(&rewritten).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

async fn fetch_file_page(
    link: &DownloadLink,
    cx: &PluginContext,
    profile: &mut BrowserProfile,
) -> Result<(FetchedPage, Option<String>, Option<i64>), HosterPageError> {
    let url = page_url_from_link(&link.url)
        .ok_or_else(|| HosterPageError::Defect("moddb invalid url".to_string()))?;
    let page = fetch_page(cx.http.as_ref(), &cx.cancel, profile, url)
        .await
        .map_err(HosterPageError::Transport)?;
    if page.status == 404 {
        return Err(HosterPageError::NotFound);
    }
    if cloudflare_challenge(&page) {
        return Err(HosterPageError::Cloudflare(page.status));
    }
    if page.status == 503 {
        return Err(HosterPageError::RateLimited);
    }
    if page.body.contains("An error has occured")
        || page
            .body
            .contains("The download requested could not be found")
    {
        return Err(HosterPageError::NotFound);
    }
    let (filename, size) = parse_file_info(&page.body);
    Ok((page, filename, size))
}

fn clean_mirror_link(raw: &str) -> String {
    let trimmed = raw.trim();
    let end = trimmed.find(['"', '>', '<']).unwrap_or(trimmed.len());
    trimmed[..end].trim().to_string()
}

fn first_mirror_capture(regex: &Regex, body: &str) -> Option<String> {
    regex
        .captures_iter(body)
        .map(|caps| clean_mirror_link(&caps[1]))
        .find(|candidate| !candidate.is_empty() && !candidate.contains("members/register"))
}

fn find_mirror_candidate(regexes: &[Regex], body: &str) -> Option<String> {
    regexes
        .iter()
        .find_map(|regex| first_mirror_capture(regex, body))
}

/// `ModDbCom` hoster for `moddbdecrypted.com` links.
pub struct ModDbCom {
    id: PluginId,
}

impl Default for ModDbCom {
    fn default() -> Self {
        Self::new()
    }
}

impl ModDbCom {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(MODDB_HOST_ID),
        }
    }
}

#[async_trait]
impl HostPlugin for ModDbCom {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        true
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let mut profile = plugin_profile();
        let (_, filename, size) = match fetch_file_page(link, cx, &mut profile).await {
            Ok(page_info) => page_info,
            Err(HosterPageError::NotFound) => {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            Err(err) => {
                return Err(err.into_plugin_error(PluginError::offline("moddb file not found")));
            }
        };
        if let Some(filename) = filename {
            link.name = filename.clone();
            link.final_filename = Some(filename);
        }
        if let Some(size) = size {
            link.size = Some(size);
        }
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let mut profile = plugin_profile();
        let (page, filename, size) = fetch_file_page(link, cx, &mut profile)
            .await
            .map_err(|err| err.into_plugin_error(PluginError::offline("moddb file not found")))?;
        if let Some(filename) = filename {
            link.name = filename.clone();
            link.final_filename = Some(filename);
        }
        if let Some(size) = size {
            link.size = Some(size);
        }
        let (single, mut body, mut current_url) = get_single_mirror_page(
            cx.http.as_ref(),
            &cx.cancel,
            &mut profile,
            &page.body,
            page.url,
        )
        .await?;
        let mut dllink = find_mirror_candidate(&MIRROR_LINK_RES, &body);
        if dllink.is_none() {
            if let Some(single) = single {
                let url = Url::parse(&format!("http://www.moddb.com{single}"))
                    .map_err(|_| PluginError::defect("moddb invalid mirror url"))?;
                let page = fetch_page(cx.http.as_ref(), &cx.cancel, &mut profile, url).await?;
                body = page.body;
                current_url = page.url;
                dllink = first_mirror_capture(&CLICK_TO_RE, &body);
            }
        }
        if dllink.is_none() {
            dllink = MIRROR_PATH_RE
                .captures(&body)
                .map(|caps| clean_mirror_link(&caps[1]))
                .filter(|candidate| !candidate.contains("members/register"));
        }
        let dllink = dllink.ok_or_else(|| PluginError::defect("moddb: no mirror link found"))?;
        let resolved = html::resolve_url(&current_url, dllink.trim())
            .ok_or_else(|| PluginError::defect("moddb invalid mirror url"))?;
        link.availability = Availability::Online;
        link.resumeable = Some(true);
        Ok(DownloadableSpec {
            url: resolved,
            headers: vec![("Referer".to_string(), current_url.to_string())],
            filename: (!link.name.trim().is_empty()).then(|| link.name.clone()),
            size: link.size,
            resumeable: true,
            max_chunks: 0,
            range_supported: None,
            hash_info: link.hash_info.clone(),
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
    use rd_plugin_api::testkit::{
        assert_manifest_valid, assert_matcher_table, CrawlHarness, FixtureResponse, Method,
        PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;
    use crate::registry;

    fn decrypter_id() -> PluginId {
        PluginId::decrypter("ModDbComDecrypter")
    }

    fn hoster_id() -> PluginId {
        PluginId::hoster(MODDB_HOST_ID)
    }

    fn multi_harness(response: FixtureResponse) -> CrawlHarness {
        let harness = CrawlHarness::new(decrypter_id());
        harness.expect(
            Method::Get,
            "https://www.moddb.com/games/demo-game/downloads",
            response,
        );
        harness
    }

    async fn run_multi(harness: &CrawlHarness) -> Result<(), PluginError> {
        let plugin = ModDbComDecrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.moddb.com/games/demo-game"),
                &mut cx,
            )
            .await
    }

    fn hoster_harness(env: PluginEnvironment) -> PluginTestHarness {
        PluginTestHarness::new(hoster_id(), env)
    }

    #[test]
    fn manifest_validates_matches_and_registers() {
        let decrypter = assert_manifest_valid(&decrypter_manifest());
        let hoster = assert_manifest_valid(&hoster_manifest());
        assert_eq!(decrypter.id, decrypter_id());
        assert_eq!(hoster.id, hoster_id());
        for raw in [
            "http://moddb.com/games/a",
            "https://www.moddb.com/mods/some-mod/downloads/demo-file",
            "https://moddb.com/engines/source/addons/demo-addon",
        ] {
            assert!(
                decrypter.matches_url(&Url::parse(raw).expect("url")),
                "decrypter should match {raw}"
            );
        }
        for raw in [
            "https://invalid.invalid/__fixture_invalid__",
            "https://moddb.com/other/foo",
        ] {
            assert!(
                !decrypter.matches_url(&Url::parse(raw).expect("url")),
                "decrypter should reject {raw}"
            );
        }
        // Legacy pattern is unanchored, so a trailing subpath still matches as a prefix.
        assert!(
            decrypter.matches_url(&Url::parse("https://moddb.com/games/foo/other").expect("url"))
        );
        for raw in [
            "https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file",
            "http://moddbdecrypted.com/mods/demo-game/addons/demo-addon",
        ] {
            assert!(
                hoster.matches_url(&Url::parse(raw).expect("url")),
                "hoster should match {raw}"
            );
        }
        assert!(!hoster.matches_url(&Url::parse("https://www.moddb.com/games/a").expect("url")));
        let registry = registry();
        assert!(registry.decrypter_by_id(&decrypter_id()).is_some());
        assert!(registry.host_plugin_by_id(&hoster_id()).is_some());
        assert_matcher_table(
            &registry,
            &[
                (
                    "https://www.moddb.com/games/demo-game",
                    "decrypter:ModDbComDecrypter",
                ),
                (
                    "https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file",
                    "hoster:moddbdecrypted.com",
                ),
            ],
        );
    }

    #[tokio::test]
    async fn decrypter_single_item_rewrites_host_and_fetches_mirror_page() {
        let url = "https://www.moddb.com/games/demo-game/downloads/demo-file";
        let start_url = "https://www.moddb.com/downloads/start/42/all";
        let harness = CrawlHarness::new(decrypter_id());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::ok().text(
                "<div id=\"downloads42report\"></div><script>window.open('/downloads/mirror/abc')</script>",
            ),
        );
        harness.expect(
            Method::Get,
            start_url,
            FixtureResponse::ok().text("<html>mirrors</html>"),
        );
        let plugin = ModDbComDecrypter::new();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect("decrypt");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file"
        );
        assert_eq!(links[0].plugin_id, hoster_id());
        assert_eq!(links[0].url_origin.as_deref(), Some(url));
        assert!(links[0].properties.is_empty());
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].url.as_str(), url);
        assert_eq!(recorded[1].url.as_str(), start_url);
    }

    #[tokio::test]
    async fn decrypter_rejects_invalid_single_item_slugs_without_http() {
        let plugin = ModDbComDecrypter::new();
        for slug in ["add", "feed", "page"] {
            let harness = CrawlHarness::new(decrypter_id());
            let url = format!("https://www.moddb.com/games/demo-game/downloads/{slug}");
            let mut cx = harness.context();
            let err = plugin
                .decrypt(CryptedLink::new(&url), &mut cx)
                .await
                .expect_err("invalid slug");
            assert_eq!(
                err.kind,
                PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
            );
            assert!(harness.recorded().is_empty());
        }
    }

    #[tokio::test]
    async fn decrypter_multi_item_appends_downloads_parses_packages_and_skips_invalid() {
        let body = concat!(
            "<a href=\"/games/demo-game/downloads/demo-mod\">a</a>",
            "<a href=\"/games/demo-game/downloads/page/2\">b</a>",
            "<a href=\"/games/demo-game/downloads/feed\">c</a>",
            "<a href=\"/games/demo-game/downloads/add\">d</a>",
            "<a href=\"/games/demo-game/addons/demo-addon\">e</a>",
            "<a href=\"/games/other-game/downloads/other\">f</a>",
        );
        let harness = multi_harness(FixtureResponse::ok().text(body));
        run_multi(&harness).await.expect("decrypt");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 2, "links: {links:?}");
        assert_eq!(
            links[0].url,
            "https://www.moddb.com/games/demo-game/downloads/demo-mod"
        );
        assert_eq!(
            links[1].url,
            "https://www.moddb.com/games/demo-game/addons/demo-addon"
        );
        for link in &links {
            assert_eq!(link.plugin_id, decrypter_id());
            assert_eq!(
                link.properties.get("packageName"),
                Some(&Value::String("demo game".to_string()))
            );
            assert_eq!(
                link.properties.get("packageKey"),
                Some(&Value::String("moddb://slug/demo-game".to_string()))
            );
        }
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].url.as_str(),
            "https://www.moddb.com/games/demo-game/downloads"
        );
    }

    #[tokio::test]
    async fn decrypter_multi_item_errors_and_no_files_marker() {
        let harness = multi_harness(FixtureResponse::new(404));
        let err = run_multi(&harness).await.expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        harness.assert_all_consumed();

        let harness = multi_harness(FixtureResponse::new(503));
        let err = run_multi(&harness).await.expect_err("503");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::HostRateLimit)
        );
        assert_eq!(err.message, "Server error 503 rate limit reached");
        harness.assert_all_consumed();

        let harness = multi_harness(
            FixtureResponse::ok()
                .text("<div>\nNo files were found matching the criteria specified</div>"),
        );
        let err = run_multi(&harness).await.expect_err("no files");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        harness.assert_all_consumed();

        let harness = multi_harness(FixtureResponse::ok().text("<html>nothing</html>"));
        let err = run_multi(&harness).await.expect_err("empty list");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
        harness.assert_all_consumed();

        let harness = multi_harness(
            FixtureResponse::ok().text("<a href=\"/games/demo-game/downloads/add\">d</a>"),
        );
        run_multi(&harness).await.expect("filtered list ok");
        assert!(harness.links().is_empty());
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn decrypter_cloudflare_challenge_is_reported() {
        let url = "https://www.moddb.com/games/demo-game/downloads/demo-file";
        let harness = CrawlHarness::new(decrypter_id());
        harness.expect(
            Method::Get,
            url,
            FixtureResponse::new(403)
                .header("cf-mitigated", "challenge")
                .text("Just a moment..."),
        );
        let plugin = ModDbComDecrypter::new();
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new(url), &mut cx)
            .await
            .expect_err("cloudflare");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Host)
        );
        assert!(err.message.contains("Cloudflare challenge"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn hoster_check_link_rewrites_host_and_parses_file_info() {
        let rewritten = "https://www.moddb.com/games/demo-game/downloads/demo-file";
        let harness = hoster_harness(PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            rewritten,
            FixtureResponse::ok().text(
                "<h5>Filename</h5><span class=\"summary\">Demo File.zip</span><h5>Size</h5><span class=\"summary\">1.33kb (1,364 bytes)</span>",
            ),
        );
        let plugin = ModDbCom::new();
        let mut link =
            harness.link("https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "Demo File.zip");
        assert_eq!(link.final_filename.as_deref(), Some("Demo File.zip"));
        assert_eq!(link.size, Some(1364));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url.as_str(), rewritten);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn hoster_handle_free_resolves_mirror_and_skips_register() {
        let rewritten = "https://www.moddb.com/games/demo-game/downloads/demo-file";
        let start_url = "https://www.moddb.com/downloads/start/42/all";
        let harness = hoster_harness(PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            rewritten,
            FixtureResponse::ok().text(
                "<h5>Filename</h5><span class=\"summary\">totala.zip</span><h5>Size</h5><span class=\"summary\">0.63kb (649 bytes)</span><div id=\"downloads42report\"></div>",
            ),
        );
        harness.expect(
            Method::Get,
            start_url,
            FixtureResponse::ok().text(
                "Mirror provided by FDCCDN <a href=\"https://moddb.com/members/register?\">reg</a> Click to <a href=\"https://cdn.example/totala.zip\">download</a>",
            ),
        );
        let plugin = ModDbCom::new();
        let mut link =
            harness.link("https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(spec.url, "https://cdn.example/totala.zip");
        assert_eq!(spec.filename.as_deref(), Some("totala.zip"));
        assert_eq!(spec.size, Some(649));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 0);
        assert!(spec
            .headers
            .iter()
            .any(|(name, value)| name == "Referer" && value == start_url));
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.resumeable, Some(true));
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].url.as_str(), rewritten);
        assert_eq!(recorded[1].url.as_str(), start_url);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn hoster_maps_not_found_and_missing_mirror() {
        let rewritten = "https://www.moddb.com/games/demo-game/downloads/demo-file";
        let input = "https://www.moddbdecrypted.com/games/demo-game/downloads/demo-file";
        let plugin = ModDbCom::new();

        let check = hoster_harness(PluginEnvironment::LinkCheck);
        check.expect(Method::Get, rewritten, FixtureResponse::new(404));
        let mut link = check.link(input);
        let availability = check
            .check_link(&plugin, &mut link, None)
            .await
            .expect("404 check offline ok");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        check.assert_all_consumed();

        let handle = hoster_harness(PluginEnvironment::Download);
        handle.expect(Method::Get, rewritten, FixtureResponse::new(404));
        let mut link = handle.link(input);
        let err = handle
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("404 handle offline error");
        assert_eq!(err.kind, PluginErrorKind::Offline);
        handle.assert_all_consumed();

        let off = hoster_harness(PluginEnvironment::Download);
        off.expect(
            Method::Get,
            rewritten,
            FixtureResponse::ok().text(
                "<h5>Filename</h5><span class=\"summary\">totala.zip</span><h5>Size</h5><span class=\"summary\">0.63kb (649 bytes)</span>",
            ),
        );
        let mut link = off.link(input);
        let err = off
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("no mirror defect");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        off.assert_all_consumed();
    }
}
