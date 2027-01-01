//! `PornEmbedParser` family engine ported from
//! `jd/plugins/decrypter/PornEmbedParser.java` (339 lines, revision 52640).
//!
//! Drives the 25 legacy subclasses from a [`PornEmbedConfig`] with optional
//! [`PornEmbedOverrides`] hooks for subclass quirks. Also hosts the shared HTML/form
//! helpers used by the other decrypter family engines in this crate.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};

/// Maximum number of same-site redirects followed by the manual redirect loop
/// (`redirectCounter >= 20` in the legacy source).
pub const MAX_EMBED_REDIRECTS: usize = 20;

/// Per-site configuration for the `PornEmbedParser` engine. Slice C overlays carry one
/// of these per legacy subclass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PornEmbedConfig {
    /// Plugin name without the `decrypter:` prefix (legacy class name).
    pub id: String,
    /// Manifest display name.
    pub name: String,
    /// Primary host used when rewriting dead domains (`getHost()` in legacy).
    pub host: String,
    /// Manifest URL regexes; also used as "handled by this plugin" patterns (`canHandle`).
    pub url_patterns: Vec<String>,
    /// Hosts rewritten to [`Self::host`] in [`Self::url_patterns`] inputs (`getDeadDomains`).
    pub dead_domains: Vec<String>,
    /// Referer header applied to every request (`prepareBrowser`).
    pub referer: Option<String>,
    /// `returnRedirectToUnsupportedLinkAsResult`: return external redirect target instead of failing.
    pub return_redirect_to_unsupported_link: bool,
    /// `assumeSelfhostedContentOnNoResults`.
    pub assume_selfhosted_on_no_results: bool,
    /// `assumeOfflineOnNoResults`.
    pub assume_offline_on_no_results: bool,
    /// `selfhostedContentSkipAvailablecheck` (legacy default true).
    pub selfhosted_skip_available_check: bool,
    /// HTTP statuses treated as offline; empty means the legacy default `404`/`410`.
    pub offline_statuses: Vec<u16>,
    /// Regexes matched against the page body for offline markers.
    pub offline_markers: Vec<String>,
    /// Substrings matched against the page URL or redirect location for offline markers.
    pub offline_url_contains: Vec<String>,
    /// Regexes matched against page body or URL for selfhosted content.
    pub selfhosted_markers: Vec<String>,
    /// Regex extracting the file title (capture group 1, else whole match).
    pub title_regex: Option<String>,
    /// Regex restricting the embed parse source (`getParseSource` capture group 1, else whole match).
    pub parse_source_pattern: Option<String>,
    /// Regexes an embed URL must match to be emitted (`FEATURE.XXX` plugin match analogue).
    pub embed_allow_patterns: Vec<String>,
    /// Regexes an embed URL must not match (legacy subclass `allowResult` denials).
    pub embed_deny_patterns: Vec<String>,
    /// 1-based capture group read from the first matching URL pattern when no title body regex matched
    /// (legacy `new Regex(param.getCryptedUrl(), getSupportedLinks()).getMatch(n)`).
    pub title_url_group: Option<usize>,
    /// Replace `-` with spaces in the URL-derived title before trimming (legacy `replace("-", " ").trim()`).
    pub title_url_replace_dashes: bool,
    /// Body regexes that must all be absent for the page to be offline (legacy `!containsHTML(...)`).
    pub offline_if_body_lacks: Vec<String>,
}

impl Default for PornEmbedConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            url_patterns: Vec::new(),
            dead_domains: Vec::new(),
            referer: None,
            return_redirect_to_unsupported_link: false,
            assume_selfhosted_on_no_results: false,
            assume_offline_on_no_results: false,
            selfhosted_skip_available_check: true,
            offline_statuses: Vec::new(),
            offline_markers: Vec::new(),
            offline_url_contains: Vec::new(),
            selfhosted_markers: Vec::new(),
            title_regex: None,
            parse_source_pattern: None,
            embed_allow_patterns: Vec::new(),
            embed_deny_patterns: Vec::new(),
            title_url_group: None,
            title_url_replace_dashes: false,
            offline_if_body_lacks: Vec::new(),
        }
    }
}

/// Response view handed to [`PornEmbedOverrides`] hooks.
#[derive(Debug, Clone, Copy)]
pub struct PornEmbedPage<'a> {
    pub status: u16,
    pub url: &'a Url,
    pub body: &'a str,
    pub redirect_location: Option<&'a str>,
}

/// Subclass hooks that cannot be expressed as config data. Every method returns `None`
/// (or the default) so the engine falls back to the config-driven behavior.
pub trait PornEmbedOverrides: Send + Sync {
    /// Extra request headers (`prepareBrowser`).
    fn prepare_profile(&self, _profile: &mut BrowserProfile) {}

    /// Override the content URL (`getContentURL`) before dead-domain rewriting.
    fn content_url(&self, _config: &PornEmbedConfig, _input: &CryptedLink) -> Option<String> {
        None
    }

    /// Override offline detection (`isOffline`).
    fn is_offline(&self, _config: &PornEmbedConfig, _page: &PornEmbedPage<'_>) -> Option<bool> {
        None
    }

    /// Override selfhosted detection (`isSelfhosted`).
    fn is_selfhosted(&self, _config: &PornEmbedConfig, _page: &PornEmbedPage<'_>) -> Option<bool> {
        None
    }

    /// Override file title extraction (`getFileTitle`).
    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        _input: &CryptedLink,
        _page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        None
    }

    /// Transform the parse source (`getParseSource`).
    fn parse_source<'a>(&self, body: &'a str) -> &'a str {
        body
    }

    /// Replace the whole flow before any HTTP request (`CryptedLink` pre-processing).
    fn pre_process(
        &self,
        _config: &PornEmbedConfig,
        _input: &CryptedLink,
    ) -> Option<Vec<CrawledLink>> {
        None
    }

    /// Override embed URL extraction (`getEmbedURLs`).
    fn embed_urls(
        &self,
        _config: &PornEmbedConfig,
        _page: &PornEmbedPage<'_>,
        _base: &Url,
    ) -> Option<Vec<Url>> {
        None
    }

    /// Override result filtering (`allowResult`).
    fn allow_result(&self, _url: &Url) -> Option<bool> {
        None
    }

    /// Mutate every produced link (`decryptIt` post-processing overrides).
    fn post_process(
        &self,
        _config: &PornEmbedConfig,
        _input: &CryptedLink,
        _page: Option<&PornEmbedPage<'_>>,
        _link: &mut CrawledLink,
    ) {
    }

    /// Extra fallback links fetched after the main page produced no results.
    fn extra_links<'a>(
        &'a self,
        _config: &'a PornEmbedConfig,
        _input: &'a CryptedLink,
        _page: &'a PornEmbedPage<'a>,
        _cx: &'a CrawlContext,
    ) -> Option<PornEmbedExtraLinks<'a>> {
        None
    }
}

/// Boxed future returned by [`PornEmbedOverrides::extra_links`].
pub type PornEmbedExtraLinks<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<CrawledLink>, PluginError>> + Send + 'a>>;

/// Default strategy: every hook defers to [`PornEmbedConfig`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPornEmbedOverrides;

impl PornEmbedOverrides for DefaultPornEmbedOverrides {}

struct CompiledPornEmbed {
    self_patterns: Vec<Regex>,
    offline_markers: Vec<Regex>,
    selfhosted_markers: Vec<Regex>,
    title: Option<Regex>,
    parse_source: Option<Regex>,
    embed_allow: Vec<Regex>,
    embed_deny: Vec<Regex>,
    offline_body_lacks: Vec<Regex>,
}

fn compile_all(patterns: &[String]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern)
                .unwrap_or_else(|err| panic!("invalid porn-embed regex {pattern}: {err}"))
        })
        .collect()
}

impl CompiledPornEmbed {
    fn new(config: &PornEmbedConfig) -> Self {
        Self {
            self_patterns: compile_all(&config.url_patterns),
            offline_markers: compile_all(&config.offline_markers),
            selfhosted_markers: compile_all(&config.selfhosted_markers),
            title: config
                .title_regex
                .as_ref()
                .map(|pattern| compile_one(pattern, "title_regex")),
            parse_source: config
                .parse_source_pattern
                .as_ref()
                .map(|pattern| compile_one(pattern, "parse_source_pattern")),
            embed_allow: compile_all(&config.embed_allow_patterns),
            embed_deny: compile_all(&config.embed_deny_patterns),
            offline_body_lacks: compile_all(&config.offline_if_body_lacks),
        }
    }
}

fn compile_one(pattern: &str, field: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|err| panic!("invalid porn-embed {field} regex {pattern}: {err}"))
}

struct FetchedPage {
    status: u16,
    url: Url,
    body: String,
    redirect_location: Option<String>,
}

enum FetchOutcome {
    Page(FetchedPage),
    ExternalRedirect(Url),
}

/// Config-driven `PornEmbedParser` engine.
pub struct PornEmbedPlugin {
    id: PluginId,
    config: PornEmbedConfig,
    rules: CompiledPornEmbed,
    overrides: Arc<dyn PornEmbedOverrides>,
}

impl PornEmbedPlugin {
    /// Build the engine from a config with default overrides.
    pub fn new(config: PornEmbedConfig) -> Self {
        Self::with_overrides(config, Arc::new(DefaultPornEmbedOverrides))
    }

    /// Build the engine with explicit subclass hooks.
    pub fn with_overrides(config: PornEmbedConfig, overrides: Arc<dyn PornEmbedOverrides>) -> Self {
        let rules = CompiledPornEmbed::new(&config);
        let id = PluginId::decrypter(&config.id);
        Self {
            id,
            config,
            rules,
            overrides,
        }
    }

    /// Config carried by this engine.
    pub fn config(&self) -> &PornEmbedConfig {
        &self.config
    }

    /// Manifest describing this configured engine.
    pub fn manifest(&self) -> PluginManifest {
        porn_embed_manifest(&self.config)
    }

    fn profile(&self) -> BrowserProfile {
        let mut profile = plugin_profile();
        if let Some(referer) = &self.config.referer {
            profile.set_header("Referer", referer);
        }
        self.overrides.prepare_profile(&mut profile);
        profile
    }

    fn content_url(&self, input: &CryptedLink) -> String {
        if let Some(url) = self.overrides.content_url(&self.config, input) {
            return url;
        }
        let Ok(mut url) = Url::parse(input.url.trim()) else {
            return input.url.clone();
        };
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let dead = self
            .config
            .dead_domains
            .iter()
            .any(|domain| domain.eq_ignore_ascii_case(&host));
        if dead && !self.config.host.is_empty() {
            let _ = url.set_host(Some(&self.config.host));
        }
        url.to_string()
    }

    fn can_handle(&self, url: &Url) -> bool {
        self.rules
            .self_patterns
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
    }

    fn is_offline(&self, page: &PornEmbedPage<'_>) -> bool {
        if let Some(value) = self.overrides.is_offline(&self.config, page) {
            return value;
        }
        let statuses_offline = if self.config.offline_statuses.is_empty() {
            matches!(page.status, 404 | 410)
        } else {
            self.config.offline_statuses.contains(&page.status)
        };
        if statuses_offline {
            return true;
        }
        if self
            .rules
            .offline_markers
            .iter()
            .any(|pattern| pattern.is_match(page.body))
        {
            return true;
        }
        if !self.rules.offline_body_lacks.is_empty()
            && !self
                .rules
                .offline_body_lacks
                .iter()
                .any(|pattern| pattern.is_match(page.body))
        {
            return true;
        }
        let url = page.url.as_str();
        self.config.offline_url_contains.iter().any(|needle| {
            url.contains(needle.as_str())
                || page
                    .redirect_location
                    .is_some_and(|location| location.contains(needle.as_str()))
        })
    }

    fn is_selfhosted(&self, page: &PornEmbedPage<'_>) -> bool {
        if let Some(value) = self.overrides.is_selfhosted(&self.config, page) {
            return value;
        }
        let url = page.url.as_str();
        self.rules
            .selfhosted_markers
            .iter()
            .any(|pattern| pattern.is_match(page.body) || pattern.is_match(url))
    }

    fn file_title(&self, input: &CryptedLink, page: &PornEmbedPage<'_>) -> Option<String> {
        if let Some(title) = self.overrides.file_title(&self.config, input, page) {
            let title = html::html_unescape(&title).trim().to_string();
            return (!title.is_empty()).then_some(title);
        }
        if let Some(pattern) = self.rules.title.as_ref() {
            if let Some(caps) = pattern.captures(page.body) {
                let raw = caps.get(1).or_else(|| caps.get(0))?.as_str();
                let title = html::html_unescape(raw).trim().to_string();
                if !title.is_empty() {
                    return Some(title);
                }
            }
        }
        self.url_title(input)
    }

    fn url_title(&self, input: &CryptedLink) -> Option<String> {
        let group = self.config.title_url_group?;
        let raw_url = input.url.trim();
        for pattern in &self.rules.self_patterns {
            let Some(caps) = pattern.captures(raw_url) else {
                continue;
            };
            let Some(matched) = caps.get(group) else {
                continue;
            };
            let mut title = matched.as_str().to_string();
            if self.config.title_url_replace_dashes {
                title = title.replace('-', " ");
            }
            let title = html::html_unescape(&title).trim().to_string();
            return (!title.is_empty()).then_some(title);
        }
        None
    }

    fn allow_result(&self, url: &Url) -> bool {
        if let Some(flag) = self.overrides.allow_result(url) {
            return flag;
        }
        if self
            .rules
            .embed_deny
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
        {
            return false;
        }
        if self.can_handle(url) {
            return false;
        }
        if self.rules.embed_allow.is_empty() {
            return true;
        }
        self.rules
            .embed_allow
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
    }

    fn selfhosted_link(&self, input: &CryptedLink, page: &FetchedPage) -> CrawledLink {
        let now = 0;
        let mut link = make_link(LinkId(1), page.url.as_str(), "embed selfhosted", now);
        if let Some(title) = self.file_title(
            input,
            &PornEmbedPage {
                status: page.status,
                url: &page.url,
                body: &page.body,
                redirect_location: page.redirect_location.as_deref(),
            },
        ) {
            link.name = html::sanitize_filename(&format!("{title}.mp4"));
        }
        if self.config.selfhosted_skip_available_check {
            link.availability = Availability::Online;
        }
        link
    }

    fn embed_links(&self, page: &FetchedPage) -> Vec<CrawledLink> {
        let view = PornEmbedPage {
            status: page.status,
            url: &page.url,
            body: &page.body,
            redirect_location: page.redirect_location.as_deref(),
        };
        let urls: Vec<Url> =
            if let Some(urls) = self.overrides.embed_urls(&self.config, &view, &page.url) {
                urls
            } else {
                let source_owned = self.parse_source_owned(&page.body);
                let source = self.overrides.parse_source(&source_owned);
                html_ext::extract_http_links(source, Some(&page.url))
                    .into_iter()
                    .filter_map(|raw| Url::parse(&raw).ok())
                    .collect()
            };
        let mut seen = Vec::new();
        let mut links = Vec::new();
        let page_host = page.url.host_str().unwrap_or("").to_ascii_lowercase();
        for url in urls {
            let same_host = url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case(&page_host));
            let allow_listed = self
                .rules
                .embed_allow
                .iter()
                .any(|pattern| pattern.is_match(url.as_str()));
            if same_host && !allow_listed {
                continue;
            }
            if !self.allow_result(&url) {
                continue;
            }
            let raw = url.to_string();
            if seen.contains(&raw) {
                continue;
            }
            seen.push(raw.clone());
            let mut link = make_link(LinkId(links.len() as u64 + 1), &raw, "embed", 0);
            link.availability = Availability::Unchecked;
            links.push(link);
        }
        links
    }

    fn parse_source_owned(&self, body: &str) -> String {
        match &self.rules.parse_source {
            Some(pattern) => pattern
                .captures(body)
                .and_then(|caps| caps.get(1).or_else(|| caps.get(0)))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
            None => body.to_string(),
        }
    }

    async fn fetch_page(
        &self,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
        follow: bool,
    ) -> Result<FetchedPage, PluginError> {
        check_cancelled(cx)?;
        let request = RequestSpec::get(url.clone()).follow_redirects(follow);
        let resp = cx
            .http
            .request(profile, request)
            .await
            .map_err(map_decrypt_http_error)?;
        let status = resp.status;
        let final_url = resp.url.clone();
        let location = resp.header("location").map(str::to_string);
        let body = resp.body.text().await.map_err(map_decrypt_http_error)?;
        Ok(FetchedPage {
            status,
            url: final_url,
            body,
            redirect_location: location,
        })
    }

    async fn fetch_with_redirect_policy(
        &self,
        start: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<FetchOutcome, PluginError> {
        let start_url = Url::parse(start.trim()).map_err(|_| {
            PluginError::decrypter(DecrypterRetryReason::PluginDefect, "invalid content url")
        })?;
        if !self.config.return_redirect_to_unsupported_link {
            let page = self.fetch_page(&start_url, cx, profile, true).await?;
            return Ok(FetchOutcome::Page(page));
        }
        let mut current = start_url;
        let mut redirects = 0usize;
        loop {
            check_cancelled(cx)?;
            let page = self.fetch_page(&current, cx, profile, false).await?;
            let Some(location) = page.redirect_location.as_deref() else {
                return Ok(FetchOutcome::Page(page));
            };
            let target = resolve_redirect(&page.url, location)?;
            let view = PornEmbedPage {
                status: page.status,
                url: &page.url,
                body: &page.body,
                redirect_location: Some(location),
            };
            if self.is_offline(&view) {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::FileNotFound,
                    "content offline during redirect",
                ));
            }
            redirects += 1;
            if redirects >= MAX_EMBED_REDIRECTS {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::PluginDefect,
                    "too many redirects",
                ));
            }
            if !self.can_handle(&target) {
                return Ok(FetchOutcome::ExternalRedirect(target));
            }
            current = target;
        }
    }

    async fn run(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
    ) -> Result<Vec<CrawledLink>, PluginError> {
        if let Some(links) = self.overrides.pre_process(&self.config, input) {
            return Ok(links);
        }
        let content_url = self.content_url(input);
        let mut profile = self.profile();
        let page = match self
            .fetch_with_redirect_policy(&content_url, cx, &mut profile)
            .await?
        {
            FetchOutcome::ExternalRedirect(target) => {
                let mut links = vec![make_link(
                    LinkId(1),
                    target.as_str(),
                    "external redirect",
                    0,
                )];
                self.post_process_links(input, None, &mut links);
                return Ok(links);
            }
            FetchOutcome::Page(page) => page,
        };
        let view = PornEmbedPage {
            status: page.status,
            url: &page.url,
            body: &page.body,
            redirect_location: page.redirect_location.as_deref(),
        };
        if self.is_offline(&view) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "content offline",
            ));
        }
        if self.is_selfhosted(&view) {
            let mut links = vec![self.selfhosted_link(input, &page)];
            self.post_process_links(input, Some(&view), &mut links);
            return Ok(links);
        }
        let mut links = self.embed_links(&page);
        if links.is_empty() {
            if let Some(future) = self.overrides.extra_links(&self.config, input, &view, cx) {
                links = future.await?;
            }
        }
        if links.is_empty() && self.config.assume_selfhosted_on_no_results {
            links.push(self.selfhosted_link(input, &page));
        }
        if links.is_empty() && self.config.assume_offline_on_no_results {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "no results and assume offline",
            ));
        }
        self.post_process_links(input, Some(&view), &mut links);
        Ok(links)
    }

    fn post_process_links(
        &self,
        input: &CryptedLink,
        page: Option<&PornEmbedPage<'_>>,
        links: &mut [CrawledLink],
    ) {
        for link in links {
            self.overrides.post_process(&self.config, input, page, link);
        }
    }
}

pub(crate) fn make_link(id: LinkId, raw: &str, _label: &str, now: i64) -> CrawledLink {
    let host = Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default();
    let plugin_id = PluginId::hoster(&host);
    CrawledLink::new(id, raw, plugin_id, now)
}

fn resolve_redirect(base: &Url, location: &str) -> Result<Url, PluginError> {
    base.join(location).map_err(|_| {
        PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            format!("invalid redirect location: {location}"),
        )
    })
}

fn check_cancelled(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        return Err(PluginError::stopped());
    }
    Ok(())
}

fn map_decrypt_http_error(err: HttpError) -> PluginError {
    match err {
        HttpError::Cancelled => PluginError::stopped(),
        HttpError::TooManyRedirects => PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "too many http redirects",
        ),
        other => map_http_error(other),
    }
}

/// Manifest for a configured `PornEmbedParser` engine.
pub fn porn_embed_manifest(config: &PornEmbedConfig) -> PluginManifest {
    PluginManifest {
        id: format!("decrypter:{}", config.id),
        kind: PluginKind::Decrypter,
        name: config.name.clone(),
        display_name: Some(config.name.clone()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: Vec::new(),
        url_patterns: config.url_patterns.clone(),
        extensions: Vec::new(),
        features: PluginFeatures::XXX,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest + plugin pair ready for registry wiring.
pub fn registration(config: PornEmbedConfig) -> (PluginManifest, Arc<dyn DecrypterPlugin>) {
    let manifest = porn_embed_manifest(&config);
    (manifest, Arc::new(PornEmbedPlugin::new(config)))
}

/// Legacy `PornEmbedParser` is an abstract base with `names = {}` / `urls = {}`; it
/// registers no standalone manifest. Slice C overlays supply per-site configs.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    Vec::new()
}

#[async_trait]
impl DecrypterPlugin for PornEmbedPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::XXX
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancelled(cx)?;
        let links = self.run(&input, cx).await?;
        cx.distribute(links);
        Ok(())
    }
}

/// Shared HTML/form/link helpers for the decrypter family engines in this crate.
pub mod html_ext {
    use std::sync::LazyLock;

    use regex::Regex;
    use url::Url;

    use crate::html;

    /// One `<input>`/`<button>`/`<textarea>`/`<select>` field with its attributes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FormField {
        pub name: String,
        pub value: String,
        pub kind: String,
    }

    /// Parsed HTML form including attribute subset, inner HTML and named fields.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Form {
        pub id: String,
        pub action: String,
        pub method: String,
        pub html: String,
        pub fields: Vec<FormField>,
    }

    impl Form {
        /// First field with a matching name (case-insensitive).
        pub fn value(&self, name: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|field| field.name.eq_ignore_ascii_case(name))
                .map(|field| field.value.as_str())
        }

        /// True when any field carries `name`.
        pub fn has_field(&self, name: &str) -> bool {
            self.fields
                .iter()
                .any(|field| field.name.eq_ignore_ascii_case(name))
        }

        /// Set or append a field value.
        pub fn put(&mut self, name: &str, value: impl Into<String>) {
            let value = value.into();
            if let Some(field) = self
                .fields
                .iter_mut()
                .find(|field| field.name.eq_ignore_ascii_case(name))
            {
                field.value = value;
            } else {
                self.fields.push(FormField {
                    name: name.to_string(),
                    value,
                    kind: "hidden".to_string(),
                });
            }
        }

        /// Remove every field with `name`.
        pub fn remove(&mut self, name: &str) {
            self.fields
                .retain(|field| !field.name.eq_ignore_ascii_case(name));
        }

        /// `application/x-www-form-urlencoded` body of all serializable fields.
        pub fn serialize(&self) -> String {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for field in &self.fields {
                if matches!(
                    field.kind.to_ascii_lowercase().as_str(),
                    "reset" | "image" | "file"
                ) {
                    continue;
                }
                serializer.append_pair(&field.name, &field.value);
            }
            serializer.finish()
        }

        /// True when the form method is POST.
        pub fn is_post(&self) -> bool {
            self.method.eq_ignore_ascii_case("post")
        }

        /// Resolve the form action against `base`; empty actions target `base`.
        pub fn action_url(&self, base: &Url) -> Option<Url> {
            let action = self.action.trim();
            if action.is_empty() {
                return Some(base.clone());
            }
            html::resolve_url(base, action).and_then(|raw| Url::parse(&raw).ok())
        }

        /// True when the inner form HTML matches `pattern`.
        pub fn contains(&self, pattern: &Regex) -> bool {
            pattern.is_match(&self.html)
        }
    }

    /// Parse HTML tag attributes with single/double/unquoted values.
    pub fn parse_attrs(input: &str) -> Vec<(String, String)> {
        let bytes = input.as_bytes();
        let mut i = 0usize;
        let mut out = Vec::new();
        while i < bytes.len() {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b'/'
                && bytes[i] != b'>'
            {
                i += 1;
            }
            if start == i {
                i += 1;
                continue;
            }
            let name = input[start..i].to_ascii_lowercase();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let value = if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let vstart = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    let value = html::html_unescape(&input[vstart..i]);
                    if i < bytes.len() {
                        i += 1;
                    }
                    value
                } else {
                    let vstart = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    html::html_unescape(&input[vstart..i])
                }
            } else {
                String::new()
            };
            out.push((name, value));
        }
        out
    }

    fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
        attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Named fields of an HTML fragment in document order.
    pub fn parse_fields(fragment: &str) -> Vec<FormField> {
        static FIELD: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?is)<(input|button|textarea|select)\b([^>]*)>")
                .expect("field regex is valid")
        });
        let mut fields = Vec::new();
        for caps in FIELD.captures_iter(fragment) {
            let tag = caps[1].to_ascii_lowercase();
            let attrs = parse_attrs(&caps[2]);
            let Some(name) = attr(&attrs, "name") else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let kind = match tag.as_str() {
                "input" => attr(&attrs, "type").unwrap_or("text").to_ascii_lowercase(),
                "button" => "submit".to_string(),
                other => other.to_string(),
            };
            fields.push(FormField {
                name: name.to_string(),
                value: attr(&attrs, "value").unwrap_or("").to_string(),
                kind,
            });
        }
        fields
    }

    /// All forms in the document with id/action/method, inner HTML and named fields.
    pub fn extract_forms(html: &str) -> Vec<Form> {
        static FORM: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex is valid")
        });
        let mut forms = Vec::new();
        for caps in FORM.captures_iter(html) {
            let attrs = parse_attrs(&caps[1]);
            forms.push(Form {
                id: attr(&attrs, "id").unwrap_or("").to_string(),
                action: attr(&attrs, "action").unwrap_or("").to_string(),
                method: attr(&attrs, "method").unwrap_or("get").to_ascii_lowercase(),
                html: caps[2].to_string(),
                fields: parse_fields(&caps[2]),
            });
        }
        forms
    }

    /// First form carrying `id`.
    pub fn form_by_id<'a>(forms: &'a [Form], id: &str) -> Option<&'a Form> {
        forms.iter().find(|form| form.id.eq_ignore_ascii_case(id))
    }

    /// First form containing a field named `name` with `value`.
    pub fn form_by_field_value<'a>(forms: &'a [Form], name: &str, value: &str) -> Option<&'a Form> {
        forms.iter().find(|form| {
            form.fields.iter().any(|field| {
                field.name.eq_ignore_ascii_case(name) && field.value.eq_ignore_ascii_case(value)
            })
        })
    }

    /// All HTTP(S) links found in text/HTML: protocol URLs, protocol-relative URLs and
    /// relative `href`/`src` attributes resolved against `base` when provided, in
    /// document order.
    pub fn extract_http_links(text: &str, base: Option<&Url>) -> Vec<String> {
        static RAW: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)(?:https?://|//)[^\s"'<>`\\]+"#).expect("url regex is valid")
        });
        static ATTR: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"(?is)<(?:iframe|embed|source|video|a|object)\b[^>]*?\b(?:src|href|data-src|data-file)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
            )
            .expect("attr link regex is valid")
        });
        let decoded = html::html_unescape(text).replace("\\/", "/");
        let mut events: Vec<(usize, String)> = Vec::new();
        let mut push = |offset: usize, candidate: &str| {
            let trimmed = candidate.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}']);
            if trimmed.is_empty() {
                return;
            }
            let absolute = if let Some(rest) = trimmed.strip_prefix("//") {
                format!("https://{rest}")
            } else {
                trimmed.to_string()
            };
            let Ok(url) = Url::parse(&absolute) else {
                return;
            };
            if !matches!(url.scheme(), "http" | "https") {
                return;
            }
            events.push((offset, url.to_string()));
        };
        for found in RAW.find_iter(&decoded) {
            push(found.start(), found.as_str());
        }
        if let Some(base) = base {
            for caps in ATTR.captures_iter(&decoded) {
                let Some(raw) = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)) else {
                    continue;
                };
                let value = raw.as_str().trim();
                if value.is_empty()
                    || value.starts_with("http://")
                    || value.starts_with("https://")
                    || value.starts_with("//")
                {
                    continue;
                }
                if let Some(resolved) = html::resolve_url(base, value) {
                    push(caps.get(0).map(|m| m.start()).unwrap_or(0), &resolved);
                }
            }
        }
        events.sort_by_key(|(offset, _)| *offset);
        let mut out = Vec::new();
        for (_, url) in events {
            if !out.contains(&url) {
                out.push(url);
            }
        }
        out
    }

    /// Decode standard or URL-safe base64 (padding optional) as UTF-8.
    pub fn decode_base64(input: &str) -> Option<String> {
        use base64::Engine as _;
        let trimmed: String = input.split_whitespace().collect();
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(trimmed.as_bytes()) {
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    fn base_config(id: &str, host: &str) -> PornEmbedConfig {
        PornEmbedConfig {
            id: id.to_string(),
            name: id.to_string(),
            host: host.to_string(),
            url_patterns: vec![format!(
                r"^https?://(?:www\.)?{}/video/\d+$",
                regex::escape(host)
            )],
            ..Default::default()
        }
    }

    #[test]
    fn manifest_validates_with_config_patterns() {
        let config = base_config("SyntheticEmbed", "embed-site.test");
        let manifest = porn_embed_manifest(&config);
        let validated = assert_manifest_valid(&manifest);
        assert!(validated.matches_url(&Url::parse("https://embed-site.test/video/1").expect("url")));
        assert_eq!(manifest.features, PluginFeatures::XXX);
        assert!(builtin_decrypters().is_empty());
    }

    #[tokio::test]
    async fn embed_extraction_resolves_relative_links_and_filters_self_and_allow_patterns() {
        let mut config = base_config("SyntheticEmbed", "embed-site.test");
        config.embed_allow_patterns =
            vec![r"^https?://(?:player\.test|embed-site\.test)/watch/\d+$".to_string()];
        let page = r#"<html><body>
            <iframe src="/watch/123"></iframe>
            <a href="https://embed-site.test/video/1">self</a>
            <a href="https://ads.test/popup">popup</a>
            <script>var oembed = {"embedUrl":"https:\/\/player.test\/watch\/456"};</script>
            <iframe src="https://player.test/watch/456"></iframe>
        </body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/1",
            FixtureResponse::ok().text(page),
        );
        let plugin = PornEmbedPlugin::new(config);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/1"), &mut cx)
            .await
            .expect("decrypt");
        let urls: Vec<String> = harness.links().into_iter().map(|link| link.url).collect();
        assert_eq!(
            urls,
            vec![
                "https://embed-site.test/watch/123".to_string(),
                "https://player.test/watch/456".to_string(),
            ]
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn selfhosted_marker_sets_title_filename_and_online_availability() {
        let mut config = base_config("SyntheticEmbed", "embed-site.test");
        config.selfhosted_markers = vec!["isSelfhostedContent".to_string()];
        config.title_regex = Some(r"<title>([^<]+)</title>".to_string());
        let page =
            "<html><head><title>My Clip</title></head><body>isSelfhostedContent</body></html>";
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/2",
            FixtureResponse::ok().text(page),
        );
        let plugin = PornEmbedPlugin::new(config);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/2"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://embed-site.test/video/2");
        assert_eq!(links[0].name, "My Clip.mp4");
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(links[0].plugin_id, PluginId::hoster("embed-site.test"));
    }

    #[tokio::test]
    async fn offline_status_and_markers_map_to_file_not_found() {
        let config = base_config("SyntheticEmbed", "embed-site.test");
        let plugin = PornEmbedPlugin::new(config.clone());
        let not_found = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        not_found.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/3",
            FixtureResponse::new(404).text("gone"),
        );
        let mut cx = not_found.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/3"), &mut cx)
            .await
            .expect_err("offline");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let mut marked = base_config("SyntheticEmbed", "embed-site.test");
        marked.offline_markers = vec![r"Video has been removed".to_string()];
        let plugin = PornEmbedPlugin::new(marked);
        let marker = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        marker.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/3",
            FixtureResponse::ok().text("<html>Video has been removed</html>"),
        );
        let mut cx = marker.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/3"), &mut cx)
            .await
            .expect_err("marked offline");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[tokio::test]
    async fn dead_domain_is_rewritten_to_primary_host() {
        let mut config = base_config("SyntheticEmbed", "embed-site.test");
        config.dead_domains = vec!["dead-site.test".to_string()];
        config.embed_allow_patterns = vec![r"^https://player\.test/play/\d+$".to_string()];
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/5",
            FixtureResponse::ok().text(r#"<iframe src="https://player.test/play/9"></iframe>"#),
        );
        let plugin = PornEmbedPlugin::new(config);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://dead-site.test/video/5"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://player.test/play/9");
        let recorded = harness.recorded();
        assert_eq!(recorded[0].url.as_str(), "https://embed-site.test/video/5");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn redirect_to_external_site_is_returned_as_result() {
        let mut config = base_config("SyntheticEmbed", "embed-site.test");
        config.return_redirect_to_unsupported_link = true;
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/6",
            FixtureResponse::new(302).location("https://external.test/file.mp4"),
        );
        let plugin = PornEmbedPlugin::new(config);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/6"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://external.test/file.mp4");
        assert_eq!(links[0].plugin_id, PluginId::hoster("external.test"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn same_site_redirect_loop_fails_after_twenty_hops() {
        let mut config = base_config("SyntheticEmbed", "embed-site.test");
        config.return_redirect_to_unsupported_link = true;
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        for hop in 1..=MAX_EMBED_REDIRECTS {
            harness.expect(
                rd_http::Method::Get,
                format!("https://embed-site.test/video/{hop}"),
                FixtureResponse::new(302)
                    .location(format!("https://embed-site.test/video/{}", hop + 1)),
            );
        }
        let plugin = PornEmbedPlugin::new(config);
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/1"), &mut cx)
            .await
            .expect_err("redirect loop");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn no_result_assumptions_apply_selfhosted_then_offline() {
        let mut selfhosted = base_config("SyntheticEmbed", "embed-site.test");
        selfhosted.assume_selfhosted_on_no_results = true;
        let plugin = PornEmbedPlugin::new(selfhosted);
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/7",
            FixtureResponse::ok().text("<html><body>nothing embeddable</body></html>"),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/7"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://embed-site.test/video/7");
        assert_eq!(links[0].availability, Availability::Online);

        let mut offline = base_config("SyntheticEmbed", "embed-site.test");
        offline.assume_offline_on_no_results = true;
        let offline_plugin = PornEmbedPlugin::new(offline);
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/8",
            FixtureResponse::ok().text("<html><body>nothing embeddable</body></html>"),
        );
        let mut cx = harness.context();
        let err = offline_plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/8"), &mut cx)
            .await
            .expect_err("assume offline");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    struct SyntheticSubclass;

    impl PornEmbedOverrides for SyntheticSubclass {
        fn prepare_profile(&self, profile: &mut BrowserProfile) {
            profile.set_header("Referer", "https://embed-site.test/");
        }

        fn is_selfhosted(
            &self,
            _config: &PornEmbedConfig,
            page: &PornEmbedPage<'_>,
        ) -> Option<bool> {
            Some(page.body.contains("data-selfhosted=\"true\""))
        }

        fn file_title(
            &self,
            _config: &PornEmbedConfig,
            _input: &CryptedLink,
            page: &PornEmbedPage<'_>,
        ) -> Option<String> {
            page.body
                .split("data-title=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(str::to_string)
        }

        fn embed_urls(
            &self,
            _config: &PornEmbedConfig,
            page: &PornEmbedPage<'_>,
            base: &Url,
        ) -> Option<Vec<Url>> {
            html_ext::extract_http_links(page.body, Some(base))
                .into_iter()
                .filter_map(|raw| Url::parse(&raw).ok())
                .filter(|url| url.path().starts_with("/player/"))
                .collect::<Vec<_>>()
                .into()
        }
    }

    #[tokio::test]
    async fn overrides_seam_handles_subclass_specific_selfhosted_detection_and_title() {
        let config = base_config("SyntheticSubclass", "embed-site.test");
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticSubclass"));
        harness.expect(
            rd_http::Method::Get,
            "https://embed-site.test/video/9",
            FixtureResponse::ok()
                .text(r#"<div data-selfhosted="true" data-title="Hook Title"></div>"#),
        );
        let plugin = PornEmbedPlugin::with_overrides(config, Arc::new(SyntheticSubclass));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/9"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "Hook Title.mp4");
        let recorded = harness.recorded();
        assert_eq!(
            recorded[0].header("referer"),
            Some("https://embed-site.test/")
        );
    }

    #[tokio::test]
    async fn cancelled_crawl_context_stops_before_any_request() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticEmbed"));
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let mut cx = harness.context().with_cancel(token);
        let plugin = PornEmbedPlugin::new(base_config("SyntheticEmbed", "embed-site.test"));
        let err = plugin
            .decrypt(CryptedLink::new("https://embed-site.test/video/1"), &mut cx)
            .await
            .expect_err("cancelled");
        assert_eq!(err.kind, PluginErrorKind::Stopped);
        assert!(harness.recorded().is_empty());
    }
}
