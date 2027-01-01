//! `AbstractPastebinCrawler` family engine ported from
//! `jd/plugins/decrypter/AbstractPastebinCrawler.java` (286 lines, revision 48400).
//!
//! Extracts paste metadata, plaintext links, raw page fallbacks and password gates.
//! Seven legacy subclasses (`PastebinComCrawler`, `JustPasteIt`, `LnkAcbIm`,
//! `Paste2OrgCrawler`, `PastehillCom`, `TextupFr`, `AnotepadComCrawler`) are driven by
//! [`PastebinConfig`] plus optional [`PastebinHooks`] for API/captcha site quirks.

use std::sync::Arc;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};
use crate::porn_embed::html_ext;

/// [`CryptedLink::properties`] key carrying the crawler password (`props::CRAWL_PASSWORD`).
pub const CRAWL_PASSWORD_PROPERTY: &str = "crawlPassword";

/// Per-site configuration for the `AbstractPastebinCrawler` engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastebinConfig {
    /// Plugin name without the `decrypter:` prefix.
    pub id: String,
    /// Manifest display name.
    pub name: String,
    /// Primary host used by `{host}` in URL templates.
    pub host: String,
    /// Manifest URL regexes.
    pub url_patterns: Vec<String>,
    /// Regex whose capture group 1 is the paste content id (`getFID`).
    pub fid_pattern: String,
    /// Optional content URL template with `{host}`/`{fid}` (`getContentURL`).
    pub content_url_template: Option<String>,
    /// Regex extracting paste text (capture group 1, else whole match).
    pub text_regex: Option<String>,
    /// Additional text regexes tried in order when [`Self::text_regex`] finds nothing.
    pub fallback_text_regexes: Vec<String>,
    /// Raw paste URL template fetched when [`Self::text_regex`] finds nothing.
    pub raw_url_template: Option<String>,
    /// Regex extracting the paste title (capture group 1).
    pub title_regex: Option<String>,
    /// Regex extracting the paste author (capture group 1).
    pub username_regex: Option<String>,
    /// Regex extracting the paste description (capture group 1).
    pub description_regex: Option<String>,
    /// Regex extracting the paste date already formatted as `yyyy-MM-dd` (capture group 1).
    pub date_regex: Option<String>,
    /// Regex matched against the page to confirm an official direct download link exists.
    pub direct_download_marker: Option<String>,
    /// Official direct download URL template with `{host}`/`{fid}`.
    pub direct_download_url_template: Option<String>,
    /// Regex matched against the page/form when a password form is present.
    pub password_form_marker: Option<String>,
    /// Form password field name submitted for password-protected pastes.
    pub password_input_name: Option<String>,
    /// HTTP statuses treated as offline; empty means the legacy default `404`/`410`.
    pub not_found_statuses: Vec<u16>,
    /// Regexes matched against the page body for offline markers.
    pub not_found_markers: Vec<String>,
    /// Reject responses whose final redirect URL no longer matches a manifest pattern.
    pub require_final_url_match: bool,
    /// Regex marking a captcha gate; returns [`DecrypterRetryReason::Captcha`].
    pub captcha_marker: Option<String>,
    /// Regex marking a solved captcha gate.
    pub captcha_clear_marker: Option<String>,
    /// Extension used in the generated filename (legacy default `.txt`).
    pub file_extension: String,
}

impl Default for PastebinConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            url_patterns: Vec::new(),
            fid_pattern: String::new(),
            content_url_template: None,
            text_regex: None,
            fallback_text_regexes: Vec::new(),
            raw_url_template: None,
            title_regex: None,
            username_regex: None,
            description_regex: None,
            date_regex: None,
            direct_download_marker: None,
            direct_download_url_template: None,
            password_form_marker: None,
            password_input_name: None,
            not_found_statuses: Vec::new(),
            not_found_markers: Vec::new(),
            require_final_url_match: false,
            captcha_marker: None,
            captcha_clear_marker: None,
            file_extension: ".txt".to_string(),
        }
    }
}

/// Paste metadata collected by [`PastebinHooks`]/the default parser (legacy inner class).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastebinMetadata {
    pub content_id: Option<String>,
    pub title: Option<String>,
    /// Date string already formatted as `yyyy-MM-dd` (legacy `getDateFormatted`).
    pub date: Option<String>,
    pub username: Option<String>,
    pub description: Option<String>,
    pub pastebin_text: Option<String>,
    pub password: Option<String>,
    pub file_extension: String,
    pub official_direct_downloadlink: Option<String>,
}

impl Default for PastebinMetadata {
    fn default() -> Self {
        Self {
            content_id: None,
            title: None,
            date: None,
            username: None,
            description: None,
            pastebin_text: None,
            password: None,
            file_extension: ".txt".to_string(),
            official_direct_downloadlink: None,
        }
    }
}

impl PastebinMetadata {
    /// Metadata carrying `content_id`.
    pub fn new(content_id: impl Into<String>) -> Self {
        Self {
            content_id: Some(content_id.into()),
            ..Self::default()
        }
    }

    /// Legacy filename derivation from date, username, title, content id and extension.
    pub fn filename(&self) -> Option<String> {
        let content_id = self.content_id.as_deref()?;
        let name = match (
            self.date.as_deref(),
            self.username.as_deref(),
            self.title.as_deref(),
        ) {
            (Some(date), Some(username), Some(title)) => {
                format!(
                    "{date}_{username}_{title}_{content_id}{}",
                    self.file_extension
                )
            }
            (Some(date), Some(username), None) => {
                format!("{date}_{username}_{content_id}{}", self.file_extension)
            }
            (Some(date), None, _) => format!("{date}_{content_id}{}", self.file_extension),
            (None, _, Some(title)) => format!("{title}{}", self.file_extension),
            (None, _, None) => format!("{content_id}{}", self.file_extension),
        };
        Some(name)
    }
}

/// Site-specific async hooks for pastebins whose flow is API/JSON/captcha driven.
#[async_trait]
pub trait PastebinHooks: Send + Sync {
    /// Return custom metadata, or `None` to run the config-driven default parser.
    async fn crawl_metadata(
        &self,
        _config: &PastebinConfig,
        _input: &CryptedLink,
        _fid: &str,
        _cx: &CrawlContext,
        _profile: &mut BrowserProfile,
    ) -> Result<Option<PastebinMetadata>, PluginError> {
        Ok(None)
    }

    /// Extra URLs outside the paste plaintext (`crawlAdditionalURLs`).
    async fn crawl_additional_urls(
        &self,
        _config: &PastebinConfig,
        _input: &CryptedLink,
        _metadata: &PastebinMetadata,
        _cx: &CrawlContext,
        _profile: &mut BrowserProfile,
    ) -> Result<Vec<String>, PluginError> {
        Ok(Vec::new())
    }
}

/// Default hooks: all flows defer to [`PastebinConfig`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPastebinHooks;

impl PastebinHooks for DefaultPastebinHooks {}

struct CompiledPastebin {
    fid: Regex,
    self_patterns: Vec<Regex>,
    text: Option<Regex>,
    fallback_text: Vec<Regex>,
    title: Option<Regex>,
    username: Option<Regex>,
    description: Option<Regex>,
    date: Option<Regex>,
    direct_marker: Option<Regex>,
    password_marker: Option<Regex>,
    not_found_markers: Vec<Regex>,
    captcha_marker: Option<Regex>,
    captcha_clear: Option<Regex>,
}

fn compile(pattern: &str, field: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|err| panic!("invalid pastebin {field} regex {pattern}: {err}"))
}

fn compile_opt(pattern: &Option<String>, field: &str) -> Option<Regex> {
    pattern.as_ref().map(|pattern| compile(pattern, field))
}

fn compile_list(patterns: &[String], field: &str) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| compile(pattern, field))
        .collect()
}

impl CompiledPastebin {
    fn new(config: &PastebinConfig) -> Self {
        Self {
            fid: compile(&config.fid_pattern, "fid_pattern"),
            self_patterns: compile_list(&config.url_patterns, "url_patterns"),
            text: compile_opt(&config.text_regex, "text_regex"),
            fallback_text: compile_list(&config.fallback_text_regexes, "fallback_text_regexes"),
            title: compile_opt(&config.title_regex, "title_regex"),
            username: compile_opt(&config.username_regex, "username_regex"),
            description: compile_opt(&config.description_regex, "description_regex"),
            date: compile_opt(&config.date_regex, "date_regex"),
            direct_marker: compile_opt(&config.direct_download_marker, "direct_download_marker"),
            password_marker: compile_opt(&config.password_form_marker, "password_form_marker"),
            not_found_markers: compile_list(&config.not_found_markers, "not_found_markers"),
            captcha_marker: compile_opt(&config.captcha_marker, "captcha_marker"),
            captcha_clear: compile_opt(&config.captcha_clear_marker, "captcha_clear_marker"),
        }
    }
}

struct FetchedPage {
    status: u16,
    url: Url,
    body: String,
}

pub(crate) fn check_cancelled(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        return Err(PluginError::stopped());
    }
    Ok(())
}

pub(crate) fn map_decrypt_http_error(err: HttpError) -> PluginError {
    match err {
        HttpError::Cancelled => PluginError::stopped(),
        HttpError::TooManyRedirects => PluginError::decrypter(
            DecrypterRetryReason::PluginDefect,
            "too many http redirects",
        ),
        other => map_http_error(other),
    }
}

pub(crate) fn defect(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

pub(crate) fn password_error(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::Password, message)
}

fn expand_template(template: &str, host: &str, fid: &str, base: &Url) -> Option<Url> {
    let expanded = template.replace("{host}", host).replace("{fid}", fid);
    match Url::parse(&expanded) {
        Ok(url) => Some(url),
        Err(_) => base.join(&expanded).ok(),
    }
}

fn capture_one(pattern: &Regex, body: &str) -> Option<String> {
    let caps = pattern.captures(body)?;
    let raw = caps.get(1).or_else(|| caps.get(0))?.as_str();
    let decoded = html::html_unescape(raw).trim().to_string();
    (!decoded.is_empty()).then_some(decoded)
}

fn capture_raw(pattern: &Regex, body: &str) -> Option<String> {
    let caps = pattern.captures(body)?;
    caps.get(1)
        .or_else(|| caps.get(0))
        .map(|m| m.as_str().to_string())
}

/// Config-driven `AbstractPastebinCrawler` engine.
pub struct PastebinPlugin {
    id: PluginId,
    config: PastebinConfig,
    rules: CompiledPastebin,
    hooks: Arc<dyn PastebinHooks>,
}

impl PastebinPlugin {
    /// Build the engine from a config with default hooks.
    pub fn new(config: PastebinConfig) -> Self {
        Self::with_hooks(config, Arc::new(DefaultPastebinHooks))
    }

    /// Build the engine with explicit site hooks.
    pub fn with_hooks(config: PastebinConfig, hooks: Arc<dyn PastebinHooks>) -> Self {
        let rules = CompiledPastebin::new(&config);
        let id = PluginId::decrypter(&config.id);
        Self {
            id,
            config,
            rules,
            hooks,
        }
    }

    /// Config carried by this engine.
    pub fn config(&self) -> &PastebinConfig {
        &self.config
    }

    /// Manifest describing this configured engine.
    pub fn manifest(&self) -> PluginManifest {
        pastebin_manifest(&self.config)
    }

    fn input_password(input: &CryptedLink) -> Option<String> {
        input
            .properties
            .get(CRAWL_PASSWORD_PROPERTY)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }

    fn not_found(&self, page: &FetchedPage) -> bool {
        let status_offline = if self.config.not_found_statuses.is_empty() {
            matches!(page.status, 404 | 410)
        } else {
            self.config.not_found_statuses.contains(&page.status)
        };
        status_offline
            || self
                .rules
                .not_found_markers
                .iter()
                .any(|pattern| pattern.is_match(&page.body))
    }

    fn captcha_required(&self, page: &FetchedPage) -> bool {
        let Some(marker) = &self.rules.captcha_marker else {
            return false;
        };
        if !marker.is_match(&page.body) {
            return false;
        }
        !self
            .rules
            .captcha_clear
            .as_ref()
            .is_some_and(|clear| clear.is_match(&page.body))
    }

    async fn fetch_page(
        &self,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
        follow: bool,
    ) -> Result<FetchedPage, PluginError> {
        let request = RequestSpec::get(url.clone()).follow_redirects(follow);
        self.fetch_page_request(request, cx, profile).await
    }

    async fn submit_form(
        &self,
        form: &html_ext::Form,
        base: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<FetchedPage, PluginError> {
        let action = form
            .action_url(base)
            .ok_or_else(|| defect("invalid password form action"))?;
        let request = if form.is_post() {
            RequestSpec::post(action)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(form.serialize())
        } else {
            let query = form.serialize();
            let mut get_url = action;
            if !query.is_empty() {
                get_url.set_query(Some(&query));
            }
            RequestSpec::get(get_url)
        };
        self.fetch_page_request(request, cx, profile).await
    }

    async fn fetch_page_request(
        &self,
        request: RequestSpec,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<FetchedPage, PluginError> {
        check_cancelled(cx)?;
        let resp = cx
            .http
            .request(profile, request)
            .await
            .map_err(map_decrypt_http_error)?;
        let status = resp.status;
        let url = resp.url.clone();
        let body = resp.body.text().await.map_err(map_decrypt_http_error)?;
        Ok(FetchedPage { status, url, body })
    }

    async fn handle_password(
        &self,
        mut page: FetchedPage,
        input: &CryptedLink,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<(FetchedPage, Option<String>), PluginError> {
        let Some(marker) = &self.rules.password_marker else {
            return Ok((page, None));
        };
        if !marker.is_match(&page.body) {
            return Ok((page, None));
        }
        let forms = html_ext::extract_forms(&page.body);
        let Some(template) = forms
            .iter()
            .find(|form| marker.is_match(&form.html) || marker.is_match(&form.action))
        else {
            return Err(defect("password protected paste without form"));
        };
        let Some(password) = Self::input_password(input) else {
            return Err(password_error("paste is password protected"));
        };
        let input_name = self
            .config
            .password_input_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| defect("password_input_name missing from config"))?;
        let mut form = template.clone();
        form.put(input_name, password.clone());
        page = self.submit_form(&form, &page.url, cx, profile).await?;
        if marker.is_match(&page.body) {
            return Err(password_error("wrong paste password"));
        }
        if self.captcha_required(&page) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Captcha,
                "captcha required",
            ));
        }
        Ok((page, Some(password)))
    }

    async fn crawl_metadata(
        &self,
        input: &CryptedLink,
        fid: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<PastebinMetadata, PluginError> {
        let content_url = match self.config.content_url_template.as_deref() {
            Some(template) => {
                let base = Url::parse(input.url.trim()).map_err(|_| defect("invalid paste url"))?;
                expand_template(template, &self.config.host, fid, &base)
                    .ok_or_else(|| defect("invalid content url template"))?
            }
            None => Url::parse(input.url.trim()).map_err(|_| defect("invalid paste url"))?,
        };
        let mut page = self.fetch_page(&content_url, cx, profile, true).await?;
        if self.not_found(&page) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "paste not found",
            ));
        }
        if self.config.require_final_url_match
            && !self
                .rules
                .self_patterns
                .iter()
                .any(|pattern| pattern.is_match(page.url.as_str()))
        {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::FileNotFound,
                "paste redirected off-site",
            ));
        }
        if self.captcha_required(&page) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Captcha,
                "captcha required",
            ));
        }
        let (page_after_password, password_used) =
            self.handle_password(page, input, cx, profile).await?;
        page = page_after_password;

        let mut text = self
            .rules
            .text
            .as_ref()
            .and_then(|pattern| capture_raw(pattern, &page.body));
        if text.is_none() {
            text = self
                .rules
                .fallback_text
                .iter()
                .find_map(|pattern| capture_raw(pattern, &page.body));
        }
        if text.is_none() {
            if let Some(template) = self.config.raw_url_template.as_deref() {
                let raw_url = expand_template(template, &self.config.host, fid, &page.url)
                    .ok_or_else(|| defect("invalid raw url template"))?;
                let raw_page = self.fetch_page(&raw_url, cx, profile, true).await?;
                if self.not_found(&raw_page) {
                    return Err(PluginError::decrypter(
                        DecrypterRetryReason::FileNotFound,
                        "paste raw view not found",
                    ));
                }
                text = Some(raw_page.body.clone());
                page = raw_page;
            }
        }
        let Some(pastebin_text) = text else {
            return Err(defect("could not find pastebin textfield"));
        };
        let mut metadata = PastebinMetadata::new(fid);
        metadata.file_extension = self.config.file_extension.clone();
        metadata.pastebin_text = Some(pastebin_text);
        metadata.password = password_used.or_else(|| Self::input_password(input));
        if let Some(pattern) = &self.rules.title {
            metadata.title = capture_one(pattern, &page.body);
        }
        if let Some(pattern) = &self.rules.username {
            metadata.username = capture_one(pattern, &page.body);
        }
        if let Some(pattern) = &self.rules.description {
            metadata.description = capture_one(pattern, &page.body);
        }
        if let Some(pattern) = &self.rules.date {
            metadata.date = capture_one(pattern, &page.body);
        }
        if let (Some(marker), Some(template)) = (
            &self.rules.direct_marker,
            self.config.direct_download_url_template.as_deref(),
        ) {
            if marker.is_match(&page.body) {
                metadata.official_direct_downloadlink =
                    expand_template(template, &self.config.host, fid, &page.url)
                        .map(|url| url.to_string());
            }
        }
        Ok(metadata)
    }

    async fn run(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
    ) -> Result<Vec<CrawledLink>, PluginError> {
        check_cancelled(cx)?;
        let fid = self
            .rules
            .fid
            .captures(input.url.trim())
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| defect("cannot extract paste id"))?;
        let mut profile = plugin_profile();
        let metadata = match self
            .hooks
            .crawl_metadata(&self.config, input, &fid, cx, &mut profile)
            .await?
        {
            Some(metadata) => metadata,
            None => self.crawl_metadata(input, &fid, cx, &mut profile).await?,
        };
        let Some(text) = metadata.pastebin_text.as_deref() else {
            return Err(defect("could not find pastebin textfield"));
        };
        let mut links: Vec<CrawledLink> = Vec::new();
        let mut next_id = 1u64;
        for raw in html_ext::extract_http_links(text, None) {
            let Ok(url) = Url::parse(&raw) else {
                continue;
            };
            links.push(make_link(next_id, &url));
            next_id += 1;
        }
        if let Some(direct) = metadata.official_direct_downloadlink.as_deref() {
            if let Ok(url) = Url::parse(direct) {
                let mut link = make_link(next_id, &url);
                next_id += 1;
                if let Some(name) = metadata.filename() {
                    link.name = html::sanitize_filename(&name);
                }
                link.size = i64::try_from(text.len()).ok();
                link.availability = Availability::Online;
                if let Some(password) = &metadata.password {
                    link.properties.insert(
                        CRAWL_PASSWORD_PROPERTY.to_string(),
                        Value::String(password.clone()),
                    );
                }
                links.push(link);
            }
        }
        let additional = self
            .hooks
            .crawl_additional_urls(&self.config, input, &metadata, cx, &mut profile)
            .await?;
        for raw in additional {
            let Ok(url) = Url::parse(&raw) else {
                continue;
            };
            links.push(make_link(next_id, &url));
            next_id += 1;
        }
        if let Some(title) = metadata.title.as_deref().filter(|title| !title.is_empty()) {
            for link in &mut links {
                link.properties.insert(
                    "explicitPackageName".to_string(),
                    Value::String(title.to_string()),
                );
            }
        }
        Ok(links)
    }
}

fn make_link(id: u64, url: &Url) -> CrawledLink {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    CrawledLink::new(LinkId(id), url.as_str(), PluginId::hoster(&host), 0)
}

/// Manifest for a configured `AbstractPastebinCrawler` engine.
pub fn pastebin_manifest(config: &PastebinConfig) -> PluginManifest {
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
        features: PluginFeatures::PASTEBIN,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest + plugin pair ready for registry wiring.
pub fn registration(config: PastebinConfig) -> (PluginManifest, Arc<dyn DecrypterPlugin>) {
    let manifest = pastebin_manifest(&config);
    (manifest, Arc::new(PastebinPlugin::new(config)))
}

/// Manifest + plugin pair with explicit hooks for API/captcha site flows.
pub fn registration_with_hooks(
    config: PastebinConfig,
    hooks: Arc<dyn PastebinHooks>,
) -> (PluginManifest, Arc<dyn DecrypterPlugin>) {
    let manifest = pastebin_manifest(&config);
    (
        manifest,
        Arc::new(PastebinPlugin::with_hooks(config, hooks)),
    )
}

/// Legacy `AbstractPastebinCrawler` is an abstract base with `names = {}` / `urls = {}`;
/// it registers no standalone manifest. Slice C overlays supply per-site configs.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    Vec::new()
}

#[async_trait]
impl DecrypterPlugin for PastebinPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::PASTEBIN
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancelled(cx)?;
        let links = self.run(&input, cx).await?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    const TEXT: &str = "https://a.test/f1\nhttps://b.test/f2";

    fn config() -> PastebinConfig {
        PastebinConfig {
            id: "SyntheticPaste".to_string(),
            name: "SyntheticPaste".to_string(),
            host: "paste.test".to_string(),
            url_patterns: vec![r"^https?://(?:www\.)?paste\.test/([A-Za-z0-9]+)$".to_string()],
            fid_pattern: r"^https?://(?:www\.)?paste\.test/([A-Za-z0-9]+)$".to_string(),
            text_regex: Some(r"(?s)<textarea[^>]*>(.*?)</textarea>".to_string()),
            title_regex: Some(r"<h1>([^<]+)</h1>".to_string()),
            username_regex: Some(r#"<a href="/user/([^"]+)""#.to_string()),
            date_regex: Some(r#"<span class="date">([^<]+)</span>"#.to_string()),
            direct_download_marker: Some(r"/raw/".to_string()),
            direct_download_url_template: Some("https://paste.test/raw/{fid}".to_string()),
            ..Default::default()
        }
    }

    fn main_page() -> String {
        format!(
            r#"<html><body><h1>Title</h1><a href="/user/alice">u</a><span class="date">2023-11-14</span>
            <textarea>{TEXT}</textarea>
            <div><a href="/raw/abc123">raw</a></div></body></html>"#
        )
    }

    #[test]
    fn metadata_filename_matches_legacy_join_order() {
        let mut metadata = PastebinMetadata::new("abc123");
        assert_eq!(metadata.filename().as_deref(), Some("abc123.txt"));
        metadata.title = Some("Title".to_string());
        assert_eq!(metadata.filename().as_deref(), Some("Title.txt"));
        metadata.title = None;
        metadata.date = Some("2023-11-14".to_string());
        assert_eq!(
            metadata.filename().as_deref(),
            Some("2023-11-14_abc123.txt")
        );
        metadata.username = Some("alice".to_string());
        assert_eq!(
            metadata.filename().as_deref(),
            Some("2023-11-14_alice_abc123.txt")
        );
        metadata.title = Some("Title".to_string());
        metadata.file_extension = ".md".to_string();
        assert_eq!(
            metadata.filename().as_deref(),
            Some("2023-11-14_alice_Title_abc123.md")
        );
        assert_eq!(PastebinMetadata::default().filename(), None);
    }

    #[test]
    fn manifest_validates_and_base_registers_no_standalone_plugin() {
        let manifest = pastebin_manifest(&config());
        let validated = assert_manifest_valid(&manifest);
        assert!(validated.matches_url(&Url::parse("https://paste.test/abc123").expect("url")));
        assert_eq!(manifest.features, PluginFeatures::PASTEBIN);
        assert!(builtin_decrypters().is_empty());
    }

    #[tokio::test]
    async fn page_parser_extracts_links_metadata_and_direct_download() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        harness.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(&main_page()),
        );
        let plugin = PastebinPlugin::new(config());
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].url, "https://a.test/f1");
        assert_eq!(links[1].url, "https://b.test/f2");
        assert_eq!(links[2].url, "https://paste.test/raw/abc123");
        assert_eq!(links[2].name, "2023-11-14_alice_Title_abc123.txt");
        assert_eq!(links[2].size, Some(TEXT.len() as i64));
        assert_eq!(links[2].availability, Availability::Online);
        assert_eq!(links[2].plugin_id, PluginId::hoster("paste.test"));
        for link in &links {
            assert_eq!(
                link.properties
                    .get("explicitPackageName")
                    .and_then(Value::as_str),
                Some("Title")
            );
        }
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn raw_fallback_fetches_plaintext_when_page_has_no_textarea() {
        let mut cfg = config();
        cfg.text_regex = Some(r"<pre>(.*?)</pre>".to_string());
        cfg.raw_url_template = Some("https://paste.test/raw/{fid}".to_string());
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        harness.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text("<html><body>no textarea here</body></html>"),
        );
        harness.expect(
            Method::Get,
            "https://paste.test/raw/abc123",
            FixtureResponse::ok().text("https://c.test/rawlink"),
        );
        let plugin = PastebinPlugin::new(cfg);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://c.test/rawlink");
        assert_eq!(harness.recorded().len(), 2);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn password_form_uses_crawler_password_and_marks_direct_download() {
        let page1 = r#"<html><body><form action="/verify" method="POST">
            <input type="password" name="pw"><input type="hidden" name="id" value="abc">
            </form></body></html>"#;
        let page2 = r#"<html><body><h1>Secret</h1><textarea>https://p.test/pwfile</textarea>
            <div><a href="/raw/abc123">raw</a></div></body></html>"#;
        let mut cfg = config();
        cfg.password_form_marker = Some(r#"name="pw""#.to_string());
        cfg.password_input_name = Some("pw".to_string());
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        harness.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(page1),
        );
        harness.expect(
            Method::Post,
            "https://paste.test/verify",
            FixtureResponse::ok().text(page2),
        );
        let plugin = PastebinPlugin::new(cfg);
        let mut input = CryptedLink::new("https://paste.test/abc123");
        input.properties.insert(
            "crawlPassword".to_string(),
            Value::String("secret".to_string()),
        );
        let mut cx = harness.context();
        plugin.decrypt(input, &mut cx).await.expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].url, "https://p.test/pwfile");
        assert_eq!(links[1].url, "https://paste.test/raw/abc123");
        assert_eq!(links[1].name, "Secret.txt");
        assert_eq!(
            links[1]
                .properties
                .get("crawlPassword")
                .and_then(Value::as_str),
            Some("secret")
        );
        let recorded = harness.recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == Method::Post)
            .expect("password post");
        let body = String::from_utf8_lossy(post.body.as_deref().expect("body")).into_owned();
        assert!(body.contains("pw=secret"), "body {body}");
        assert!(body.contains("id=abc"), "body {body}");
    }

    #[tokio::test]
    async fn missing_or_wrong_password_maps_to_password_reason() {
        let page1 = r#"<html><body><form action="/verify" method="POST">
            <input type="password" name="pw"></form></body></html>"#;
        let mut cfg = config();
        cfg.password_form_marker = Some(r#"name="pw""#.to_string());
        cfg.password_input_name = Some("pw".to_string());
        let plugin = PastebinPlugin::new(cfg);

        let missing = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        missing.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(page1),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect_err("missing password");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        );
        assert_eq!(missing.recorded().len(), 1);

        let wrong = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        wrong.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(page1),
        );
        wrong.expect(
            Method::Post,
            "https://paste.test/verify",
            FixtureResponse::ok().text(page1),
        );
        let mut cx = wrong.context();
        let mut input = CryptedLink::new("https://paste.test/abc123");
        input.properties.insert(
            "crawlPassword".to_string(),
            Value::String("nope".to_string()),
        );
        let err = plugin
            .decrypt(input, &mut cx)
            .await
            .expect_err("wrong password");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        );
    }

    #[tokio::test]
    async fn captcha_marker_maps_to_captcha_reason_until_cleared() {
        let mut cfg = config();
        cfg.captcha_marker = Some(r#""isCaptchaRequired"\s*:\s*true"#.to_string());
        cfg.captcha_clear_marker = Some(r#""isCaptchaEntered"\s*:\s*true"#.to_string());
        let plugin = PastebinPlugin::new(cfg);

        let gated = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        gated.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(
                r#"<html><body>"isCaptchaRequired":true<textarea>https://a.test/f1</textarea></body></html>"#,
            ),
        );
        let mut cx = gated.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect_err("captcha gate");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Captcha)
        );

        let cleared = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        cleared.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text(
                r#"<html><body>"isCaptchaRequired":true "isCaptchaEntered":true<textarea>https://a.test/f1</textarea></body></html>"#,
            ),
        );
        let mut cx = cleared.context();
        plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect("captcha cleared");
        let links = cleared.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://a.test/f1");
    }

    #[tokio::test]
    async fn not_found_status_marker_and_missing_textfield_map_to_typed_errors() {
        let plugin = PastebinPlugin::new(config());

        let not_found = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        not_found.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::new(404).text("gone"),
        );
        let mut cx = not_found.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let mut marked_cfg = config();
        marked_cfg.not_found_markers = vec!["This paste has been removed".to_string()];
        let marked = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        marked.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text("<html>This paste has been removed</html>"),
        );
        let mut cx = marked.context();
        let err = PastebinPlugin::new(marked_cfg)
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect_err("marker");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let defect_page = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        defect_page.expect(
            Method::Get,
            "https://paste.test/abc123",
            FixtureResponse::ok().text("<html><body>no paste text</body></html>"),
        );
        let mut cx = defect_page.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect_err("missing text");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
    }

    struct ApiPasteHooks;

    #[async_trait]
    impl PastebinHooks for ApiPasteHooks {
        async fn crawl_metadata(
            &self,
            _config: &PastebinConfig,
            _input: &CryptedLink,
            fid: &str,
            cx: &CrawlContext,
            profile: &mut BrowserProfile,
        ) -> Result<Option<PastebinMetadata>, PluginError> {
            let url = Url::parse(&format!("https://api.test/paste/{fid}"))
                .map_err(|_| defect("bad api url"))?;
            let resp = cx
                .http
                .request(profile, RequestSpec::get(url))
                .await
                .map_err(map_decrypt_http_error)?;
            let body = resp.body.text().await.map_err(map_decrypt_http_error)?;
            let value: Value = serde_json::from_str(&body).map_err(|_| defect("bad api json"))?;
            let mut metadata = PastebinMetadata::new(fid);
            metadata.pastebin_text = value
                .get("text")
                .and_then(Value::as_str)
                .map(str::to_string);
            metadata.official_direct_downloadlink = Some(format!("https://apifile.test/raw/{fid}"));
            metadata.title = Some("API Paste".to_string());
            Ok(Some(metadata))
        }

        async fn crawl_additional_urls(
            &self,
            _config: &PastebinConfig,
            _input: &CryptedLink,
            _metadata: &PastebinMetadata,
            _cx: &CrawlContext,
            _profile: &mut BrowserProfile,
        ) -> Result<Vec<String>, PluginError> {
            Ok(vec!["https://extra.test/file.zip".to_string()])
        }
    }

    #[tokio::test]
    async fn hooks_can_replace_page_parsing_and_add_urls() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticPaste"));
        harness.expect(
            Method::Get,
            "https://api.test/paste/abc123",
            FixtureResponse::ok().text(r#"{"text":"https://link.test/a"}"#),
        );
        let plugin = PastebinPlugin::with_hooks(config(), Arc::new(ApiPasteHooks));
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://paste.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        let urls: Vec<&str> = links.iter().map(|link| link.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://link.test/a",
                "https://apifile.test/raw/abc123",
                "https://extra.test/file.zip",
            ]
        );
        assert_eq!(links[1].name, "API Paste.txt");
        assert_eq!(harness.recorded().len(), 1);
        assert_eq!(harness.recorded()[0].url.host_str(), Some("api.test"));
        harness.assert_all_consumed();
    }
}
