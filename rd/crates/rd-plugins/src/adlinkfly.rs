//! `MightyScriptAdLinkFly` family engine ported from
//! `jd/plugins/decrypter/MightyScriptAdLinkFly.java` (807 lines, revision 54118) and
//! `MightyScriptAdLinkFlyDefault.java` (211 lines).
//!
//! Implements the observable pre-crawl redirect resolution, landing redirect bypass,
//! app-vars parsing, captcha gate detection, wait-timer handling and final-link
//! extraction. No JavaScript engine and no captcha solver: challenges return typed
//! [`DecrypterRetryReason`] values for `rd-captcha` wiring.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec, Response};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use url::Url;

use crate::html;
use crate::http_util::{map_http_error, plugin_profile};
use crate::porn_embed::html_ext::{self, Form};

/// Legacy default maximum number of "supported script" redirects (`count > 10`).
pub const DEFAULT_MAX_PRE_CRAWL_REDIRECTS: usize = 10;

/// Per-site configuration for the `MightyScriptAdLinkFly` engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdLinkFlyConfig {
    /// Plugin name without the `decrypter:` prefix.
    pub id: String,
    /// Manifest display name.
    pub name: String,
    /// Primary host used for dead-domain rewrites (`getHost()`).
    pub host: String,
    /// Manifest URL regexes.
    pub url_patterns: Vec<String>,
    /// Dead hosts rewritten to [`Self::host`].
    pub dead_domains: Vec<String>,
    /// Static `Referer` header (`getSpecialReferer`).
    pub special_referer: Option<String>,
    /// Literal replacements applied to the content URL before fetching
    /// (e.g. `up4cash.com/s/` -> `up4cash.com/`).
    pub content_url_replacements: Vec<(String, String)>,
    /// Hosts whose wait timer is skipped (`waittimeIsSkippable`).
    pub waittime_skippable_hosts: Vec<String>,
    /// Hosts where no captcha is expected (`captchaIsSkippable`).
    pub captcha_skippable_hosts: Vec<String>,
    /// `count > max` throws "Too many redirects!"; legacy default 10.
    pub max_pre_crawl_redirects: usize,
}

impl Default for AdLinkFlyConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            url_patterns: Vec::new(),
            dead_domains: Vec::new(),
            special_referer: None,
            content_url_replacements: Vec::new(),
            waittime_skippable_hosts: Vec::new(),
            captcha_skippable_hosts: Vec::new(),
            max_pre_crawl_redirects: DEFAULT_MAX_PRE_CRAWL_REDIRECTS,
        }
    }
}

/// Captcha kinds detected from `app_vars` (`CaptchaType` in legacy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdLinkFlyCaptchaType {
    HCaptcha,
    ReCaptchaV2,
    ReCaptchaV2Invisible,
    Turnstile,
    Wtf,
}

#[derive(Clone)]
pub(crate) struct FetchedPage {
    pub(crate) status: u16,
    pub(crate) url: Url,
    pub(crate) body: String,
    pub(crate) redirect: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) refresh_header: Option<String>,
}

pub(crate) enum PreCrawlOutcome {
    Page(FetchedPage),
    External(Vec<Url>),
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

pub(crate) fn file_not_found(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, message)
}

fn compile_patterns(patterns: &[String]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| {
            Regex::new(pattern)
                .unwrap_or_else(|err| panic!("invalid adlinkfly regex {pattern}: {err}"))
        })
        .collect()
}

/// Regex for the inline `app_vars` script block (`var (app_vars.*?)</script>`).
pub fn regex_app_vars(body: &str) -> Option<String> {
    Regex::new(r"(?s)var (app_vars.*?)</script>")
        .ok()?
        .captures(body)?
        .get(1)
        .map(|m| m.as_str().to_string())
}

/// Extract one `app_vars` key: legacy array assignment first, then JSON lookup.
pub fn app_var(app_vars: &str, key: &str) -> Option<String> {
    let escaped = regex::escape(key);
    let array_pattern = format!(r#"app_vars\['{escaped}'\]\s*=\s*'([^']*)'"#);
    if let Ok(pattern) = Regex::new(&array_pattern) {
        if let Some(caps) = pattern.captures(app_vars) {
            return non_empty(caps[1].to_string());
        }
    }
    if let (Some(start), Some(end)) = (app_vars.find('{'), app_vars.rfind('}')) {
        if start < end {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&app_vars[start..=end]) {
                if let Some(found) = value.get(key) {
                    let text = match found {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Bool(b) => b.to_string(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => String::new(),
                    };
                    return non_empty(text);
                }
            }
        }
    }
    let json_pattern =
        format!(r#"(?:"{escaped}"|'{escaped}')\s*:\s*(?:"([^"]*)"|'([^']*)'|([^,\s}}]+))"#);
    if let Ok(pattern) = Regex::new(&json_pattern) {
        if let Some(caps) = pattern.captures(app_vars) {
            let value = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map(|m| m.as_str().to_string())?;
            return non_empty(value);
        }
    }
    None
}

fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// Detect captcha type from `app_vars` and optional form HTML.
pub fn captcha_type(
    app_vars: Option<&str>,
    form_html: Option<&str>,
) -> Option<AdLinkFlyCaptchaType> {
    let app_vars = app_vars?;
    let mut type_str = app_var(app_vars, "captcha_type").unwrap_or_default();
    if let Some(form_html) = form_html {
        if type_str.eq_ignore_ascii_case("recaptcha")
            || type_str.eq_ignore_ascii_case("invisible-recaptcha")
        {
            if let Ok(sitekey_pattern) = Regex::new(r#"data-sitekey\s*=\s*"([^"]+)""#) {
                if let Some(form_key) = sitekey_pattern
                    .captures(form_html)
                    .and_then(|caps| caps.get(1))
                    .map(|m| m.as_str().to_string())
                {
                    if app_var(app_vars, "reCAPTCHA_site_key").as_deref() == Some(form_key.as_str())
                    {
                        type_str = "recaptcha".to_string();
                    } else if app_var(app_vars, "invisible_reCAPTCHA_site_key").as_deref()
                        == Some(form_key.as_str())
                    {
                        type_str = "invisible-recaptcha".to_string();
                    }
                }
            }
        }
    }
    if type_str.is_empty() {
        return None;
    }
    let folded = type_str.to_ascii_lowercase();
    match folded.as_str() {
        "turnstile" => {
            app_var(app_vars, "turnstile_site_key").map(|_| AdLinkFlyCaptchaType::Turnstile)
        }
        "hcaptcha_checkbox" => {
            app_var(app_vars, "hcaptcha_checkbox_site_key").map(|_| AdLinkFlyCaptchaType::HCaptcha)
        }
        "recaptcha" => {
            app_var(app_vars, "reCAPTCHA_site_key").map(|_| AdLinkFlyCaptchaType::ReCaptchaV2)
        }
        "invisible-recaptcha" => app_var(app_vars, "invisible_reCAPTCHA_site_key")
            .map(|_| AdLinkFlyCaptchaType::ReCaptchaV2Invisible),
        _ => Some(AdLinkFlyCaptchaType::Wtf),
    }
}

fn captcha_error(captcha: AdLinkFlyCaptchaType) -> PluginError {
    match captcha {
        AdLinkFlyCaptchaType::Wtf => PluginError::decrypter(
            DecrypterRetryReason::UnsupportedCaptcha,
            "unsupported captcha type",
        ),
        other => PluginError::decrypter(
            DecrypterRetryReason::Captcha,
            format!("captcha required: {other:?}"),
        ),
    }
}

/// Parse the wait timer seconds from a page body (`waittime` regex chain in legacy).
pub fn parse_wait_seconds(body: &str) -> Option<u64> {
    const PATTERNS: [&str; 4] = [
        r#""counter_value"\s*:\s*"?(\d+)"#,
        r">\s*Please Wait\s*(\d+)s\s*<",
        r#"class="timer">\s*?(\d+)\s*?<"#,
        r#"id="timer"[^>]+>\s*?(\d+)\s*?<"#,
    ];
    for pattern in PATTERNS {
        let Ok(regex) = Regex::new(pattern) else {
            continue;
        };
        if let Some(seconds) = regex
            .captures(body)
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse::<u64>().ok())
        {
            return Some(seconds);
        }
    }
    None
}

fn post_process_scripts(body: &str) -> String {
    let Ok(script_pattern) = Regex::new(
        r#"(?is)<script[^>]*src\s*=\s*"data:text/javascript;base64[^>]*>[^<]*</script>"#,
    ) else {
        return body.to_string();
    };
    let Ok(payload_pattern) = Regex::new(r#"(?s);base64,(.*?)""#) else {
        return body.to_string();
    };
    let mut out = body.to_string();
    for found in script_pattern.find_iter(body) {
        let original = found.as_str();
        let Some(caps) = payload_pattern.captures(original) else {
            continue;
        };
        let Some(decoded) = html_ext::decode_base64(&caps[1]) else {
            continue;
        };
        if let Some(pos) = out.find(original) {
            out.replace_range(pos..pos + original.len(), &decoded);
        }
    }
    out
}

pub(crate) fn resolve_redirect(base: &Url, location: &str) -> Result<Url, PluginError> {
    base.join(location)
        .map_err(|_| defect(&format!("invalid redirect location: {location}")))
}

fn forms_with_id<'a>(forms: &'a [Form], id: &str) -> Option<&'a Form> {
    html_ext::form_by_id(forms, id)
}

fn has_links_go_form(forms: &[Form]) -> bool {
    forms.iter().any(|form| form.action == "/links/go")
}

fn pick_captcha_form(forms: &[Form]) -> Option<&Form> {
    if let Some(post) = forms.iter().find(|form| form.is_post()) {
        return Some(post);
    }
    forms.first().filter(|form| form.fields.len() >= 2)
}

fn get_continue_form(body: &str) -> Option<Form> {
    let forms = html_ext::extract_forms(body);
    if let Some(form) = forms
        .iter()
        .find(|form| form.has_field("_Token[fields]") || form.has_field("_Token%5Bfields%5D"))
    {
        return Some(form.clone());
    }
    if let Some(form) = forms.iter().find(|form| form.action == "/links/go") {
        return Some(form.clone());
    }
    forms.into_iter().next()
}

fn extract_pre_crawl_redirect(page: &FetchedPage) -> Result<Option<Url>, PluginError> {
    if let Some(location) = page.redirect.as_deref() {
        return resolve_redirect(&page.url, location).map(Some);
    }
    if let Some(target) = meta_refresh_url(&page.body) {
        return resolve_redirect(&page.url, &target).map(Some);
    }
    if let Some(refresh) = page_meta_refresh_redirect(page) {
        return resolve_redirect(&page.url, &refresh).map(Some);
    }
    if page.body.contains("('clickable').click()") {
        if let Ok(pattern) =
            Regex::new(r#"(?is)<a\s+href\s*=\s*"(https?://[^"]+)"\s+id\s*=\s*"clickable""#)
        {
            if let Some(target) = pattern
                .captures(&page.body)
                .and_then(|caps| caps.get(1))
                .map(|m| m.as_str().to_string())
            {
                return resolve_redirect(&page.url, &target).map(Some);
            }
        }
    }
    Ok(None)
}

fn meta_refresh_url(body: &str) -> Option<String> {
    let Ok(meta) = Regex::new(r#"(?is)<meta\b([^>]*)>"#) else {
        return None;
    };
    for caps in meta.captures_iter(body) {
        let attrs = html_ext::parse_attrs(&caps[1]);
        let equiv = attrs
            .iter()
            .find(|(name, _)| name == "http-equiv")
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        if !equiv.eq_ignore_ascii_case("refresh") {
            continue;
        }
        let content = attrs
            .iter()
            .find(|(name, _)| name == "content")
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        let lower = content.to_ascii_lowercase();
        if let Some(idx) = lower.find("url") {
            let rest = content[idx + 3..].trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
            let value = rest.split(';').next().unwrap_or(rest).trim();
            let value = value.trim_matches(|c| c == '"' || c == '\'');
            if value.starts_with("http://") || value.starts_with("https://") {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn page_meta_refresh_redirect(page: &FetchedPage) -> Option<String> {
    let refresh = page.refresh_header.as_deref()?;
    if let Ok(pattern) = Regex::new(r"(?i)^\d+,\s*(https?://.+)$") {
        return pattern
            .captures(refresh)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().trim().to_string());
    }
    None
}

pub(crate) fn validate_added_link(url: &Url) -> Result<(), PluginError> {
    let path = url.path();
    let folded = path.to_ascii_lowercase();
    let has_digits = folded.chars().any(|c| c.is_ascii_digit());
    if path == folded && !has_digits {
        return Err(file_not_found("lowercase path without digits"));
    }
    Ok(())
}

fn find_finallink(page: &FetchedPage) -> Option<String> {
    let is_json = page
        .content_type
        .as_deref()
        .is_some_and(|value| value.to_ascii_lowercase().contains("application/json"));
    if is_json {
        let value: serde_json::Value = serde_json::from_str(&page.body).ok()?;
        return value
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
    }
    let get_link =
        Regex::new(r#"(?is)<a\s+href=(?:"([^"]*)"|'([^']*)')[^>]+>\s*Get\s*Link\s*</a>"#)
            .ok()
            .and_then(|pattern| {
                pattern.captures(&page.body).and_then(|caps| {
                    caps.get(1)
                        .or_else(|| caps.get(2))
                        .map(|m| m.as_str().to_string())
                })
            });
    if let Some(link) = get_link {
        return Some(link);
    }
    Regex::new(r#"(?is)<a[^>]*href=(?:"([^"]*)"|'([^']*)')[^>]*>Continue[^<]*</a>"#)
        .ok()
        .and_then(|pattern| {
            pattern.captures(&page.body).and_then(|caps| {
                caps.get(1)
                    .or_else(|| caps.get(2))
                    .map(|m| m.as_str().to_string())
            })
        })
}

fn hook_after_captcha_form(page: &FetchedPage, last_submit: Option<&Form>) -> Option<Form> {
    static GENERATING: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)Generating Link\.\.\.").expect("generating-link regex is valid")
    });
    static GETLINK_HREF: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r#"document\.getElementById\("getlink"\)\.href\s*=\s*'(.*?)'"#)
            .expect("getlink regex is valid")
    });
    static GETLINK_SCRIPT: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r#"document\.getElementById\("get(my)?link"\)"#)
            .expect("getlink script regex is valid")
    });
    let forms = html_ext::extract_forms(&page.body);
    let mut ret: Option<Form> = None;
    if let Some(form) = forms.iter().find(|form| form.contains(&GENERATING)) {
        ret = Some(form.clone());
    }
    let get_link = GETLINK_HREF
        .captures(&page.body)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string());
    if (last_submit.is_some() && get_link.is_some()) || GETLINK_SCRIPT.is_match(&page.body) {
        let action = match get_link {
            Some(link) => Some(link),
            None => last_submit
                .and_then(|form| form.value("url"))
                .map(html::percent_decode),
        };
        if let Some(action) = action {
            let mut form = Form {
                id: String::new(),
                action,
                method: "post".to_string(),
                html: String::new(),
                fields: Vec::new(),
            };
            if let Some(source) = last_submit {
                for name in ["token", "c_d", "c_t", "alias"] {
                    if let Some(value) = source.value(name) {
                        form.put(name, value);
                    }
                }
            }
            form.put("_method", "POST");
            ret = Some(form);
        }
    }
    ret
}

/// Subclass hooks that cannot be expressed as [`AdLinkFlyConfig`] data.
#[async_trait]
pub(crate) trait AdLinkFlyOverrides: Send + Sync {
    /// Replace the configured content URL rewriting.
    fn content_url(&self, _config: &AdLinkFlyConfig, _input: &CryptedLink) -> Option<String> {
        None
    }

    /// Add request headers before the first request.
    fn prepare_profile(&self, _config: &AdLinkFlyConfig, _profile: &mut BrowserProfile) {}

    /// Replace the default pre-crawl flow. Returning `None` runs the engine default.
    async fn pre_crawl(
        &self,
        _plugin: &AdLinkFlyPlugin,
        _url: &Url,
        _cx: &CrawlContext,
        _profile: &mut BrowserProfile,
    ) -> Result<Option<PreCrawlOutcome>, PluginError> {
        Ok(None)
    }

    /// Replace the default landing redirect flow. Returning `None` runs the engine default.
    async fn handle_landing_redirect(
        &self,
        _plugin: &AdLinkFlyPlugin,
        _input: &CryptedLink,
        _page: FetchedPage,
        _cx: &CrawlContext,
        _profile: &mut BrowserProfile,
    ) -> Result<Option<FetchedPage>, PluginError> {
        Ok(None)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DefaultAdLinkFlyOverrides;

impl AdLinkFlyOverrides for DefaultAdLinkFlyOverrides {}

/// Config-driven `MightyScriptAdLinkFly` engine.
pub struct AdLinkFlyPlugin {
    id: PluginId,
    config: AdLinkFlyConfig,
    patterns: Vec<Regex>,
    overrides: Arc<dyn AdLinkFlyOverrides>,
}

impl AdLinkFlyPlugin {
    /// Build the engine from a per-site config.
    pub fn new(config: AdLinkFlyConfig) -> Self {
        Self::with_overrides_inner(config, Arc::new(DefaultAdLinkFlyOverrides))
    }

    #[allow(dead_code)] // wiring happens in the parent integration slice
    pub(crate) fn with_overrides(
        config: AdLinkFlyConfig,
        overrides: Arc<dyn AdLinkFlyOverrides>,
    ) -> Self {
        Self::with_overrides_inner(config, overrides)
    }

    fn with_overrides_inner(
        config: AdLinkFlyConfig,
        overrides: Arc<dyn AdLinkFlyOverrides>,
    ) -> Self {
        let patterns = compile_patterns(&config.url_patterns);
        let id = PluginId::decrypter(&config.id);
        Self {
            id,
            config,
            patterns,
            overrides,
        }
    }

    /// Config carried by this engine.
    pub fn config(&self) -> &AdLinkFlyConfig {
        &self.config
    }

    /// Manifest describing this configured engine.
    pub fn manifest(&self) -> PluginManifest {
        adlinkfly_manifest(&self.config)
    }

    fn can_handle_str(&self, raw: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.is_match(raw))
    }

    fn content_url(&self, input: &CryptedLink) -> String {
        let mut raw = input.url.trim().to_string();
        if let Ok(mut url) = Url::parse(&raw) {
            let host = url.host_str().unwrap_or("").to_ascii_lowercase();
            let dead = self
                .config
                .dead_domains
                .iter()
                .any(|domain| domain.eq_ignore_ascii_case(&host));
            if dead && !self.config.host.is_empty() {
                let _ = url.set_host(Some(&self.config.host));
                raw = url.to_string();
            }
        }
        for (from, to) in &self.config.content_url_replacements {
            raw = raw.replace(from, to);
        }
        raw
    }

    fn waittime_skippable(&self, host: &str) -> bool {
        self.config
            .waittime_skippable_hosts
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(host))
    }

    fn captcha_skippable(&self, host: &str) -> bool {
        self.config
            .captcha_skippable_hosts
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(host))
    }

    fn looks_like_supported_script(&self, body: &str) -> bool {
        if regex_app_vars(body).is_some() {
            return true;
        }
        let forms = html_ext::extract_forms(body);
        forms_with_id(&forms, "before-captcha").is_some() || has_links_go_form(&forms)
    }

    pub(crate) async fn request_page(
        &self,
        request: RequestSpec,
        cx: &CrawlContext,
        profile: &mut rd_http::BrowserProfile,
    ) -> Result<FetchedPage, PluginError> {
        check_cancelled(cx)?;
        let resp: Response = cx
            .http
            .request(profile, request)
            .await
            .map_err(map_decrypt_http_error)?;
        let status = resp.status;
        let url = resp.url.clone();
        let redirect = resp.header("location").map(str::to_string);
        let content_type = resp.header("content-type").map(str::to_string);
        let refresh_header = resp.header("refresh").map(str::to_string);
        let body = resp.body.text().await.map_err(map_decrypt_http_error)?;
        Ok(FetchedPage {
            status,
            url,
            body: post_process_scripts(&body),
            redirect,
            content_type,
            refresh_header,
        })
    }

    pub(crate) async fn get_page(
        &self,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut rd_http::BrowserProfile,
        follow: bool,
    ) -> Result<FetchedPage, PluginError> {
        let request = RequestSpec::get(url.clone()).follow_redirects(follow);
        self.request_page(request, cx, profile).await
    }

    pub(crate) async fn submit_form(
        &self,
        form: &Form,
        base: &Url,
        cx: &CrawlContext,
        profile: &mut rd_http::BrowserProfile,
        follow: bool,
        headers: &[(String, String)],
    ) -> Result<FetchedPage, PluginError> {
        let action = form
            .action_url(base)
            .ok_or_else(|| defect("invalid form action"))?;
        let mut request = if form.is_post() {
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
        request = request.follow_redirects(follow);
        for (name, value) in headers {
            request = request.header(name.clone(), value.clone());
        }
        self.request_page(request, cx, profile).await
    }

    pub(crate) async fn handle_pre_crawl(
        &self,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut rd_http::BrowserProfile,
    ) -> Result<PreCrawlOutcome, PluginError> {
        let mut page = self.get_page(url, cx, profile, false).await?;
        let mut first_redirect: Option<Url> = None;
        let mut count = 1usize;
        loop {
            check_cancelled(cx)?;
            let Some(target) = extract_pre_crawl_redirect(&page)? else {
                break;
            };
            page = self.get_page(&target, cx, profile, false).await?;
            if !self.looks_like_supported_script(&page.body) {
                first_redirect = Some(target);
                break;
            }
            count += 1;
            if count > self.config.max_pre_crawl_redirects {
                return Err(defect("too many redirects"));
            }
        }
        let Some(first) = first_redirect else {
            return Ok(PreCrawlOutcome::Page(page));
        };
        if self.config.special_referer.is_some() {
            return Ok(PreCrawlOutcome::External(vec![first]));
        }
        profile.set_header("Referer", first.as_str());
        let second_page = self.get_page(url, cx, profile, false).await?;
        if let Some(location) = second_page.redirect.as_deref() {
            let second = resolve_redirect(&second_page.url, location)?;
            if first.as_str().eq_ignore_ascii_case(second.as_str()) {
                return Ok(PreCrawlOutcome::External(vec![first]));
            }
            return Ok(PreCrawlOutcome::External(vec![first, second]));
        }
        Ok(PreCrawlOutcome::Page(second_page))
    }

    pub(crate) async fn handle_landing_redirect(
        &self,
        page: FetchedPage,
        cx: &CrawlContext,
        profile: &mut rd_http::BrowserProfile,
    ) -> Result<FetchedPage, PluginError> {
        let forms = html_ext::extract_forms(&page.body);
        let Some(form) = html_ext::form_by_id(&forms, "landing") else {
            return Ok(page);
        };
        let Some(go_field) = form.value("go") else {
            return Ok(page);
        };
        let decoded = html::percent_decode(go_field);
        let candidate = html_ext::decode_base64(&decoded)
            .filter(|url| self.can_handle_str(url))
            .or_else(|| {
                profile
                    .header("referer")
                    .map(str::to_string)
                    .filter(|value| !value.is_empty())
            });
        let Some(candidate) = candidate else {
            return Ok(page);
        };
        let landing_base = if form.action.trim().is_empty() {
            page.url.clone()
        } else {
            match form.action_url(&page.url) {
                Some(url) => url,
                None => page.url.clone(),
            }
        };
        let target = match Url::parse(&candidate) {
            Ok(url) => url,
            Err(_) => landing_base
                .join(&candidate)
                .map_err(|_| defect("invalid landing redirect target"))?,
        };
        self.get_page(&target, cx, profile, true).await
    }

    async fn run(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
    ) -> Result<Vec<CrawledLink>, PluginError> {
        let content_url = match self.overrides.content_url(&self.config, input) {
            Some(url) => url,
            None => self.content_url(input),
        };
        let parsed = Url::parse(content_url.trim()).map_err(|_| defect("invalid url"))?;
        let mut profile = plugin_profile();
        if let Some(referer) = &self.config.special_referer {
            profile.set_header("Referer", referer);
        }
        self.overrides.prepare_profile(&self.config, &mut profile);
        let pre_crawl = match self
            .overrides
            .pre_crawl(self, &parsed, cx, &mut profile)
            .await?
        {
            Some(outcome) => outcome,
            None => {
                validate_added_link(&parsed)?;
                self.handle_pre_crawl(&parsed, cx, &mut profile).await?
            }
        };
        let mut page = match pre_crawl {
            PreCrawlOutcome::External(urls) => return Ok(make_links(&urls)),
            PreCrawlOutcome::Page(page) => page,
        };
        if matches!(page.status, 403 | 404) {
            return Err(file_not_found("page not found"));
        }
        if page.body.chars().count() < 100 {
            return Err(file_not_found("page too short"));
        }
        let before_captcha = html_ext::extract_forms(&page.body)
            .into_iter()
            .find(|form| form.id.eq_ignore_ascii_case("before-captcha"));
        if let Some(form) = before_captcha {
            page = self
                .submit_form(&form, &page.url, cx, &mut profile, true, &[])
                .await?;
        }
        page = match self
            .overrides
            .handle_landing_redirect(self, input, page.clone(), cx, &mut profile)
            .await?
        {
            Some(page) => page,
            None => self.handle_landing_redirect(page, cx, &mut profile).await?,
        };
        let mut app_vars = regex_app_vars(&page.body);
        let content_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let mut last_submit: Option<Form> = None;
        let initial_type = captcha_type(app_vars.as_deref(), None);
        let indicator = app_vars
            .as_deref()
            .and_then(|vars| app_var(vars, "captcha_shortlink"));
        let mut needs_captcha = match indicator.as_deref() {
            Some("yes") => true,
            Some(_) => false,
            None => initial_type.is_some(),
        };
        if needs_captcha && self.captcha_skippable(&content_host) {
            needs_captcha = false;
        }
        if needs_captcha {
            for attempt in 0..3 {
                let forms = html_ext::extract_forms(&page.body);
                let links_go = has_links_go_form(&forms);
                let form = if links_go {
                    None
                } else {
                    pick_captcha_form(&forms).cloned()
                };
                let Some(form) = form else {
                    if links_go {
                        break;
                    }
                    return Err(defect("captcha form missing"));
                };
                let ctype = captcha_type(app_vars.as_deref(), Some(&form.html));
                let action = form.value("action").unwrap_or("");
                if !action.eq_ignore_ascii_case("continue") {
                    if let Some(ctype) = ctype {
                        return Err(captcha_error(ctype));
                    }
                }
                last_submit = Some(form.clone());
                page = self
                    .submit_form(&form, &page.url, cx, &mut profile, true, &[])
                    .await?;
                app_vars = regex_app_vars(&page.body);
                let after_forms = html_ext::extract_forms(&page.body);
                if has_links_go_form(&after_forms) {
                    break;
                }
                if captcha_type(app_vars.as_deref(), None).is_none() {
                    break;
                }
                if attempt == 2 {
                    break;
                }
            }
        }
        if let Some(form) = hook_after_captcha_form(&page, last_submit.as_ref()) {
            page = self
                .submit_form(&form, &page.url, cx, &mut profile, true, &[])
                .await?;
        }
        if let Some(form) = get_continue_form(&page.body) {
            let page_host = page.url.host_str().unwrap_or("").to_ascii_lowercase();
            let mut headers = vec![
                (
                    "Accept".to_string(),
                    "application/json, text/javascript, */*; q=0.01".to_string(),
                ),
                ("X-Requested-With".to_string(), "XMLHttpRequest".to_string()),
                (
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded; charset=UTF-8".to_string(),
                ),
                ("Origin".to_string(), format!("https://{page_host}")),
            ];
            if let Some(token) = form.value("_csrfToken").filter(|value| !value.is_empty()) {
                headers.push(("X-CSRF-Token".to_string(), token.to_string()));
            }
            if let Some(seconds) = parse_wait_seconds(&page.body) {
                if !self.waittime_skippable(&content_host) {
                    let wait = Duration::from_secs(seconds + 1);
                    tokio::select! {
                        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            }
            page = self
                .submit_form(&form, &page.url, cx, &mut profile, false, &headers)
                .await?;
            if let Some(location) = page.redirect.as_deref() {
                let target = resolve_redirect(&page.url, location)?;
                return Ok(vec![make_link(1, &target)]);
            }
        }
        let Some(finallink) = find_finallink(&page) else {
            if page
                .body
                .to_ascii_lowercase()
                .contains("<h1>whoops, looks like something went wrong.</h1>")
            {
                return Err(file_not_found("whoops page"));
            }
            if page.status == 404 {
                return Err(file_not_found("page not found"));
            }
            return Err(defect("final link not found"));
        };
        let target = Url::parse(html::html_unescape(&finallink).trim())
            .map_err(|_| defect("invalid final link"))?;
        Ok(vec![make_link(1, &target)])
    }
}

pub(crate) fn make_link(id: u64, url: &Url) -> CrawledLink {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    CrawledLink::new(LinkId(id), url.as_str(), PluginId::hoster(&host), 0)
}

fn make_links(urls: &[Url]) -> Vec<CrawledLink> {
    urls.iter()
        .enumerate()
        .map(|(index, url)| make_link(index as u64 + 1, url))
        .collect()
}

/// Manifest for a configured `MightyScriptAdLinkFly` engine.
pub fn adlinkfly_manifest(config: &AdLinkFlyConfig) -> PluginManifest {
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
        features: PluginFeatures::empty(),
        max_concurrent: Some(1),
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest + plugin pair ready for registry wiring.
pub fn registration(config: AdLinkFlyConfig) -> (PluginManifest, Arc<dyn DecrypterPlugin>) {
    let manifest = adlinkfly_manifest(&config);
    (manifest, Arc::new(AdLinkFlyPlugin::new(config)))
}

/// Legacy `MightyScriptAdLinkFly` is an abstract base with `names = {}` / `urls = {}`;
/// it registers no standalone manifest. Slice C overlays supply per-site configs.
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    Vec::new()
}

#[async_trait]
impl DecrypterPlugin for AdLinkFlyPlugin {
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
        check_cancelled(cx)?;
        let links = self.run(&input, cx).await?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    const FILLER: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz";

    fn config() -> AdLinkFlyConfig {
        AdLinkFlyConfig {
            id: "SyntheticAdLink".to_string(),
            name: "SyntheticAdLink".to_string(),
            host: "short.test".to_string(),
            url_patterns: vec![r"^https?://(?:www\.)?short\.test/[A-Za-z0-9]+$".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn manifest_validates_and_base_registers_no_standalone_plugin() {
        let manifest = adlinkfly_manifest(&config());
        let validated = assert_manifest_valid(&manifest);
        assert!(validated.matches_url(&Url::parse("https://short.test/abc123").expect("url")));
        assert_eq!(manifest.max_concurrent, Some(1));
        assert!(builtin_decrypters().is_empty());
    }

    #[test]
    fn wait_seconds_matches_legacy_pattern_chain() {
        assert_eq!(parse_wait_seconds(r#"{"counter_value":"12"}"#), Some(12));
        assert_eq!(parse_wait_seconds("<span>Please Wait 9s</span>"), Some(9));
        assert_eq!(
            parse_wait_seconds(r#"<div class="timer"> 4 </div>"#),
            Some(4)
        );
        assert_eq!(
            parse_wait_seconds(r#"<span id="timer" class="t">7</span>"#),
            Some(7)
        );
        assert_eq!(parse_wait_seconds("<html>no timer</html>"), None);
    }

    #[tokio::test]
    async fn direct_redirect_returns_external_target_after_referer_probe() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::new(302).location("https://external.test/landing"),
        );
        harness.expect(
            Method::Get,
            "https://external.test/landing",
            FixtureResponse::ok().text("<html><body>plain external page</body></html>"),
        );
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::new(302).location("https://external.test/landing"),
        );
        let plugin = AdLinkFlyPlugin::new(config());
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://external.test/landing");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[2].header("referer"),
            Some("https://external.test/landing")
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn landing_form_base64_and_continue_form_post_resolve_final_redirect() {
        let go = base64::engine::general_purpose::STANDARD.encode("https://short.test/step2");
        let page1 = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"no","captcha_type":""}};</script>
            <form id="landing" action="https://short.test/fake" method="POST"><input type="hidden" name="go" value="{go}"></form>
            <p>{FILLER}</p></body></html>"#
        );
        let page2 = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"no","captcha_type":""}};</script>
            <form action="https://short.test/go" method="POST"><input type="hidden" name="_Token[fields]" value="abc"><input type="hidden" name="token" value="t"></form>
            <p>{FILLER}</p></body></html>"#
        );
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&page1),
        );
        harness.expect(
            Method::Get,
            "https://short.test/step2",
            FixtureResponse::ok().text(&page2),
        );
        harness.expect(
            Method::Post,
            "https://short.test/go",
            FixtureResponse::new(302).location("https://final.test/file.bin"),
        );
        let plugin = AdLinkFlyPlugin::new(config());
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://final.test/file.bin");
        let recorded = harness.recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == Method::Post)
            .expect("continue form post");
        assert_eq!(post.url.as_str(), "https://short.test/go");
        let body = String::from_utf8_lossy(post.body.as_deref().expect("post body")).into_owned();
        assert!(body.contains("_Token%5Bfields%5D=abc"), "body {body}");
        assert_eq!(post.header("x-requested-with"), Some("XMLHttpRequest"));
        assert_eq!(post.header("origin"), Some("https://short.test"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn captcha_gate_maps_to_typed_reasons_without_solving() {
        let recaptcha_page = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"yes","captcha_type":"recaptcha","reCAPTCHA_site_key":"sitekey123"}};</script>
            <form action="/captcha" method="POST"><input type="hidden" name="action" value="captcha"><input type="hidden" name="token" value="x"></form>
            <p>{FILLER}</p></body></html>"#
        );
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&recaptcha_page),
        );
        let plugin = AdLinkFlyPlugin::new(config());
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("captcha gate");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Captcha)
        );
        assert_eq!(harness.recorded().len(), 1);

        let unsupported_page = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"yes","captcha_type":"mystery"}};</script>
            <form action="/captcha" method="POST"><input type="hidden" name="action" value="captcha"><input type="hidden" name="token" value="x"></form>
            <p>{FILLER}</p></body></html>"#
        );
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&unsupported_page),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("unsupported captcha");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::UnsupportedCaptcha)
        );
    }

    #[tokio::test]
    async fn continue_form_skips_waittime_for_configured_host_and_reads_json_final_link() {
        let page = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"no"}};</script>
            <span id="timer" class="t">7</span>
            <form action="/links/go" method="POST"><input type="hidden" name="token" value="abc"></form>
            <p>{FILLER}</p></body></html>"#
        );
        let mut cfg = config();
        cfg.waittime_skippable_hosts = vec!["short.test".to_string()];
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&page),
        );
        harness.expect(
            Method::Post,
            "https://short.test/links/go",
            FixtureResponse::ok()
                .header("Content-Type", "application/json")
                .text(r#"{"url":"https://final.test/timer.bin"}"#),
        );
        let plugin = AdLinkFlyPlugin::new(cfg);
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://final.test/timer.bin");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn inline_base64_script_content_is_decoded_before_final_link_search() {
        let anchor = r#"<a href="https://final.test/decoded.bin" target="_blank">Get Link</a>"#;
        let encoded = base64::engine::general_purpose::STANDARD.encode(anchor);
        let page = format!(
            r#"<html><body><script>var app_vars = {{"captcha_shortlink":"no"}};</script>
            <script src="data:text/javascript;base64,{encoded}"></script><p>{FILLER}</p></body></html>"#
        );
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        harness.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&page),
        );
        let plugin = AdLinkFlyPlugin::new(config());
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://final.test/decoded.bin");
    }

    #[tokio::test]
    async fn error_paths_map_to_file_not_found_and_defect() {
        let plugin = AdLinkFlyPlugin::new(config());

        let invalid = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        let mut cx = invalid.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/payout"), &mut cx)
            .await
            .expect_err("lowercase path without digits");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
        assert!(invalid.recorded().is_empty());

        let not_found = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        not_found.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::new(404).text("gone"),
        );
        let mut cx = not_found.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let short = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        short.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text("short"),
        );
        let mut cx = short.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("short body");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let missing = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        missing.expect(
            Method::Get,
            "https://short.test/abc123",
            FixtureResponse::ok().text(&format!(
                r#"<html><body><script>var app_vars = {{"captcha_shortlink":"no"}};</script><p>{FILLER}</p></body></html>"#
            )),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("no final link");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        );
    }

    #[tokio::test]
    async fn cancelled_context_stops_without_requests() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticAdLink"));
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let mut cx = harness.context().with_cancel(token);
        let plugin = AdLinkFlyPlugin::new(config());
        let err = plugin
            .decrypt(CryptedLink::new("https://short.test/abc123"), &mut cx)
            .await
            .expect_err("cancelled");
        assert_eq!(err.kind, PluginErrorKind::Stopped);
        assert!(harness.recorded().is_empty());
    }
}
