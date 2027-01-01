//! `abstractSafeLinking` engine ported from
//! `org/jdownloader/plugins/components/abstractSafeLinking.java` (897 lines, revision
//! 54119), plus the concrete `KeepLinksMe` plugin
//! (`jd/plugins/decrypter/KeepLinksMe.java`, revision 54227) handling `kprotector.com`
//! and `keeplinks.*`.

use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use rd_core::{CrawledLink, LinkId, PluginId};
use rd_http::{BrowserProfile, HttpError, RequestSpec};
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, EntryKind, ManifestEntry,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

use crate::http_util::{map_http_error, plugin_profile};
use crate::porn_embed::html_ext::{self, Form};

/// [`CryptedLink::properties`] key carrying the crawler password (`props::CRAWL_PASSWORD`).
pub const CRAWL_PASSWORD_PROPERTY: &str = "crawlPassword";

/// Legacy `regexBase58` character set (7 characters).
const BASE58_CLASS: &str = "[123456789abcdefghijklmnopqrstuwxyzABCDEFGHIJKLMNPQRSTUWXYZ]{7}";

/// Per-site configuration for the `abstractSafeLinking` engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeLinkingConfig {
    /// Plugin name without the `decrypter:` prefix.
    pub id: String,
    /// Manifest display name.
    pub name: String,
    /// Canonical host used when rewriting [`Self::canonical_host_aliases`].
    pub host: String,
    /// Hosts belonging to this service (legacy `getHost()` per plugin instance).
    pub self_hosts: Vec<String>,
    /// Regex of supported domains (`regexSupportedDomains`); defaults to escaped [`Self::host`].
    pub supported_domains_regex: String,
    /// Manifest URL regexes.
    pub url_patterns: Vec<String>,
    /// Host regexes rewritten to [`Self::host`] (`correctLink`).
    pub canonical_host_aliases: Vec<String>,
    /// `supportsHTTPS`.
    pub supports_https: bool,
    /// `enforcesHTTPS`.
    pub enforces_https: bool,
    /// `useRUA`: randomize the user agent.
    pub use_random_user_agent: bool,
    /// Run legacy `decryptIt_oldStyle` (KeepLinksMe) instead of the JSON API flow.
    pub old_style: bool,
    /// `isCaptchaSkipable`: use the provided crawler password for up to 3 tries.
    pub captcha_skipable: bool,
    /// Password field name (`formPasswordInputKeyName`).
    pub password_input_name: String,
    /// Custom protected form id (`findProtectedForm` override).
    pub protected_form_id: Option<String>,
    /// Custom fancy-captcha marker (`regexCaptchaFancy` override).
    pub fancy_captcha_marker: Option<String>,
    /// Fancy-captcha input field name (`getCaptchaFancyInputfieldName`).
    pub fancy_captcha_input: String,
    /// Regexes extracting plaintext from multi-link pages (capture group 1, else whole match).
    pub plaintext_regexes: Vec<String>,
    /// Extra offline markers checked alongside the legacy defaults.
    pub offline_markers: Vec<String>,
    /// `getShortHost` fragment used by `regexLinkShort`.
    pub short_host: String,
}

impl Default for SafeLinkingConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            self_hosts: Vec::new(),
            supported_domains_regex: String::new(),
            url_patterns: Vec::new(),
            canonical_host_aliases: Vec::new(),
            supports_https: false,
            enforces_https: false,
            use_random_user_agent: false,
            old_style: false,
            captcha_skipable: false,
            password_input_name: "link-password".to_string(),
            protected_form_id: None,
            fancy_captcha_marker: None,
            fancy_captcha_input: "captcha".to_string(),
            plaintext_regexes: vec![
                r#"(?s)<textarea class="link_textarea trurl form-control2"(.*?)</textarea>"#
                    .to_string(),
                r#"(?s)class="form_box_title".*?</textarea>"#.to_string(),
            ],
            offline_markers: Vec::new(),
            short_host: String::new(),
        }
    }
}

struct CompiledSafeLinking {
    domains: String,
    self_patterns: Vec<Regex>,
    plaintext: Vec<Regex>,
    offline: Vec<Regex>,
    link_short: Regex,
    link_d: Regex,
    link_p: Regex,
    aliases: Vec<Regex>,
    captcha: Vec<(String, Regex)>,
}

fn compile(pattern: &str, field: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|err| panic!("invalid safe-linking {field} regex {pattern}: {err}"))
}

impl CompiledSafeLinking {
    fn new(config: &SafeLinkingConfig) -> Self {
        let domains = if config.supported_domains_regex.is_empty() {
            regex::escape(&config.host)
        } else {
            config.supported_domains_regex.clone()
        };
        let url_patterns: Vec<Regex> = config
            .url_patterns
            .iter()
            .map(|pattern| compile(pattern, "url_patterns"))
            .collect();
        let plaintext = config
            .plaintext_regexes
            .iter()
            .map(|pattern| compile(pattern, "plaintext_regexes"))
            .collect();
        let mut offline_patterns = vec![
            r">404 Page/File not found<".to_string(),
            r">The page/file you've requested has been moved".to_string(),
        ];
        offline_patterns.extend(config.offline_markers.iter().cloned());
        let offline = offline_patterns
            .iter()
            .map(|pattern| compile(pattern, "offline_markers"))
            .collect();
        let link_short = compile(
            &format!(r"^https?://[^/]*{}/[a-zA-Z0-9]+$", config.short_host),
            "short_host",
        );
        let link_d = compile(
            &format!(r"^https?://[^/]*{}/d/[a-z0-9]+$", domains),
            "link_d",
        );
        let link_p = compile(
            &format!(r"^https?://[^/]*{}/p/[a-z0-9]+$", domains),
            "link_p",
        );
        let aliases = config
            .canonical_host_aliases
            .iter()
            .map(|pattern| compile(pattern, "canonical_host_aliases"))
            .collect();
        let fancy_marker = config
            .fancy_captcha_marker
            .clone()
            .unwrap_or_else(|| r#"id="captchatype" value="Fancy""#.to_string());
        let mut captcha = Vec::new();
        let raw_markers: Vec<(String, String)> = vec![
            (
                "solvemedia".to_string(),
                r"api(-secure)?\.solvemedia\.com/(papi)?".to_string(),
            ),
            (
                "recaptcha".to_string(),
                r#"(api\.recaptcha\.net|google\.com/recaptcha/api/|class\s*=\s*"g-recaptcha(?:-response)?")"#
                    .to_string(),
            ),
            (
                "turnstile".to_string(),
                r#"class\s*=\s*"cf-turnstile"|challenges\.cloudflare\.com/turnstile/"#.to_string(),
            ),
            (
                "basic".to_string(),
                format!(
                    r#"(https?://[^/]*{domains}/basiccaptcha/securimage_show[^<>"]+)"#
                ),
            ),
            (
                "threeD".to_string(),
                format!(
                    r#""(https?://[^/]*{domains}/includes/captcha_factory/3dcaptcha/3DCaptcha\.php)""#
                ),
            ),
            ("fancy".to_string(), fancy_marker),
            (
                "qaptcha".to_string(),
                r#"class="protected-captcha"><div id="QapTcha""#.to_string(),
            ),
            (
                "simplecaptcha".to_string(),
                format!(r#""(https?://[^/]*{domains}/simplecaptcha/captcha\.php)""#),
            ),
            (
                "cool".to_string(),
                format!(r#""(https?://[^/]*{domains}/coolcaptcha/captcha\.php)""#),
            ),
            (
                "cats".to_string(),
                format!(
                    r#""https?://[^/]*{domains}/includes/captcha_factory/catsdogs/catdogcaptcha\.php\?"#
                ),
            ),
        ];
        for (name, pattern) in raw_markers {
            captcha.push((name, compile(&pattern, "captcha_markers")));
        }
        Self {
            domains,
            self_patterns: url_patterns,
            plaintext,
            offline,
            link_short,
            link_d,
            link_p,
            aliases,
            captcha,
        }
    }

    fn captcha_type(&self, html: &str) -> String {
        for (name, pattern) in &self.captcha {
            if pattern.is_match(html) {
                return name.clone();
            }
        }
        "notDetected".to_string()
    }
}

fn captcha_type_number(name: &str) -> u32 {
    match name {
        "solvemedia" => 1,
        "recaptcha" => 2,
        "basic" => 3,
        "threeD" => 4,
        "fancy" => 5,
        "qaptcha" => 6,
        "simple" => 7,
        "dotty" => 8,
        "cool" => 9,
        "standard" => 10,
        "cats" => 11,
        "simplecaptcha" => 12,
        "turnstile" => 13,
        _ => 0,
    }
}

struct FetchedPage {
    status: u16,
    url: Url,
    body: String,
    redirect: Option<String>,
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

fn defect(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::PluginDefect, message)
}

fn file_not_found(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, message)
}

fn password_error(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::Password, message)
}

fn parse_bool(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn resolve_redirect(base: &Url, location: &str) -> Result<Url, PluginError> {
    base.join(location)
        .map_err(|_| defect(&format!("invalid redirect location: {location}")))
}

/// Config-driven `abstractSafeLinking` engine.
pub struct SafeLinkingPlugin {
    id: PluginId,
    config: SafeLinkingConfig,
    rules: CompiledSafeLinking,
}

impl SafeLinkingPlugin {
    /// Build the engine from a config.
    pub fn new(config: SafeLinkingConfig) -> Self {
        let rules = CompiledSafeLinking::new(&config);
        let id = PluginId::decrypter(&config.id);
        Self { id, config, rules }
    }

    /// Config carried by this engine.
    pub fn config(&self) -> &SafeLinkingConfig {
        &self.config
    }

    /// Manifest describing this configured engine.
    pub fn manifest(&self) -> PluginManifest {
        safe_linking_manifest(&self.config)
    }

    fn self_hosts(&self) -> Vec<String> {
        if self.config.self_hosts.is_empty() && !self.config.host.is_empty() {
            return vec![self.config.host.to_ascii_lowercase()];
        }
        self.config
            .self_hosts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect()
    }

    fn correct_link(&self, raw: &str) -> Result<String, PluginError> {
        let scheme = if self.config.enforces_https || self.config.supports_https {
            "https"
        } else {
            "http"
        };
        let replaced = Regex::new(r"^https?://")
            .ok()
            .and_then(|pattern| {
                pattern
                    .find(raw)
                    .map(|found| format!("{scheme}://{}", &raw[found.end()..]))
            })
            .unwrap_or_else(|| raw.to_string());
        let mut url = Url::parse(&replaced).map_err(|_| defect("invalid url"))?;
        if let Some(host) = url.host_str().map(str::to_ascii_lowercase) {
            let (prefix, base_host) = match host.strip_prefix("www.") {
                Some(rest) => ("www.", rest),
                None => ("", host.as_str()),
            };
            if self
                .rules
                .aliases
                .iter()
                .any(|pattern| pattern.is_match(base_host))
                && !self.config.host.is_empty()
            {
                let new_host = format!("{prefix}{}", self.config.host);
                let _ = url.set_host(Some(&new_host));
            }
        }
        Ok(url.to_string())
    }

    fn is_offline(&self, page: &FetchedPage) -> bool {
        page.status == 404
            || self
                .rules
                .offline
                .iter()
                .any(|pattern| pattern.is_match(&page.body))
    }

    async fn get_page(
        &self,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
        follow: bool,
    ) -> Result<FetchedPage, PluginError> {
        let request = RequestSpec::get(url.clone()).follow_redirects(follow);
        self.send(request, cx, profile).await
    }

    async fn submit_form(
        &self,
        form: &Form,
        base: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
        follow: bool,
    ) -> Result<FetchedPage, PluginError> {
        let action = form
            .action_url(base)
            .ok_or_else(|| defect("invalid form action"))?;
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
        let request = request.follow_redirects(follow);
        self.send(request, cx, profile).await
    }

    async fn send(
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
        let redirect = resp.header("location").map(str::to_string);
        let body = resp.body.text().await.map_err(map_decrypt_http_error)?;
        Ok(FetchedPage {
            status,
            url,
            body,
            redirect,
        })
    }

    fn find_protected_form(&self, body: &str) -> Option<Form> {
        let forms = html_ext::extract_forms(body);
        if let Some(id) = self.config.protected_form_id.as_deref() {
            return html_ext::form_by_id(&forms, id).cloned();
        }
        if let Some(form) = html_ext::form_by_id(&forms, "protected-form") {
            return Some(form.clone());
        }
        forms
            .iter()
            .find(|form| form.has_field("frmprotect"))
            .cloned()
    }

    fn find_click_to_continue_form(&self, body: &str) -> Option<Form> {
        static CLICK: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)>\s*Click To Proceed\s*</button>").expect("click regex is valid")
        });
        let form = self.find_protected_form(body)?;
        if form.contains(&CLICK)
            || form
                .fields
                .iter()
                .any(|field| field.value == "Click+To+Proceed")
        {
            Some(form)
        } else {
            None
        }
    }

    fn form_has_password_field(&self, form: &Form, key: &str) -> bool {
        form.fields.iter().any(|field| {
            field.kind.eq_ignore_ascii_case("password") && field.name.eq_ignore_ascii_case(key)
        })
    }

    fn input_password(input: &CryptedLink) -> Option<String> {
        input
            .properties
            .get(CRAWL_PASSWORD_PROPERTY)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }

    fn uid_from(url: &str) -> Result<String, PluginError> {
        static UID: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"/([A-Za-z0-9]+)$").expect("uid regex is valid"));
        UID.captures(url)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| defect("cannot extract uid"))
    }

    fn crawl_multiple_links(&self, body: &str) -> Vec<Url> {
        let plaintext = self.rules.plaintext.iter().find_map(|pattern| {
            let caps = pattern.captures(body)?;
            caps.get(1)
                .or_else(|| caps.get(0))
                .map(|m| m.as_str().to_string())
        });
        let source = plaintext.unwrap_or_else(|| body.to_string());
        let self_hosts = self.self_hosts();
        let mut out = Vec::new();
        for raw in html_ext::extract_http_links(&source, None) {
            let Ok(url) = Url::parse(&raw) else {
                continue;
            };
            if self
                .rules
                .self_patterns
                .iter()
                .any(|pattern| pattern.is_match(&raw))
            {
                continue;
            }
            if let Some(host) = url.host_str() {
                if self_hosts
                    .iter()
                    .any(|self_host| self_host.eq_ignore_ascii_case(host))
                {
                    continue;
                }
            }
            if !out.contains(&url) {
                out.push(url);
            }
        }
        out
    }

    async fn handle_captcha_old_style(
        &self,
        mut page: FetchedPage,
        input: &CryptedLink,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<FetchedPage, PluginError> {
        if let Some(pre_form) = self.find_click_to_continue_form(&page.body) {
            page = self
                .submit_form(&pre_form, &page.url, cx, profile, true)
                .await?;
        }
        let Some(mut protected) = self.find_protected_form(&page.body) else {
            return Ok(page);
        };
        let ctype = self.rules.captcha_type(&protected.html);
        let ctype_number = captcha_type_number(&ctype);
        let known_marker = ctype != "notDetected";
        let repeat = 5usize;
        for attempt in 0..repeat {
            while protected.has_field("%5C") {
                protected.remove("%5C");
            }
            let password =
                self.form_has_password_field(&protected, &self.config.password_input_name);
            let mut password_used = false;
            if password {
                let Some(pw) = Self::input_password(input) else {
                    return Err(password_error("link password required"));
                };
                protected.put("password", pw);
                password_used = true;
            }
            if ctype_number == 0 {
                if !self.crawl_multiple_links(&page.body).is_empty() {
                    break;
                }
                if !password {
                    return Err(defect("no captcha and no password on protected form"));
                }
            } else {
                match ctype_number {
                    1 => {}
                    2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 13 => {
                        return Err(PluginError::decrypter(
                            DecrypterRetryReason::Captcha,
                            format!("captcha required: {ctype}"),
                        ));
                    }
                    6 | 10 | 11 => {
                        return Err(PluginError::decrypter(
                            DecrypterRetryReason::UnsupportedCaptcha,
                            format!("unsupported captcha: {ctype}"),
                        ));
                    }
                    _ => return Err(defect("unknown captcha type number")),
                }
            }
            if !known_marker && !password_used {
                page = self
                    .submit_form(&protected, &page.url, cx, profile, true)
                    .await?;
                break;
            }
            page = self
                .submit_form(&protected, &page.url, cx, profile, true)
                .await?;
            if let Some(pre_form) = self.find_click_to_continue_form(&page.body) {
                page = self
                    .submit_form(&pre_form, &page.url, cx, profile, true)
                    .await?;
            }
            let Some(next_form) = self.find_protected_form(&page.body) else {
                break;
            };
            if attempt + 1 >= repeat {
                return Err(PluginError::decrypter(
                    DecrypterRetryReason::Captcha,
                    "too many wrong captchas and/or passwords",
                ));
            }
            protected = next_form;
        }
        Ok(page)
    }

    async fn decrypt_old_style(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Vec<Url>, PluginError> {
        let mut parameter = self.correct_link(input.url.trim())?;
        let mut url = Url::parse(&parameter).map_err(|_| defect("invalid url"))?;
        let _uid = Self::uid_from(&parameter)?;
        let mut page = self.get_page(&url, cx, profile, false).await?;
        if self.is_offline(&page) {
            return Err(file_not_found("page not found"));
        }
        page = self
            .handle_captcha_old_style(page, input, cx, profile)
            .await?;
        if self.rules.link_short.is_match(&parameter) {
            let Some(location) = page.redirect.as_deref() else {
                return Err(defect("shortlink has no redirect"));
            };
            let target = resolve_redirect(&page.url, location)?;
            let target_raw = target.as_str();
            if !self.rules.link_d.is_match(target_raw) && !self.rules.link_p.is_match(target_raw) {
                return Ok(vec![target]);
            }
            parameter = self.correct_link(target_raw)?;
            url = Url::parse(&parameter).map_err(|_| defect("invalid redirect url"))?;
            page = self.get_page(&url, cx, profile, true).await?;
        }
        if let Some(location) = page.redirect.as_deref() {
            let not_found_pattern = format!(r"^.+{}/404$", self.rules.domains);
            if Regex::new(&not_found_pattern)
                .map(|pattern| pattern.is_match(location))
                .unwrap_or(false)
            {
                return Err(file_not_found("404 redirect"));
            }
        }
        static LINK_MISSING: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)>\s*This link does not exist").expect("link missing regex is valid")
        });
        if page.status == 404 || LINK_MISSING.is_match(&page.body) {
            return Err(file_not_found("link does not exist"));
        }
        if self.rules.link_d.is_match(&parameter) {
            let location_re = Regex::new(r#"location="(https?://[^"]+)"#)
                .map_err(|_| defect("invalid location regex"))?;
            let final_link = page.redirect.clone().or_else(|| {
                location_re
                    .captures(&page.body)
                    .and_then(|caps| caps.get(1))
                    .map(|m| m.as_str().to_string())
            });
            let Some(final_link) = final_link else {
                return Err(defect("single link location not found"));
            };
            if final_link == parameter {
                return Err(defect("single link redirect loop"));
            }
            let target = Url::parse(&final_link).map_err(|_| defect("invalid final link"))?;
            return Ok(vec![target]);
        }
        let links = self.crawl_multiple_links(&page.body);
        if links.is_empty() {
            return Err(defect("no links decrypted"));
        }
        Ok(links)
    }

    async fn json_post(
        &self,
        base: &Url,
        path: &str,
        body: &Map<String, Value>,
        origin: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<(u16, Value), PluginError> {
        let url = base.join(path).map_err(|_| defect("invalid api url"))?;
        let payload = Value::Object(body.clone()).to_string();
        let request = RequestSpec::post(url)
            .follow_redirects(false)
            .header("Accept", "application/json, text/plain, */*")
            .header("Content-Type", "application/json;charset=UTF-8")
            .header("Origin", origin)
            .body(payload);
        let page = self.send(request, cx, profile).await?;
        let json = serde_json::from_str(&page.body).unwrap_or(Value::Null);
        Ok((page.status, json))
    }

    async fn decrypt_json_flow(
        &self,
        input: &CryptedLink,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Vec<Url>, PluginError> {
        let mut parameter = self.correct_link(input.url.trim())?;
        if self.rules.link_short.is_match(&parameter) {
            let http_parameter = parameter.replace("https://", "http://");
            let short_url = Url::parse(&http_parameter).map_err(|_| defect("invalid url"))?;
            let page = self.get_page(&short_url, cx, profile, false).await?;
            let Some(location) = page.redirect.as_deref() else {
                return Err(defect("shortlink has no redirect"));
            };
            let target = resolve_redirect(&page.url, location)?;
            let target_raw = target.as_str();
            let internal_short = Regex::new(r"^.+/(?:p|d)/[a-f0-9]{10}$")
                .map(|pattern| pattern.is_match(target_raw))
                .unwrap_or(false);
            if !internal_short {
                return Ok(vec![target]);
            }
            parameter = self.correct_link(target_raw)?;
        }
        let url = Url::parse(&parameter).map_err(|_| defect("invalid url"))?;
        let uid = Self::uid_from(&parameter)?;
        let page = self.get_page(&url, cx, profile, false).await?;
        if page.status == 404 {
            return Err(file_not_found("page not found"));
        }
        let link_d = format!(r"^.*?/d/(?:[a-f0-9]{{10}}|{BASE58_CLASS})$");
        let is_d_link = Regex::new(&link_d)
            .map(|pattern| pattern.is_match(&parameter))
            .unwrap_or(false);
        if is_d_link {
            let Some(location) = page.redirect.as_deref() else {
                return Err(defect("single link redirect missing"));
            };
            let target = resolve_redirect(&page.url, location)?;
            return Ok(vec![target]);
        }
        let origin = format!(
            "{}://{}",
            page.url.scheme(),
            page.url.host_str().unwrap_or("")
        );
        let mut hash_body = Map::new();
        hash_body.insert("hash".to_string(), Value::String(uid.clone()));
        let (_, mut current) = self
            .json_post(&page.url, "/v1/protected", &hash_body, &origin, cx, profile)
            .await?;
        let message = current
            .get("message")
            .or_else(|| current.get("messsage"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if message.to_ascii_lowercase().contains("not found") {
            return Err(file_not_found("protected endpoint reports not found"));
        }
        let security = current.get("security").cloned().unwrap_or(Value::Null);
        let use_captcha = parse_bool(security.get("useCaptcha"));
        let use_password = parse_bool(security.get("usePassword"));
        if !security.is_null() && (use_captcha || use_password) {
            let mut succeeded = false;
            for attempt in 0..4 {
                let mut next = Map::new();
                if use_password {
                    let password = if attempt <= 1 {
                        Self::input_password(input)
                    } else {
                        None
                    };
                    let Some(password) = password else {
                        return Err(password_error("link password required"));
                    };
                    next.insert("password".to_string(), Value::String(password));
                    if !use_captcha {
                        next.insert("hash".to_string(), Value::String(uid.clone()));
                        let (status, value) = self
                            .json_post(&page.url, "/v1/captcha", &next, &origin, cx, profile)
                            .await?;
                        current = value;
                        if status == 200 {
                            succeeded = true;
                            break;
                        }
                        if status == 422 {
                            if parse_bool(current.get("passwordFail")) {
                                if attempt == 3 {
                                    return Err(password_error("wrong link password"));
                                }
                                continue;
                            }
                            return Err(defect("unknown captcha endpoint error"));
                        }
                        return Err(defect("unexpected captcha endpoint status"));
                    }
                }
                if use_captcha {
                    next.insert("hash".to_string(), Value::String(uid.clone()));
                    let (status, value) = self
                        .json_post(&page.url, "/v1/captcha", &next, &origin, cx, profile)
                        .await?;
                    current = value;
                    if status == 200 {
                        succeeded = true;
                        break;
                    }
                    if status == 422 {
                        if use_password && parse_bool(current.get("passwordFail")) {
                            return Err(password_error("wrong link password"));
                        }
                        if parse_bool(current.get("captchaFail")) {
                            return Err(PluginError::decrypter(
                                DecrypterRetryReason::Captcha,
                                "captcha required",
                            ));
                        }
                        return Err(defect("unknown captcha endpoint error"));
                    }
                    return Err(defect("unexpected captcha endpoint status"));
                }
                if attempt == 3 {
                    break;
                }
            }
            if !succeeded && !use_password && !use_captcha {
                return Err(defect("security block without checks"));
            }
        }
        let mut urls = Vec::new();
        if let Some(links) = current.get("links").and_then(Value::as_array) {
            for entry in links {
                let Some(raw) = entry.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(url) = Url::parse(raw) else {
                    continue;
                };
                if !urls.contains(&url) {
                    urls.push(url);
                }
            }
        }
        if urls.is_empty() {
            return Err(defect("no links decrypted"));
        }
        Ok(urls)
    }

    async fn run(&self, input: &CryptedLink, cx: &CrawlContext) -> Result<Vec<Url>, PluginError> {
        let mut profile = if self.config.use_random_user_agent {
            let mut profile = plugin_profile();
            profile.user_agent = rd_http::UserAgentMode::Random;
            profile
        } else {
            plugin_profile()
        };
        if self.config.old_style {
            self.decrypt_old_style(input, cx, &mut profile).await
        } else {
            self.decrypt_json_flow(input, cx, &mut profile).await
        }
    }
}

/// Manifest for a configured `abstractSafeLinking` engine.
pub fn safe_linking_manifest(config: &SafeLinkingConfig) -> PluginManifest {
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
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Manifest + plugin pair ready for registry wiring.
pub fn registration(config: SafeLinkingConfig) -> (PluginManifest, Arc<dyn DecrypterPlugin>) {
    let manifest = safe_linking_manifest(&config);
    (manifest, Arc::new(SafeLinkingPlugin::new(config)))
}

/// `KeepLinksMe` config covering `kprotector.com` and `keeplinks.*`.
pub fn keep_links_me_config() -> SafeLinkingConfig {
    SafeLinkingConfig {
        id: "KeepLinksMe".to_string(),
        name: "KeepLinksMe".to_string(),
        host: "keeplinks.org".to_string(),
        self_hosts: vec!["kprotector.com".to_string(), "keeplinks.org".to_string()],
        supported_domains_regex: r"(?:kprotector\.com|keeplinks\.(?:me|eu|co|org))".to_string(),
        url_patterns: vec![
            r"^https?://(?:www\.)?kprotector\.com/(?:p\d*|d)/[a-z0-9]+$".to_string(),
            r"^https?://(?:www\.)?keeplinks\.(?:me|eu|co|org)/(?:p\d*|d)/[a-z0-9]+$".to_string(),
        ],
        canonical_host_aliases: vec![r"^keeplinks\.(?:me|eu|co|org)$".to_string()],
        supports_https: true,
        enforces_https: true,
        use_random_user_agent: true,
        old_style: true,
        captcha_skipable: true,
        password_input_name: "password".to_string(),
        protected_form_id: Some("frmprotect".to_string()),
        fancy_captcha_marker: Some(
            r#"(?:class="ajax-fc-container"|id="captchatype" value="Fancy")"#.to_string(),
        ),
        fancy_captcha_input: "captcha".to_string(),
        ..SafeLinkingConfig::default()
    }
}

/// Manifest for the concrete `KeepLinksMe` plugin.
pub fn keep_links_me_manifest() -> PluginManifest {
    safe_linking_manifest(&keep_links_me_config())
}

/// Concrete `KeepLinksMe` plugin.
pub fn keep_links_me_plugin() -> SafeLinkingPlugin {
    SafeLinkingPlugin::new(keep_links_me_config())
}

/// Concrete built-in decrypters from this module (`KeepLinksMe`).
pub fn builtin_decrypters() -> Vec<(PluginManifest, Arc<dyn DecrypterPlugin>)> {
    let config = keep_links_me_config();
    let manifest = safe_linking_manifest(&config);
    vec![(manifest, Arc::new(SafeLinkingPlugin::new(config)))]
}

fn make_links(urls: &[Url]) -> Vec<CrawledLink> {
    urls.iter()
        .enumerate()
        .map(|(index, url)| {
            let host = url.host_str().unwrap_or("").to_ascii_lowercase();
            CrawledLink::new(
                LinkId(index as u64 + 1),
                url.as_str(),
                PluginId::hoster(&host),
                0,
            )
        })
        .collect()
}

#[async_trait]
impl DecrypterPlugin for SafeLinkingPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancelled(cx)?;
        let urls = self.run(&input, cx).await?;
        cx.distribute(make_links(&urls));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    fn json_config() -> SafeLinkingConfig {
        SafeLinkingConfig {
            id: "SyntheticSafeLink".to_string(),
            name: "SyntheticSafeLink".to_string(),
            host: "safelink.test".to_string(),
            self_hosts: vec!["safelink.test".to_string()],
            supported_domains_regex: r"safelink\.test".to_string(),
            url_patterns: vec![
                r"^https?://(?:www\.)?safelink\.test/(?:p\d*|d)/[a-z0-9]+$".to_string(),
                r"^https?://(?:www\.)?safelink\.test/[a-zA-Z0-9]+$".to_string(),
            ],
            supports_https: true,
            enforces_https: true,
            ..Default::default()
        }
    }

    #[test]
    fn keep_links_me_manifest_matches_legacy_hosts() {
        let config = keep_links_me_config();
        assert!(config.url_patterns.len() <= 32);
        let manifest = keep_links_me_manifest();
        let validated = assert_manifest_valid(&manifest);
        for url in [
            "https://kprotector.com/p/abc123",
            "https://www.kprotector.com/d/def456",
            "https://keeplinks.me/p/abc123",
            "https://www.keeplinks.org/d/def456",
            "https://keeplinks.eu/p/abc123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(url).expect("url")),
                "should match {url}"
            );
        }
        assert!(!validated.matches_url(&Url::parse("https://kprotector.com/xyz").expect("url")));
        let builtins = builtin_decrypters();
        assert_eq!(builtins.len(), 1);
        assert_eq!(builtins[0].0.id, "decrypter:KeepLinksMe");
        assert_eq!(builtins[0].0.features, PluginFeatures::empty());
    }

    #[tokio::test]
    async fn json_flow_posts_hash_and_distributes_links() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticSafeLink"));
        harness.expect(
            Method::Get,
            "https://safelink.test/p/abcdef1234",
            FixtureResponse::ok().text("<html>ok</html>"),
        );
        harness.expect(
            Method::Post,
            "https://safelink.test/v1/protected",
            FixtureResponse::ok().text(
                r#"{"security":{"useCaptcha":false,"usePassword":false},"links":[{"url":"https://target.test/a"},{"url":"https://target.test/b"}]}"#,
            ),
        );
        let plugin = SafeLinkingPlugin::new(json_config());
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://safelink.test/p/abcdef1234"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let urls: Vec<String> = harness.links().into_iter().map(|link| link.url).collect();
        assert_eq!(
            urls,
            vec![
                "https://target.test/a".to_string(),
                "https://target.test/b".to_string()
            ]
        );
        let recorded = harness.recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == Method::Post)
            .expect("protected post");
        assert_eq!(
            post.header("content-type"),
            Some("application/json;charset=UTF-8")
        );
        assert_eq!(post.header("origin"), Some("https://safelink.test"));
        let body = String::from_utf8_lossy(post.body.as_deref().expect("body")).into_owned();
        assert!(body.contains(r#""hash":"abcdef1234""#), "body {body}");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn json_flow_shortlink_redirect_to_external_returns_target() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticSafeLink"));
        harness.expect(
            Method::Get,
            "http://safelink.test/abc123",
            FixtureResponse::new(302).location("https://external.test/file"),
        );
        let plugin = SafeLinkingPlugin::new(json_config());
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("https://safelink.test/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://external.test/file");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn json_flow_password_gate_submits_password_and_reads_links() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticSafeLink"));
        harness.expect(
            Method::Get,
            "https://safelink.test/p/abcdef1234",
            FixtureResponse::ok().text("<html>ok</html>"),
        );
        harness.expect(
            Method::Post,
            "https://safelink.test/v1/protected",
            FixtureResponse::ok().text(r#"{"security":{"useCaptcha":false,"usePassword":true}}"#),
        );
        harness.expect(
            Method::Post,
            "https://safelink.test/v1/captcha",
            FixtureResponse::ok().text(r#"{"links":[{"url":"https://target.test/pw"}]}"#),
        );
        let plugin = SafeLinkingPlugin::new(json_config());
        let mut input = CryptedLink::new("https://safelink.test/p/abcdef1234");
        input
            .properties
            .insert("crawlPassword".to_string(), Value::String("pw".to_string()));
        let mut cx = harness.context();
        plugin.decrypt(input, &mut cx).await.expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://target.test/pw");
        let recorded = harness.recorded();
        let captcha_post = recorded
            .iter()
            .filter(|req| req.method == Method::Post)
            .find(|req| req.url.path() == "/v1/captcha")
            .expect("captcha post");
        let body =
            String::from_utf8_lossy(captcha_post.body.as_deref().expect("body")).into_owned();
        assert!(body.contains(r#""password":"pw""#), "body {body}");
        assert!(body.contains(r#""hash":"abcdef1234""#), "body {body}");

        let missing = CrawlHarness::new(PluginId::decrypter("SyntheticSafeLink"));
        missing.expect(
            Method::Get,
            "https://safelink.test/p/abcdef1234",
            FixtureResponse::ok().text("<html>ok</html>"),
        );
        missing.expect(
            Method::Post,
            "https://safelink.test/v1/protected",
            FixtureResponse::ok().text(r#"{"security":{"useCaptcha":false,"usePassword":true}}"#),
        );
        let mut cx = missing.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://safelink.test/p/abcdef1234"),
                &mut cx,
            )
            .await
            .expect_err("missing password");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        );
        assert_eq!(missing.recorded().len(), 2);
    }

    #[tokio::test]
    async fn json_flow_not_found_message_maps_to_file_not_found() {
        let harness = CrawlHarness::new(PluginId::decrypter("SyntheticSafeLink"));
        harness.expect(
            Method::Get,
            "https://safelink.test/p/abcdef1234",
            FixtureResponse::ok().text("<html>ok</html>"),
        );
        harness.expect(
            Method::Post,
            "https://safelink.test/v1/protected",
            FixtureResponse::ok().text(r#"{"message":"Link not found"}"#),
        );
        let plugin = SafeLinkingPlugin::new(json_config());
        let mut cx = harness.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://safelink.test/p/abcdef1234"),
                &mut cx,
            )
            .await
            .expect_err("not found");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }

    #[tokio::test]
    async fn keep_links_me_old_style_basic_flow_corrects_scheme_and_filters_self_links() {
        let page = r#"<html><body><textarea class="link_textarea trurl form-control2">https://target.test/file1.zip
            https://kprotector.com/p/other</textarea></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::ok().text(page),
        );
        let plugin = keep_links_me_plugin();
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new("http://kprotector.com/p/abc123"), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://target.test/file1.zip");
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url.as_str(), "https://kprotector.com/p/abc123");
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn keep_links_me_password_form_submits_password_and_reads_next_page() {
        let page1 = r#"<html><body><form id="frmprotect" action="/unlock" method="POST">
            <input type="password" name="password"></form></body></html>"#;
        let page2 = r#"<html><body><textarea class="link_textarea trurl form-control2">https://target.test/unlocked.zip</textarea></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::ok().text(page1),
        );
        harness.expect(
            Method::Post,
            "https://kprotector.com/unlock",
            FixtureResponse::ok().text(page2),
        );
        let plugin = keep_links_me_plugin();
        let mut input = CryptedLink::new("https://kprotector.com/p/abc123");
        input
            .properties
            .insert("crawlPassword".to_string(), Value::String("pw".to_string()));
        let mut cx = harness.context();
        plugin.decrypt(input, &mut cx).await.expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://target.test/unlocked.zip");
        let recorded = harness.recorded();
        let post = recorded
            .iter()
            .find(|req| req.method == Method::Post)
            .expect("unlock post");
        let body = String::from_utf8_lossy(post.body.as_deref().expect("body")).into_owned();
        assert_eq!(body, "password=pw");
    }

    #[tokio::test]
    async fn keep_links_me_missing_password_maps_to_password_reason() {
        let page = r#"<html><body><form id="frmprotect" action="/unlock" method="POST">
            <input type="password" name="password"></form></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::ok().text(page),
        );
        let plugin = keep_links_me_plugin();
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://kprotector.com/p/abc123"), &mut cx)
            .await
            .expect_err("missing password");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        );
        assert_eq!(harness.recorded().len(), 1);
    }

    #[tokio::test]
    async fn keep_links_me_captcha_forms_map_to_typed_reasons() {
        let recaptcha_page = r#"<html><body><form id="frmprotect" action="/unlock" method="POST">
            <div class="g-recaptcha" data-sitekey="x"></div></form></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::ok().text(recaptcha_page),
        );
        let plugin = keep_links_me_plugin();
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://kprotector.com/p/abc123"), &mut cx)
            .await
            .expect_err("recaptcha gate");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Captcha)
        );

        let qaptcha_page = r#"<html><body><form id="frmprotect" action="/unlock" method="POST">
            <div class="protected-captcha"><div id="QapTcha"></div></div></form></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::ok().text(qaptcha_page),
        );
        let mut cx = harness.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://kprotector.com/p/abc123"), &mut cx)
            .await
            .expect_err("qaptcha gate");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::UnsupportedCaptcha)
        );
    }

    #[tokio::test]
    async fn keep_links_me_offline_and_single_link_flows() {
        let plugin = keep_links_me_plugin();
        let offline = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        offline.expect(
            Method::Get,
            "https://kprotector.com/p/abc123",
            FixtureResponse::new(404).text("gone"),
        );
        let mut cx = offline.context();
        let err = plugin
            .decrypt(CryptedLink::new("https://kprotector.com/p/abc123"), &mut cx)
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let single = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        single.expect(
            Method::Get,
            "https://kprotector.com/d/abc123",
            FixtureResponse::new(302).location("https://target.test/single.pdf"),
        );
        let mut cx = single.context();
        plugin
            .decrypt(CryptedLink::new("https://kprotector.com/d/abc123"), &mut cx)
            .await
            .expect("single link");
        let links = single.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://target.test/single.pdf");
    }

    #[tokio::test]
    async fn keep_links_me_canonicalizes_keeplinks_domain_alias() {
        let page = r#"<html><body><textarea class="link_textarea trurl form-control2">https://target.test/alias.zip</textarea></body></html>"#;
        let harness = CrawlHarness::new(PluginId::decrypter("KeepLinksMe"));
        harness.expect(
            Method::Get,
            "https://www.keeplinks.org/p/abc123",
            FixtureResponse::ok().text(page),
        );
        let plugin = keep_links_me_plugin();
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("http://www.keeplinks.me/p/abc123"),
                &mut cx,
            )
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://target.test/alias.zip");
        assert_eq!(
            harness.recorded()[0].url.as_str(),
            "https://www.keeplinks.org/p/abc123"
        );
    }
}
