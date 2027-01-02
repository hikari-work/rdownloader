//! `LinkCrawlerRule` evaluation: REWRITE, DIRECTHTTP, DEEPDECRYPT, FOLLOWREDIRECT, SUBMITFORM.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rd_http::{BrowserProfile, HttpClient, RequestSpec};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::dsl::{read_body_capped, DslLimits, MAX_RESPONSE_BYTES};
use crate::error::DeclError;
use crate::html::{extract_html_links, parse_html_form_matching, ExtractedLink, ParsedForm};

/// Maximum redirect hops followed manually by `FOLLOWREDIRECT`.
pub const MAX_REDIRECT_HOPS: usize = 20;

fn default_true() -> bool {
    true
}

fn default_max_depth() -> i32 {
    -1
}

/// Dynamic crawler rule type (legacy `LinkCrawlerRule.RULE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleType {
    /// Replace the URL using regex captures; no network.
    #[serde(rename = "REWRITE")]
    Rewrite,
    /// Parse and submit an HTML form; response body is scanned for links.
    #[serde(rename = "SUBMITFORM")]
    SubmitForm,
    /// Treat the URL as a direct download.
    #[serde(rename = "DIRECTHTTP")]
    DirectHttp,
    /// Fetch the page and extract links from the HTML.
    #[serde(rename = "DEEPDECRYPT")]
    DeepDecrypt,
    /// Follow HTTP redirects manually and return the final URL.
    #[serde(rename = "FOLLOWREDIRECT")]
    FollowRedirect,
}

impl RuleType {
    /// Upper-case wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rewrite => "REWRITE",
            Self::SubmitForm => "SUBMITFORM",
            Self::DirectHttp => "DIRECTHTTP",
            Self::DeepDecrypt => "DEEPDECRYPT",
            Self::FollowRedirect => "FOLLOWREDIRECT",
        }
    }

    /// Terminal rules claim a URL and stop further rule evaluation.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Rewrite | Self::DirectHttp)
    }

    /// Recursive rules fetch or follow a URL and increment decrypt depth.
    pub fn is_recursive(self) -> bool {
        matches!(
            self,
            Self::SubmitForm | Self::DeepDecrypt | Self::FollowRedirect
        )
    }
}

/// One persisted `crawler_rules` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkCrawlerRule {
    /// Stable rule id.
    #[serde(default)]
    pub id: i64,
    pub rule_type: RuleType,
    /// Optional display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Regex matched against the full candidate URL.
    pub pattern: String,
    /// Regex whose first capture fills the package name.
    #[serde(default)]
    pub package_name_pattern: Option<String>,
    /// Regex whose first capture fills the archive/crawl password.
    #[serde(default)]
    pub password_pattern: Option<String>,
    /// Regex selecting the HTML form for `SUBMITFORM`.
    #[serde(default)]
    pub form_pattern: Option<String>,
    /// Replacement URL template for `REWRITE` (`$1` capture refs allowed).
    #[serde(default)]
    pub rewrite_replace_with: Option<String>,
    /// Property name -> regex; first capture fills the link property.
    #[serde(default)]
    pub property_patterns: BTreeMap<String, String>,
    /// Extra headers applied to requests made while processing this rule.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Extra cookies sent with requests made while processing this rule.
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// Maximum recursive applications: `-1` unlimited, `0` no recursion.
    #[serde(default = "default_max_depth")]
    pub max_decrypt_depth: i32,
    /// Disabled rules are skipped during evaluation.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Record rule diagnostics.
    #[serde(default)]
    pub logging: bool,
    /// Persist cookies learned while processing the rule.
    #[serde(default)]
    pub update_cookies: bool,
}

impl LinkCrawlerRule {
    /// Build an enabled rule with default depth and no extra patterns.
    #[must_use]
    pub fn new(id: i64, rule_type: RuleType, pattern: impl Into<String>) -> Self {
        Self {
            id,
            rule_type,
            name: None,
            pattern: pattern.into(),
            package_name_pattern: None,
            password_pattern: None,
            form_pattern: None,
            rewrite_replace_with: None,
            property_patterns: BTreeMap::new(),
            headers: BTreeMap::new(),
            cookies: BTreeMap::new(),
            max_decrypt_depth: default_max_depth(),
            enabled: true,
            logging: false,
            update_cookies: false,
        }
    }
}

/// A rule that matched a candidate URL at evaluation depth `depth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Index in the configured rule list.
    pub rule_index: usize,
    pub rule_id: i64,
    pub rule_type: RuleType,
    /// Evaluated URL.
    pub url: String,
    /// Regex captures; index 0 is the whole match, unmatched groups are empty strings.
    pub captures: Vec<String>,
    /// Package name extracted by `package_name_pattern`.
    pub package_name: Option<String>,
    /// Password extracted by `password_pattern`.
    pub password: Option<String>,
    /// Rule depth limit copied from the rule.
    pub max_decrypt_depth: i32,
    /// Depth this match was evaluated at.
    pub depth: i32,
}

impl RuleMatch {
    /// True for terminal rules that claim the URL.
    pub fn is_terminal(&self) -> bool {
        self.rule_type.is_terminal()
    }

    /// Depth for recursive rules applied to results of this match.
    pub fn next_depth(&self) -> i32 {
        self.depth + 1
    }
}

/// Result of applying a `REWRITE` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteOutcome {
    /// Replacement URL.
    pub url: String,
    /// Capture-filled package name.
    pub package_name: Option<String>,
    /// Capture-filled password.
    pub password: Option<String>,
    /// Capture-filled properties.
    pub properties: BTreeMap<String, String>,
}

/// Result of manually following redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectOutcome {
    /// Final URL after redirects.
    pub final_url: Url,
    /// Final HTTP status.
    pub status: u16,
    /// Redirect hops followed.
    pub hops: usize,
}

/// Result of `DEEPDECRYPT` page fetch and link extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptOutcome {
    /// Final response URL.
    pub final_url: Url,
    /// Response status.
    pub status: u16,
    /// Links extracted from the response HTML.
    pub links: Vec<ExtractedLink>,
}

/// Result of `SUBMITFORM`: parsed form, submitted response and extracted links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitFormOutcome {
    /// Parsed and submitted form.
    pub form: ParsedForm,
    /// Final response URL after submission.
    pub final_url: Url,
    /// Response status.
    pub status: u16,
    /// Links extracted from the response HTML.
    pub links: Vec<ExtractedLink>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule: LinkCrawlerRule,
    pattern: Option<Regex>,
    package_name: Option<Regex>,
    password: Option<Regex>,
}

fn compile_optional(pattern: &Option<String>) -> Option<Regex> {
    pattern
        .as_deref()
        .and_then(|pattern| match Regex::new(pattern) {
            Ok(regex) => Some(regex),
            Err(err) => {
                tracing::warn!(pattern, %err, "invalid optional regex pattern ignored");
                None
            }
        })
}

fn depth_allows(max_decrypt_depth: i32, depth: i32) -> bool {
    max_decrypt_depth < 0 || depth <= max_decrypt_depth
}

fn capture_value(regex: &Regex, text: &str) -> Option<String> {
    let caps = regex.captures(text)?;
    if let Some(group) = caps.get(1) {
        return Some(group.as_str().to_string());
    }
    caps.get(0).map(|m| m.as_str().to_string())
}

fn encode_form_pairs(pairs: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish()
}

fn apply_rule_request(rule: &LinkCrawlerRule, spec: RequestSpec) -> RequestSpec {
    let mut spec = spec;
    if !rule.cookies.is_empty() {
        let cookie = rule
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        spec = spec.header("Cookie", cookie);
    }
    for (name, value) in &rule.headers {
        spec = spec.header(name.clone(), value.clone());
    }
    spec
}

fn http_error(err: rd_http::HttpError) -> DeclError {
    DeclError::Http(err.to_string())
}

/// Evaluates crawler rules in configured order.
#[derive(Debug, Clone)]
pub struct CrawlRuleEngine {
    rules: Vec<CompiledRule>,
}

impl CrawlRuleEngine {
    /// Compile rules; rules with invalid regexes are kept but never match.
    #[must_use]
    pub fn new(rules: Vec<LinkCrawlerRule>) -> Self {
        let rules = rules
            .into_iter()
            .map(|rule| {
                let pattern = match Regex::new(&rule.pattern) {
                    Ok(regex) => Some(regex),
                    Err(err) => {
                        tracing::warn!(
                            rule_id = rule.id,
                            pattern = %rule.pattern,
                            %err,
                            "invalid rule pattern ignored"
                        );
                        None
                    }
                };
                let package_name = compile_optional(&rule.package_name_pattern);
                let password = compile_optional(&rule.password_pattern);
                CompiledRule {
                    rule,
                    pattern,
                    package_name,
                    password,
                }
            })
            .collect();
        Self { rules }
    }

    /// Evaluate enabled rules against `url` at depth 0.
    ///
    /// Matches are returned in configured order. Evaluation stops after the first matching
    /// terminal rule (`REWRITE`/`DIRECTHTTP`). Recursive rules whose `max_decrypt_depth` is
    /// exceeded at `depth` are skipped.
    pub fn evaluate(&self, url: &Url) -> Vec<RuleMatch> {
        self.evaluate_at_depth(url, 0)
    }

    /// Evaluate with an explicit recursion depth (number of prior matches of the same rule).
    pub fn evaluate_at_depth(&self, url: &Url, depth: i32) -> Vec<RuleMatch> {
        let url_str = url.as_str();
        let mut matches = Vec::new();
        for (rule_index, compiled) in self.rules.iter().enumerate() {
            let rule = &compiled.rule;
            if !rule.enabled {
                continue;
            }
            let Some(pattern) = &compiled.pattern else {
                continue;
            };
            if rule.rule_type.is_recursive() && !depth_allows(rule.max_decrypt_depth, depth) {
                continue;
            }
            let Some(caps) = pattern.captures(url_str) else {
                continue;
            };
            let captures = (0..caps.len())
                .map(|i| {
                    caps.get(i)
                        .map_or_else(String::new, |m| m.as_str().to_string())
                })
                .collect();
            let package_name = compiled
                .package_name
                .as_ref()
                .and_then(|regex| capture_value(regex, url_str));
            let password = compiled
                .password
                .as_ref()
                .and_then(|regex| capture_value(regex, url_str));
            matches.push(RuleMatch {
                rule_index,
                rule_id: rule.id,
                rule_type: rule.rule_type,
                url: url_str.to_string(),
                captures,
                package_name,
                password,
                max_decrypt_depth: rule.max_decrypt_depth,
                depth,
            });
            if rule.rule_type.is_terminal() {
                break;
            }
        }
        matches
    }

    /// Apply a `REWRITE` rule to `url`.
    ///
    /// Returns `Ok(None)` when the rule is not a `REWRITE` rule or its pattern does not match.
    pub fn apply_rewrite(
        &self,
        rule: &LinkCrawlerRule,
        url: &Url,
    ) -> Result<Option<RewriteOutcome>, DeclError> {
        if rule.rule_type != RuleType::Rewrite {
            return Ok(None);
        }
        let pattern = Regex::new(&rule.pattern)
            .map_err(|e| DeclError::InvalidRegex(format!("{}: {e}", rule.pattern)))?;
        let url_str = url.as_str();
        if !pattern.is_match(url_str) {
            return Ok(None);
        }
        let template = rule.rewrite_replace_with.as_deref().ok_or_else(|| {
            DeclError::InvalidRule(format!(
                "REWRITE rule {} has no rewrite_replace_with",
                rule.id
            ))
        })?;
        let replaced = pattern.replace(url_str, template).into_owned();
        let package_name = rule
            .package_name_pattern
            .as_deref()
            .map(compile_rule_regex)
            .transpose()?
            .and_then(|regex| capture_value(&regex, url_str));
        let password = rule
            .password_pattern
            .as_deref()
            .map(compile_rule_regex)
            .transpose()?
            .and_then(|regex| capture_value(&regex, url_str));
        let mut properties = BTreeMap::new();
        for (name, raw) in &rule.property_patterns {
            let regex = compile_rule_regex(raw)?;
            if let Some(value) = capture_value(&regex, url_str) {
                properties.insert(name.clone(), value);
            }
        }
        Ok(Some(RewriteOutcome {
            url: replaced,
            package_name,
            password,
            properties,
        }))
    }

    /// Follow HTTP redirects manually and return the final URL.
    pub async fn follow_redirect(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule: &LinkCrawlerRule,
        url: &Url,
    ) -> Result<RedirectOutcome, DeclError> {
        let timeout = Duration::from_millis(DslLimits::default().clamp_timeout_ms(None));
        let mut current = url.clone();
        let mut visited = BTreeSet::new();
        visited.insert(current.to_string());
        let mut hops = 0usize;
        loop {
            let spec = apply_rule_request(
                rule,
                RequestSpec::get(current.clone())
                    .follow_redirects(false)
                    .timeout(timeout),
            );
            let resp = http.request(profile, spec).await.map_err(http_error)?;
            let status = resp.status;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = resp.header("location").map(str::to_string) {
                    let next = current
                        .join(location.trim())
                        .map_err(|e| DeclError::Url(e.to_string()))?;
                    hops += 1;
                    if hops > MAX_REDIRECT_HOPS {
                        return Err(DeclError::TooManyRedirects(MAX_REDIRECT_HOPS));
                    }
                    if !visited.insert(next.to_string()) {
                        return Err(DeclError::RedirectLoop(next.to_string()));
                    }
                    current = next;
                    continue;
                }
            }
            return Ok(RedirectOutcome {
                final_url: resp.url,
                status,
                hops,
            });
        }
    }

    /// Fetch `url`, extract HTML links and classify m3u8/mpd targets.
    pub async fn deep_decrypt(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule: &LinkCrawlerRule,
        url: &Url,
    ) -> Result<DecryptOutcome, DeclError> {
        let timeout = Duration::from_millis(DslLimits::default().clamp_timeout_ms(None));
        let spec = apply_rule_request(rule, RequestSpec::get(url.clone()).timeout(timeout));
        let resp = http.request(profile, spec).await.map_err(http_error)?;
        let status = resp.status;
        let final_url = resp.url.clone();
        let body = read_body_capped(resp.body, MAX_RESPONSE_BYTES).await?;
        let html = String::from_utf8_lossy(&body);
        let links = extract_html_links(&html, &final_url);
        Ok(DecryptOutcome {
            final_url,
            status,
            links,
        })
    }

    /// Fetch `url`, parse the selected form, submit it and extract links from the response.
    pub async fn submit_form(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule: &LinkCrawlerRule,
        url: &Url,
    ) -> Result<SubmitFormOutcome, DeclError> {
        let timeout = Duration::from_millis(DslLimits::default().clamp_timeout_ms(None));
        let get_spec = apply_rule_request(rule, RequestSpec::get(url.clone()).timeout(timeout));
        let resp = http.request(profile, get_spec).await.map_err(http_error)?;
        let page_url = resp.url.clone();
        let body = read_body_capped(resp.body, MAX_RESPONSE_BYTES).await?;
        let html = String::from_utf8_lossy(&body);
        let selector = rule
            .form_pattern
            .as_deref()
            .map(compile_rule_regex)
            .transpose()?;
        let form = parse_html_form_matching(&html, selector.as_ref()).ok_or_else(|| {
            DeclError::FormNotFound(
                rule.form_pattern
                    .clone()
                    .unwrap_or_else(|| page_url.to_string()),
            )
        })?;
        let action_url = if form.action.trim().is_empty() {
            page_url.clone()
        } else {
            page_url
                .join(form.action.trim())
                .map_err(|e| DeclError::Url(e.to_string()))?
        };
        let method_name = form.method.to_ascii_uppercase();
        let spec = if method_name == "GET" {
            let query = encode_form_pairs(&form.inputs);
            let mut target = action_url;
            if !query.is_empty() {
                let combined = match target.query() {
                    Some(existing) if !existing.is_empty() => format!("{existing}&{query}"),
                    _ => query,
                };
                target.set_query(Some(&combined));
            }
            RequestSpec::get(target)
        } else {
            let body = encode_form_pairs(&form.inputs);
            RequestSpec::new(method_name, action_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body)
        };
        let spec = apply_rule_request(rule, spec.timeout(timeout));
        let resp = http.request(profile, spec).await.map_err(http_error)?;
        let status = resp.status;
        let final_url = resp.url.clone();
        let body = read_body_capped(resp.body, MAX_RESPONSE_BYTES).await?;
        let html = String::from_utf8_lossy(&body);
        let links = extract_html_links(&html, &final_url);
        Ok(SubmitFormOutcome {
            form,
            final_url,
            status,
            links,
        })
    }
}

fn compile_rule_regex(pattern: &str) -> Result<Regex, DeclError> {
    Regex::new(pattern).map_err(|e| DeclError::InvalidRegex(format!("{pattern}: {e}")))
}
