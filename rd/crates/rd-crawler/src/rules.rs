//! Link crawler rule evaluation seam and conversion from persisted core rules.

use std::collections::BTreeMap;

use async_trait::async_trait;
use rd_http::{BrowserProfile, HttpClient};
use rd_plugin_decl::{
    CrawlRuleEngine, DeclError, DecryptOutcome, LinkCrawlerRule, RedirectOutcome, RewriteOutcome,
    RuleMatch, RuleType, SubmitFormOutcome,
};
use url::Url;

/// Rule evaluator seam used by the crawler pipeline.
///
/// The default implementation delegates to `rd_plugin_decl::CrawlRuleEngine`; tests and future
/// alternative rule backends can inject their own implementation through
/// [`crate::LinkGrabberDeps::rule_evaluator`].
#[async_trait]
pub trait RuleEvaluator: Send + Sync {
    /// Evaluate enabled rules at recursion depth `depth`.
    fn evaluate_at_depth(&self, url: &Url, depth: i32) -> Vec<RuleMatch>;

    /// Apply the `REWRITE` rule at `rule_index` to `url`.
    fn apply_rewrite(&self, rule_index: usize, url: &Url) -> Option<RewriteOutcome>;

    /// Configured rule at `rule_index`.
    fn rule_at(&self, rule_index: usize) -> Option<LinkCrawlerRule>;

    /// Follow redirects manually for `FOLLOWREDIRECT`.
    async fn follow_redirect(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<RedirectOutcome, DeclError>;

    /// Fetch and extract links for `DEEPDECRYPT`.
    async fn deep_decrypt(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<DecryptOutcome, DeclError>;

    /// Submit a form for `SUBMITFORM`.
    async fn submit_form(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<SubmitFormOutcome, DeclError>;
}

/// Default evaluator backed by `rd_plugin_decl::CrawlRuleEngine`.
#[derive(Debug, Clone)]
pub struct DeclRuleEvaluator {
    rules: Vec<LinkCrawlerRule>,
    engine: CrawlRuleEngine,
}

impl Default for DeclRuleEvaluator {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl DeclRuleEvaluator {
    /// Compile rules for evaluation.
    pub fn new(rules: Vec<LinkCrawlerRule>) -> Self {
        let engine = CrawlRuleEngine::new(rules.clone());
        Self { rules, engine }
    }

    /// Configured rules in evaluation order.
    pub fn rules(&self) -> &[LinkCrawlerRule] {
        &self.rules
    }
}

#[async_trait]
impl RuleEvaluator for DeclRuleEvaluator {
    fn evaluate_at_depth(&self, url: &Url, depth: i32) -> Vec<RuleMatch> {
        self.engine.evaluate_at_depth(url, depth)
    }

    fn apply_rewrite(&self, rule_index: usize, url: &Url) -> Option<RewriteOutcome> {
        let rule = self.rules.get(rule_index)?;
        self.engine.apply_rewrite(rule, url).ok().flatten()
    }

    fn rule_at(&self, rule_index: usize) -> Option<LinkCrawlerRule> {
        self.rules.get(rule_index).cloned()
    }

    async fn follow_redirect(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<RedirectOutcome, DeclError> {
        let rule = self.rules.get(rule_index).ok_or_else(|| {
            DeclError::InvalidRule(format!("rule index {rule_index} out of range"))
        })?;
        self.engine.follow_redirect(http, profile, rule, url).await
    }

    async fn deep_decrypt(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<DecryptOutcome, DeclError> {
        let rule = self.rules.get(rule_index).ok_or_else(|| {
            DeclError::InvalidRule(format!("rule index {rule_index} out of range"))
        })?;
        self.engine.deep_decrypt(http, profile, rule, url).await
    }

    async fn submit_form(
        &self,
        http: &dyn HttpClient,
        profile: &mut BrowserProfile,
        rule_index: usize,
        url: &Url,
    ) -> Result<SubmitFormOutcome, DeclError> {
        let rule = self.rules.get(rule_index).ok_or_else(|| {
            DeclError::InvalidRule(format!("rule index {rule_index} out of range"))
        })?;
        self.engine.submit_form(http, profile, rule, url).await
    }
}

fn parse_rule_type(raw: &str, submit_form: bool) -> Option<RuleType> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "REWRITE" => Some(RuleType::Rewrite),
        "DIRECTHTTP" => Some(RuleType::DirectHttp),
        "DEEPDECRYPT" => Some(RuleType::DeepDecrypt),
        "FOLLOWREDIRECT" => Some(RuleType::FollowRedirect),
        "SUBMITFORM" => Some(RuleType::SubmitForm),
        "" if submit_form => Some(RuleType::SubmitForm),
        _ => None,
    }
}

fn parse_rule_id(id: &rd_core::RuleId) -> i64 {
    id.0.trim().parse::<i64>().ok().unwrap_or_else(|| {
        let mut hash: i64 = 0;
        for byte in id.0.as_bytes() {
            hash = hash.wrapping_mul(31).wrapping_add(i64::from(*byte));
        }
        hash
    })
}

/// Convert a persisted `rd_core::LinkCrawlerRule` into the declarative engine rule type.
///
/// For `REWRITE` rules the core type has no separate replacement field, so the pattern may use
/// `regex=>replacement` syntax; the left side is the regex and the right side is the template
/// (`$1` captures allowed).
pub fn rule_from_core(core_rule: &rd_core::LinkCrawlerRule) -> Option<LinkCrawlerRule> {
    let rule_type = parse_rule_type(&core_rule.rule_type, core_rule.submit_form)?;
    let (pattern, rewrite_replace_with) = if rule_type == RuleType::Rewrite {
        match core_rule.pattern.split_once("=>") {
            Some((regex, replacement)) => (
                regex.trim().to_string(),
                Some(replacement.trim().to_string()),
            ),
            None => (core_rule.pattern.clone(), None),
        }
    } else {
        (core_rule.pattern.clone(), None)
    };
    let cookies = core_rule
        .cookies
        .iter()
        .filter_map(|entry| {
            entry
                .split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect::<BTreeMap<_, _>>();
    Some(LinkCrawlerRule {
        id: parse_rule_id(&core_rule.id),
        rule_type,
        name: Some(core_rule.name.clone()).filter(|name| !name.is_empty()),
        pattern,
        package_name_pattern: core_rule.package_name_pattern.clone(),
        password_pattern: core_rule.password_pattern.clone(),
        form_pattern: core_rule.form_pattern.clone(),
        rewrite_replace_with,
        property_patterns: core_rule.property_patterns.clone(),
        headers: core_rule.headers.clone(),
        cookies,
        max_decrypt_depth: core_rule.max_decrypt_depth,
        enabled: core_rule.enabled,
        logging: core_rule.logging,
        update_cookies: core_rule.update_cookies,
    })
}
