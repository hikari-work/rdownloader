//! Domain rules: compiled regex matching and per-candidate counters
//! (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §8).

use std::sync::atomic::{AtomicU32, Ordering};

use rd_core::{DomainRule, RuleId};
use regex::{Regex, RegexBuilder};

/// A rule whose regex failed to compile; skipped while other rules stay active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCompileError {
    pub rule_id: RuleId,
    pub pattern: String,
    pub message: String,
}

/// One compiled enabled domain rule with full-string `DOTALL` matching.
#[derive(Debug, Clone)]
pub struct CompiledDomainRule {
    pub id: RuleId,
    pub position: u32,
    domain: Option<Regex>,
    account: Option<Regex>,
    plugin: Option<Regex>,
    filename: Option<Regex>,
    pub max_simultaneous_downloads: u32,
    pub max_chunks: Option<u32>,
    pub allow_exceed_global_limit: bool,
}

fn compile_full(pattern: &str) -> Result<Regex, regex::Error> {
    let anchored = format!("\\A(?:{pattern})\\z");
    RegexBuilder::new(&anchored)
        .dot_matches_new_line(true)
        .build()
}

fn compile_optional(pattern: Option<&str>) -> Result<Option<Regex>, (String, regex::Error)> {
    match pattern {
        None => Ok(None),
        Some(p) => compile_full(p).map(Some).map_err(|e| (p.to_string(), e)),
    }
}

impl CompiledDomainRule {
    /// Compiles `rule`; `None` patterns are unconstrained. The core `domain_pattern`
    /// empty string is treated as unset (`None`).
    pub fn compile(rule: &DomainRule) -> Result<Self, RuleCompileError> {
        let fail = |pattern: &str, e: regex::Error| RuleCompileError {
            rule_id: rule.id.clone(),
            pattern: pattern.to_string(),
            message: e.to_string(),
        };
        let domain = if rule.domain_pattern.is_empty() {
            None
        } else {
            Some(compile_full(&rule.domain_pattern).map_err(|e| fail(&rule.domain_pattern, e))?)
        };
        let account =
            compile_optional(rule.account_pattern.as_deref()).map_err(|(p, e)| fail(&p, e))?;
        let plugin =
            compile_optional(rule.plugin_pattern.as_deref()).map_err(|(p, e)| fail(&p, e))?;
        let filename =
            compile_optional(rule.filename_pattern.as_deref()).map_err(|(p, e)| fail(&p, e))?;
        Ok(Self {
            id: rule.id.clone(),
            position: rule.position,
            domain,
            account,
            plugin,
            filename,
            max_simultaneous_downloads: rule.max_simultaneous_downloads,
            max_chunks: rule.max_chunks,
            allow_exceed_global_limit: rule.allow_exceed_global_limit,
        })
    }

    /// True when every configured pattern fully matches its input; `None` inputs are `""`.
    pub fn matches(
        &self,
        account: Option<&str>,
        domain: Option<&str>,
        plugin: Option<&str>,
        filename: Option<&str>,
    ) -> bool {
        let checks = [
            (&self.account, account.unwrap_or("")),
            (&self.domain, domain.unwrap_or("")),
            (&self.plugin, plugin.unwrap_or("")),
            (&self.filename, filename.unwrap_or("")),
        ];
        checks
            .iter()
            .all(|(re, input)| re.as_ref().is_none_or(|re| re.is_match(input)))
    }

    /// Rule-level matched state helper: true when the rule has a positive cap and it is reached.
    fn cap_reached(&self, active: u32) -> bool {
        self.max_simultaneous_downloads > 0 && active >= self.max_simultaneous_downloads
    }
}

/// Compiled domain rules plus per-candidate active counters.
#[derive(Debug)]
pub struct DomainRuleSet {
    rules: Vec<CompiledDomainRule>,
    counters: Vec<AtomicU32>,
}

impl DomainRuleSet {
    /// Matching compiled rules of this set, in config order.
    pub fn rules(&self) -> &[CompiledDomainRule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no rule matched the candidate.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Active download counter for matching rule `index`.
    pub fn counter(&self, index: usize) -> u32 {
        self.counters
            .get(index)
            .map(|c| c.load(Ordering::SeqCst))
            .unwrap_or(0)
    }

    /// Increments the counter for rule `index`, returning the new value.
    pub fn increment(&self, index: usize) -> u32 {
        self.counters
            .get(index)
            .map(|c| c.fetch_add(1, Ordering::SeqCst).saturating_add(1))
            .unwrap_or(0)
    }

    /// Decrements the counter for rule `index` (saturating at 0), returning the new value.
    pub fn decrement(&self, index: usize) -> u32 {
        let Some(counter) = self.counters.get(index) else {
            return 0;
        };
        loop {
            let current = counter.load(Ordering::SeqCst);
            if current == 0 {
                return 0;
            }
            if counter
                .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return current - 1;
            }
        }
    }

    /// True when a matched rule with a positive cap has reached its active counter.
    /// `max_simultaneous_downloads == 0` means no override and never blocks.
    pub fn blocked_by_rule_limit(&self) -> bool {
        self.rules
            .iter()
            .enumerate()
            .any(|(i, rule)| rule.cap_reached(self.counter(i)))
    }

    /// True when a matched rule allows exceeding global/per-host limits up to its cap.
    pub fn can_exceed_global(&self) -> bool {
        self.rules.iter().enumerate().any(|(i, rule)| {
            rule.allow_exceed_global_limit
                && rule.max_simultaneous_downloads > 0
                && self.counter(i) < rule.max_simultaneous_downloads
        })
    }

    /// First matching rule with a `max_chunks` policy.
    pub fn first_max_chunks(&self) -> Option<u32> {
        self.rules.iter().find_map(|r| r.max_chunks)
    }
}

/// Compiled domain-rule index rebuilt on config changes.
#[derive(Debug, Clone, Default)]
pub struct DomainRuleController {
    rules: Vec<CompiledDomainRule>,
    errors: Vec<RuleCompileError>,
    max_simultaneous_with_exceed: u32,
}

impl DomainRuleController {
    /// Compiles enabled rules in input order; invalid regexes are skipped and recorded.
    pub fn compile(rules: &[DomainRule]) -> Self {
        let mut compiled = Vec::new();
        let mut errors = Vec::new();
        for rule in rules.iter().filter(|r| r.enabled) {
            match CompiledDomainRule::compile(rule) {
                Ok(c) => compiled.push(c),
                Err(e) => {
                    tracing::warn!(rule_id = ?e.rule_id, pattern = %e.pattern, error = %e.message, "skipping invalid domain rule regex");
                    errors.push(e);
                }
            }
        }
        let max_simultaneous_with_exceed = compiled
            .iter()
            .filter(|r| r.allow_exceed_global_limit)
            .map(|r| r.max_simultaneous_downloads)
            .max()
            .unwrap_or(0);
        Self {
            rules: compiled,
            errors,
            max_simultaneous_with_exceed,
        }
    }

    /// Enabled compiled rules in config order.
    pub fn rules(&self) -> &[CompiledDomainRule] {
        &self.rules
    }

    /// Compile failures skipped at load.
    pub fn errors(&self) -> &[RuleCompileError] {
        &self.errors
    }

    /// Max `max_simultaneous_downloads` over enabled rules allowing global-limit exceed.
    pub fn max_simultaneous_with_exceed(&self) -> u32 {
        self.max_simultaneous_with_exceed
    }

    /// Creates a per-candidate rule set: matching rules in config order with zeroed counters.
    pub fn create_rule_set(
        &self,
        account: Option<&str>,
        download_domain: Option<&str>,
        plugin_domain: Option<&str>,
        filename: Option<&str>,
    ) -> DomainRuleSet {
        let rules: Vec<CompiledDomainRule> = self
            .rules
            .iter()
            .filter(|r| r.matches(account, download_domain, plugin_domain, filename))
            .cloned()
            .collect();
        let counters = (0..rules.len()).map(|_| AtomicU32::new(0)).collect();
        DomainRuleSet { rules, counters }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, domain_pattern: &str) -> DomainRule {
        DomainRule {
            id: RuleId(format!("rule:{id}")),
            domain_pattern: domain_pattern.to_string(),
            account_pattern: None,
            plugin_pattern: None,
            filename_pattern: None,
            enabled: true,
            max_simultaneous_downloads: 0,
            max_chunks: None,
            allow_exceed_global_limit: false,
            position: 0,
        }
    }

    #[test]
    fn full_match_and_dotall() {
        let mut r = rule("1", "a.*b");
        r.enabled = true;
        let c = CompiledDomainRule::compile(&r).unwrap();
        assert!(c.matches(None, Some("a\nb"), None, None));
        assert!(!c.matches(None, Some("xa"), None, None));
        assert!(!c.matches(None, Some("aXb extra"), None, None));
        // None pattern is unconstrained.
        assert!(c.matches(None, Some("a-b"), None, None));
    }

    #[test]
    fn all_patterns_must_match_and_none_inputs_are_empty() {
        let mut r = rule("1", "host\\.test");
        r.account_pattern = Some("alice".into());
        r.plugin_pattern = Some("hoster:.*".into());
        r.filename_pattern = Some(".*\\.zip".into());
        let c = CompiledDomainRule::compile(&r).unwrap();
        assert!(c.matches(
            Some("alice"),
            Some("host.test"),
            Some("hoster:host.test"),
            Some("file.zip")
        ));
        assert!(!c.matches(
            Some("bob"),
            Some("host.test"),
            Some("hoster:host.test"),
            Some("file.zip")
        ));
        assert!(!c.matches(
            Some("alice"),
            Some("other.test"),
            Some("hoster:host.test"),
            Some("file.zip")
        ));
        assert!(!c.matches(
            Some("alice"),
            Some("host.test"),
            Some("hoster:host.test"),
            Some("file.txt")
        ));

        // None inputs are matched as ""; an explicit empty pattern matches only "".
        let mut empty = rule("2", "host\\.test");
        empty.account_pattern = Some(String::new());
        let c = CompiledDomainRule::compile(&empty).unwrap();
        assert!(c.matches(None, Some("host.test"), None, None));
        assert!(!c.matches(Some("alice"), Some("host.test"), None, None));
    }

    #[test]
    fn empty_rule_matches_everything() {
        let c = CompiledDomainRule::compile(&rule("empty", "")).unwrap();
        assert!(c.matches(
            Some("anyone"),
            Some("anything.test"),
            Some("hoster:x"),
            Some("f.bin")
        ));
    }

    #[test]
    fn invalid_regex_is_skipped_other_rules_active() {
        let mut good = rule("good", "host\\.test");
        good.enabled = true;
        let mut bad = rule("bad", "(");
        bad.enabled = true;
        let mut disabled = rule("disabled", "[bad");
        disabled.enabled = false;
        let controller = DomainRuleController::compile(&[bad, good, disabled]);
        assert_eq!(controller.rules().len(), 1);
        assert_eq!(controller.rules()[0].id, RuleId("rule:good".into()));
        assert_eq!(controller.errors().len(), 1);
        let set = controller.create_rule_set(None, Some("host.test"), None, None);
        assert_eq!(set.len(), 1);
        assert!(controller
            .create_rule_set(None, Some("other.test"), None, None)
            .is_empty());
    }

    #[test]
    fn counters_and_limits() {
        let mut limited = rule("limited", "host\\.test");
        limited.max_simultaneous_downloads = 2;
        limited.max_chunks = Some(4);
        let mut unlimited_cap = rule("ncap", "host\\.test");
        unlimited_cap.max_simultaneous_downloads = 0; // no override
        let mut exceed = rule("exceed", "host\\.test");
        exceed.max_simultaneous_downloads = 5;
        exceed.allow_exceed_global_limit = true;
        let controller = DomainRuleController::compile(&[limited, unlimited_cap, exceed]);
        assert_eq!(controller.max_simultaneous_with_exceed(), 5);

        let set = controller.create_rule_set(
            Some("u"),
            Some("host.test"),
            Some("hoster:host.test"),
            Some("f"),
        );
        assert_eq!(set.len(), 3);
        assert_eq!(set.counter(0), 0);
        assert!(!set.blocked_by_rule_limit());
        assert_eq!(set.first_max_chunks(), Some(4));
        assert!(set.can_exceed_global());

        assert_eq!(set.increment(0), 1);
        assert!(!set.blocked_by_rule_limit());
        assert_eq!(set.increment(0), 2);
        assert!(set.blocked_by_rule_limit());
        assert_eq!(set.increment(0), 3);
        assert_eq!(set.decrement(0), 2);
        assert_eq!(set.decrement(0), 1);
        assert_eq!(set.decrement(0), 0);
        assert_eq!(set.decrement(0), 0);

        // Rule with cap 0 never blocks regardless of counter.
        for _ in 0..10 {
            set.increment(1);
        }
        assert!(!set.blocked_by_rule_limit());

        // Exceed rule allows up to its cap only.
        for _ in 0..4 {
            set.increment(2);
        }
        assert!(set.can_exceed_global());
        set.increment(2);
        assert!(!set.can_exceed_global());
    }

    #[test]
    fn max_chunks_first_matching_rule_wins() {
        let mut first = rule("first", "host\\.test");
        first.max_chunks = None;
        let mut second = rule("second", "host\\.test");
        second.max_chunks = Some(0);
        let mut third = rule("third", "host\\.test");
        third.max_chunks = Some(8);
        let controller = DomainRuleController::compile(&[first, second, third]);
        let set = controller.create_rule_set(None, Some("host.test"), None, None);
        assert_eq!(set.first_max_chunks(), Some(0));
    }
}
