//! Link filter rule compilation, accept/deny hooks, built-in views and quick filters (docs 13 §3).

use std::collections::BTreeMap;

use rd_core::{CrawledLink, FilterDecision, LinkFilterHook, RuleId};

use crate::packagizer::condition::{
    compile_conditions, effective_host, evaluate_conditions, CompiledConditions,
};
use crate::packagizer::engine::BrokenRule;
pub use crate::packagizer::rule::{
    BooleanMatchType, BooleanStatusFilter, FilterMatchType, LinkFilterRule, OnlineStatus,
    OnlineStatusFilter, PluginStatus, PluginStatusFilter, RuleCondition,
};
use crate::packagizer::tags::file_extension;
use crate::props;

/// Stable IDs of the built-in link filter views.
pub const BUILTIN_FILTER_IDS: [&str; 4] = [
    "OfflineView",
    "DirectHTTPView",
    "DupesView",
    "LinkgrabberDupesView",
];

const OFFLINE_VIEW: &str = "OfflineView";
const DIRECT_HTTP_VIEW: &str = "DirectHTTPView";
const DUPES_VIEW: &str = "DupesView";
const LINKGRABBER_DUPES_VIEW: &str = "LinkgrabberDupesView";

/// Quick-filter counts over a set of crawled links (extensions, hosters, exceptions).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuickFilterCounts {
    pub total: usize,
    pub by_extension: BTreeMap<String, usize>,
    pub by_hoster: BTreeMap<String, usize>,
    /// Match count per accept (exception/view) rule, keyed by rule name.
    pub exceptions: BTreeMap<String, usize>,
    /// Links currently hidden by deny rules.
    pub filtered_stuff: usize,
}

/// Immutable compiled link filter snapshot implementing [`LinkFilterHook`].
pub struct LinkFilterEngine {
    enabled: bool,
    rules: Vec<LinkFilterRule>,
    compiled: Vec<Option<CompiledConditions>>,
    broken: Vec<BrokenRule>,
}

impl LinkFilterEngine {
    /// Compiles rules in array order, seeding missing built-in views first.
    #[must_use]
    pub fn new(mut rules: Vec<LinkFilterRule>) -> Self {
        seed_filter_defaults(&mut rules);
        Self::from_raw(rules)
    }

    /// Compiles exactly the given rules without seeding built-in views.
    #[must_use]
    pub fn from_raw(rules: Vec<LinkFilterRule>) -> Self {
        let mut out_rules = Vec::with_capacity(rules.len());
        let mut compiled = Vec::with_capacity(rules.len());
        let mut broken = Vec::new();
        for mut rule in rules {
            if !rule.enabled {
                out_rules.push(rule);
                compiled.push(None);
                continue;
            }
            match compile_conditions(&rule.conditions) {
                Ok(cond) => {
                    rule.broken = false;
                    out_rules.push(rule);
                    compiled.push(Some(cond));
                }
                Err(err) => {
                    rule.enabled = false;
                    rule.broken = true;
                    broken.push(BrokenRule {
                        rule_id: rule.id.clone(),
                        rule_name: rule.label().to_owned(),
                        error: err.message.clone(),
                    });
                    tracing::warn!(
                        rule = %rule.id.0,
                        name = %rule.name,
                        error = %err.message,
                        "link filter rule disabled after compile failure"
                    );
                    out_rules.push(rule);
                    compiled.push(None);
                }
            }
        }
        Self {
            enabled: true,
            rules: out_rules,
            compiled,
            broken,
        }
    }

    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Rules with broken/disabled flags applied.
    #[must_use]
    pub fn rules(&self) -> &[LinkFilterRule] {
        &self.rules
    }

    /// Rules that failed compilation (and were disabled).
    #[must_use]
    pub fn broken_rules(&self) -> &[BrokenRule] {
        &self.broken
    }

    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&LinkFilterRule> {
        self.rules.iter().find(|r| r.id.0 == id)
    }

    /// Pre-linkcheck drop decision (URL/name data only).
    pub fn drop_by_url(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.decide_drop(link, false)
    }

    /// Post-linkcheck drop decision (full file properties).
    pub fn drop_by_file(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.decide_drop(link, true)
    }

    fn decide_drop(&self, link: &CrawledLink, after_online_check: bool) -> Option<FilterDecision> {
        if !self.enabled {
            return None;
        }
        let has_override = has_matching_filter(link);
        if !after_online_check {
            if has_override {
                return None;
            }
        } else if has_override
            && props::bool_prop(link, props::MATCHING_FILTER_ACCEPT) != Some(true)
        {
            // A previously set deny-rule marker means the user allowed the link.
            return None;
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled || rule.negated {
                continue;
            }
            let Some(cond) = self.compiled.get(idx).and_then(|c| c.as_ref()) else {
                continue;
            };
            if evaluate_conditions(cond, link, None, after_online_check).matched {
                if rule.accept {
                    return None;
                }
                return Some(FilterDecision {
                    rule_id: rule.id.clone(),
                    rule_name: rule.label().to_owned(),
                });
            }
        }
        None
    }

    /// Evaluates whether a link is visible in a view rule (applies `negated` inversion).
    #[must_use]
    pub fn view_matches(&self, rule_id: &str, link: &CrawledLink) -> bool {
        let Some(idx) = self.rules.iter().position(|r| r.id.0 == rule_id) else {
            return false;
        };
        let Some(rule) = self.rules.get(idx) else {
            return false;
        };
        if !rule.enabled {
            return false;
        }
        let Some(cond) = self.compiled.get(idx).and_then(|c| c.as_ref()) else {
            return false;
        };
        let matched = evaluate_conditions(cond, link, None, true).matched;
        if rule.negated {
            !matched
        } else {
            matched
        }
    }

    /// Quick-filter counts over `links` (extensions, hosters, exceptions, filtered count).
    #[must_use]
    pub fn quick_filter_counts(&self, links: &[CrawledLink]) -> QuickFilterCounts {
        let mut counts = QuickFilterCounts {
            total: links.len(),
            ..QuickFilterCounts::default()
        };
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.enabled && rule.accept && !rule.negated && self.compiled[idx].is_some() {
                counts
                    .exceptions
                    .entry(rule.label().to_owned())
                    .or_insert(0);
            }
        }
        for link in links {
            let ext = file_extension(&link.name).to_ascii_lowercase();
            let ext_key = if ext.is_empty() {
                "others".to_owned()
            } else {
                ext
            };
            *counts.by_extension.entry(ext_key).or_insert(0) += 1;
            let host = effective_host(link);
            let host_key = if host.is_empty() {
                "unknown".to_owned()
            } else {
                host
            };
            *counts.by_hoster.entry(host_key).or_insert(0) += 1;
            for (idx, rule) in self.rules.iter().enumerate() {
                if !(rule.enabled && rule.accept && !rule.negated) {
                    continue;
                }
                let Some(cond) = self.compiled.get(idx).and_then(|c| c.as_ref()) else {
                    continue;
                };
                if evaluate_conditions(cond, link, None, true).matched {
                    *counts
                        .exceptions
                        .entry(rule.label().to_owned())
                        .or_insert(0) += 1;
                }
            }
            if self.drop_by_url(link).is_some() || self.drop_by_file(link).is_some() {
                counts.filtered_stuff += 1;
            }
        }
        counts
    }

    /// Number of links hidden by deny rules (`filteredStuff`).
    #[must_use]
    pub fn filtered_stuff_count(&self, links: &[CrawledLink]) -> usize {
        self.quick_filter_counts(links).filtered_stuff
    }
}

impl LinkFilterHook for LinkFilterEngine {
    fn drop_by_url(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.decide_drop(link, false)
    }

    fn drop_by_file(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.decide_drop(link, true)
    }
}

fn has_matching_filter(link: &CrawledLink) -> bool {
    match link.properties.get(props::MATCHING_FILTER) {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(false)) => false,
        Some(serde_json::Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

// Built-in views (docs 13 §3.2).

/// Canonical built-in filter views in legacy append order.
#[must_use]
pub fn default_filter_rules() -> Vec<LinkFilterRule> {
    vec![
        offline_view(),
        direct_http_view(),
        dupes_view(),
        linkgrabber_dupes_view(),
    ]
}

fn offline_view() -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(OFFLINE_VIEW.to_owned()),
        name: "Offline".to_owned(),
        enabled: true,
        static_rule: true,
        accept: true,
        conditions: RuleCondition {
            online_status: OnlineStatusFilter {
                enabled: true,
                match_type: FilterMatchType::Is,
                online_status: Some(OnlineStatus::Offline),
            },
            ..RuleCondition::default()
        },
        ..LinkFilterRule::default()
    }
}

fn direct_http_view() -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(DIRECT_HTTP_VIEW.to_owned()),
        name: "Direct HTTP".to_owned(),
        // Legacy DirectHTTPView ships disabled; it is an opt-in view tab.
        enabled: false,
        static_rule: true,
        accept: true,
        conditions: RuleCondition {
            plugin_status: PluginStatusFilter {
                enabled: true,
                match_type: FilterMatchType::IsNot,
                plugin_status: Some(PluginStatus::NoDirectHttp),
            },
            ..RuleCondition::default()
        },
        ..LinkFilterRule::default()
    }
}

fn dupes_view() -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(DUPES_VIEW.to_owned()),
        name: "Dupes".to_owned(),
        enabled: true,
        static_rule: true,
        accept: true,
        conditions: RuleCondition {
            dl_dupe: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsTrue,
            },
            ..RuleCondition::default()
        },
        ..LinkFilterRule::default()
    }
}

fn linkgrabber_dupes_view() -> LinkFilterRule {
    LinkFilterRule {
        id: RuleId(LINKGRABBER_DUPES_VIEW.to_owned()),
        name: "Linkgrabber dupes".to_owned(),
        enabled: true,
        static_rule: true,
        accept: true,
        conditions: RuleCondition {
            lg_dupe: BooleanStatusFilter {
                enabled: true,
                match_type: BooleanMatchType::IsTrue,
            },
            ..RuleCondition::default()
        },
        ..LinkFilterRule::default()
    }
}

/// Re-adds missing built-in views by stable ID; returns true when the list changed.
pub fn seed_filter_defaults(rules: &mut Vec<LinkFilterRule>) -> bool {
    let canonical = default_filter_rules();
    let mut changed = false;
    let mut seen = std::collections::BTreeSet::new();
    let mut seeded = Vec::with_capacity(rules.len() + canonical.len());
    let mut present = std::collections::BTreeSet::new();
    for rule in rules.drain(..) {
        if !seen.insert(dedupe_key(&rule)) {
            changed = true;
            continue;
        }
        if let Some(template) = canonical.iter().find(|d| d.id == rule.id) {
            let mut fresh = template.clone();
            fresh.enabled = rule.enabled;
            present.insert(fresh.id.clone());
            if fresh != rule {
                changed = true;
            }
            seeded.push(fresh);
        } else {
            seeded.push(rule);
        }
    }
    for template in &canonical {
        if !present.contains(&template.id) {
            changed = true;
            seeded.push(template.clone());
        }
    }
    *rules = seeded;
    changed
}

fn dedupe_key(rule: &LinkFilterRule) -> String {
    let mut value = match serde_json::to_value(rule) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(
                rule_id = %rule.id.0,
                error = %err,
                "link filter rule dedupe key: serialize failed, keying by rule id"
            );
            return rule.id.0.clone();
        }
    };
    if let serde_json::Value::Object(map) = &mut value {
        map.remove("created");
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_views_seed_and_reseed() {
        let mut rules = Vec::new();
        assert!(seed_filter_defaults(&mut rules));
        let ids: Vec<&str> = rules.iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(ids, BUILTIN_FILTER_IDS.to_vec());
        assert!(!seed_filter_defaults(&mut rules));
    }
}
