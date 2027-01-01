//! Packagizer engine: rule compilation, evaluation, default rules and events (docs 13 §2.3-§2.5).

use std::collections::BTreeMap;
use std::sync::Arc;

use rd_core::{
    Clock, CoreEvent, CrawledLink, EventBus, PackagizerContext, PackagizerHook, PackagizerOutcome,
    RuleId, SharedClock, SystemClock,
};
use serde_json::{json, Value};

use crate::packagizer::condition::{
    compile_conditions, current_comment, current_package_name, effective_host, evaluate_conditions,
    CompiledConditions, ConditionMatch,
};
use crate::packagizer::rule::{
    priority_to_legacy_str, BooleanFilter, FiletypeFilter, MoveToDownloadlistMode, PackagizerRule,
    RuleCondition, TypeMatchType,
};
use crate::packagizer::tags::{expand_tags_for, file_extension, TagContext, TagField};
use crate::props;

/// Legacy check for `<jd:packagename>` inside the configured default download folder.
pub const DEFAULT_DOWNLOAD_TAG: &str = "<jd:packagename";

const SUBFOLDER_BY_PACKAGE_ID: &str = "SubFolderByPackageRule";
const SUBFOLDER_BY_PLUGIN_ID: &str = "SubFolderByPluginRule";
const DISABLE_PAR_ID: &str = "DisableParFilesPackageRule";
const DISABLE_REV_ID: &str = "DisableRevFilesPackageRule";

/// A rule that failed to compile and was disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenRule {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub error: String,
}

/// Result of `evaluate_preview` for the UI rule tester.
#[derive(Debug, Clone)]
pub struct PreviewResult {
    pub outcome: PackagizerOutcome,
    pub link: CrawledLink,
    pub context: PackagizerContext,
    pub matched_rules: Vec<RuleId>,
}

/// Immutable compiled packagizer snapshot implementing [`PackagizerHook`].
pub struct PackagizerEngine {
    enabled: bool,
    rules: Vec<PackagizerRule>,
    compiled: Vec<Option<CompiledConditions>>,
    broken: Vec<BrokenRule>,
    default_download_folder: String,
    events: Option<Arc<EventBus>>,
    clock: SharedClock,
    global_properties: BTreeMap<String, Value>,
    env: BTreeMap<String, String>,
}

impl PackagizerEngine {
    /// Compiles rules in array order, seeding missing default rules first.
    #[must_use]
    pub fn new(mut rules: Vec<PackagizerRule>) -> Self {
        seed_packagizer_defaults(&mut rules, "");
        Self::from_raw(rules)
    }

    /// Seeds missing default rules for the given default folder, then compiles.
    #[must_use]
    pub fn new_with_default_folder(
        mut rules: Vec<PackagizerRule>,
        default_download_folder: &str,
    ) -> Self {
        seed_packagizer_defaults(&mut rules, default_download_folder);
        Self::from_raw(rules).with_default_download_folder(default_download_folder)
    }

    /// Compiles exactly the given rules without seeding defaults.
    #[must_use]
    pub fn from_raw(rules: Vec<PackagizerRule>) -> Self {
        let (rules, compiled, broken) = compile_rules(rules);
        Self {
            enabled: true,
            rules,
            compiled,
            broken,
            default_download_folder: String::new(),
            events: None,
            clock: Arc::new(SystemClock),
            global_properties: BTreeMap::new(),
            env: std::env::vars().collect(),
        }
    }

    /// Sets whether the engine is globally enabled.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets the configured default download folder (used by default-rule skip and tags).
    #[must_use]
    pub fn with_default_download_folder(mut self, folder: impl Into<String>) -> Self {
        self.default_download_folder = folder.into();
        self
    }

    /// Publishes `packagizer.before`/`packagizer.after` events on the bus.
    #[must_use]
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.events = Some(bus);
        self
    }

    /// Injects a clock for `<jd:simpledate/>` and event timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: SharedClock) -> Self {
        self.clock = clock;
        self
    }

    /// Injects global properties for `<jd:globprop:key/>`.
    #[must_use]
    pub fn with_global_properties(mut self, props: BTreeMap<String, Value>) -> Self {
        self.global_properties = props;
        self
    }

    /// Injects environment variables for `<jd:env:VAR/>`.
    #[must_use]
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    /// Whether rule evaluation is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Rules with broken/disabled flags applied.
    #[must_use]
    pub fn rules(&self) -> &[PackagizerRule] {
        &self.rules
    }

    /// Rules that failed compilation (and were disabled).
    #[must_use]
    pub fn broken_rules(&self) -> &[BrokenRule] {
        &self.broken
    }

    /// Configured default download folder.
    #[must_use]
    pub fn default_download_folder(&self) -> &str {
        &self.default_download_folder
    }

    /// Pre-linkcheck run (URL/name/host/source data only).
    pub fn run_by_url(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome {
        self.run_phase(link, ctx, false)
    }

    /// Post-linkcheck run (full link properties).
    pub fn run_by_file(
        &self,
        link: &mut CrawledLink,
        ctx: &PackagizerContext,
    ) -> PackagizerOutcome {
        self.run_phase(link, ctx, true)
    }

    /// Applies rules and returns whether multiple rules matched, with a mutable context.
    pub fn apply_rules(
        &self,
        link: &mut CrawledLink,
        ctx: &mut PackagizerContext,
        after_online_check: bool,
    ) -> PackagizerOutcome {
        self.apply_rules_inner(link, ctx, after_online_check).0
    }

    /// UI preview helper: evaluates a cloned link through the post-linkcheck run.
    #[must_use]
    pub fn evaluate_preview(&self, link: &CrawledLink) -> PreviewResult {
        let mut link = link.clone();
        let mut ctx = PackagizerContext {
            origin: link.origin,
            ..PackagizerContext::default()
        };
        if ctx.package_name.is_none() {
            let name = crate::packagizer::condition::current_package_name(&link, None);
            if !name.is_empty() {
                ctx.package_name = Some(name);
            }
        }
        let (outcome, matched_rules) = self.apply_rules_inner(&mut link, &mut ctx, true);
        PreviewResult {
            outcome,
            link,
            context: ctx,
            matched_rules,
        }
    }

    fn run_phase(
        &self,
        link: &mut CrawledLink,
        ctx: &PackagizerContext,
        after_online_check: bool,
    ) -> PackagizerOutcome {
        let phase = if after_online_check { "file" } else { "url" };
        if !self.enabled {
            self.publish("AFTER", link, after_online_check, phase);
            return PackagizerOutcome::Unmatched;
        }
        self.publish("BEFORE", link, after_online_check, phase);
        let mut working = ctx.clone();
        let (outcome, _) = self.apply_rules_inner(link, &mut working, after_online_check);
        self.publish("AFTER", link, after_online_check, phase);
        outcome
    }

    fn publish(&self, state: &str, link: &CrawledLink, linkcheck_done: bool, phase: &str) {
        let Some(bus) = &self.events else {
            return;
        };
        let topic = if state == "BEFORE" {
            "packagizer.before"
        } else {
            "packagizer.after"
        };
        let payload = json!({
            "state": state,
            "linkcheckDone": linkcheck_done,
            "phase": phase,
            "linkId": link.id.0,
            "name": link.name,
            "url": link.url,
        });
        let event = CoreEvent::new(topic, payload).with_ts(self.clock.now_ms());
        bus.publish(event);
    }

    fn apply_rules_inner(
        &self,
        link: &mut CrawledLink,
        ctx: &mut PackagizerContext,
        after_online_check: bool,
    ) -> (PackagizerOutcome, Vec<RuleId>) {
        if !self.enabled {
            return (PackagizerOutcome::Unmatched, Vec::new());
        }
        let mut matched_rules = Vec::new();
        let mut stop = false;
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let Some(compiled) = self.compiled.get(idx).and_then(|c| c.as_ref()) else {
                continue;
            };
            let matched = evaluate_conditions(compiled, link, Some(ctx), after_online_check);
            if !matched.matched {
                continue;
            }
            if rule.id.0 == SUBFOLDER_BY_PACKAGE_ID
                && self.default_download_folder.contains(DEFAULT_DOWNLOAD_TAG)
            {
                if rule.actions.stop_after_this_rule {
                    stop = true;
                    break;
                }
                continue;
            }
            if self.apply_actions(rule, link, ctx, &matched) {
                props::add_matched_rule(link, &rule.id);
                matched_rules.push(rule.id.clone());
            }
            if rule.actions.stop_after_this_rule {
                stop = true;
                break;
            }
        }
        let outcome = if matched_rules.is_empty() {
            PackagizerOutcome::Unmatched
        } else {
            PackagizerOutcome::Applied { stop }
        };
        (outcome, matched_rules)
    }

    fn build_tag_context(
        &self,
        link: &CrawledLink,
        ctx: &PackagizerContext,
        matched: &ConditionMatch,
    ) -> TagContext {
        let package = current_package_name(link, Some(ctx));
        let host = effective_host(link);
        let mut source_urls = Vec::new();
        if let Some(source) = &ctx.source_url {
            if !source.is_empty() {
                source_urls.push(source.clone());
            }
        }
        if let Some(origin) = &link.url_origin {
            if !origin.is_empty() && !source_urls.contains(origin) {
                source_urls.push(origin.clone());
            }
        }
        if !link.url.is_empty() && !source_urls.contains(&link.url) {
            source_urls.push(link.url.clone());
        }
        let comment = current_comment(link);
        let index = props::i64_prop(link, "indexof")
            .or_else(|| props::i64_prop(link, "index"))
            .filter(|v| *v > 0)
            .map(|v| v as usize);
        let index_total = props::i64_prop(link, "indexofTotal")
            .or_else(|| props::i64_prop(link, "indexTotal"))
            .filter(|v| *v > 0)
            .map(|v| v as usize)
            .unwrap_or(0);
        let job_source = ctx.origin.and_then(|o| {
            serde_json::to_value(o)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        });
        TagContext {
            package_name: package.clone(),
            original_package_name: package,
            original_filename: link.name.clone(),
            original_file_type: file_extension(&link.name),
            hoster: host,
            hoster_url: link.url.clone(),
            source_urls,
            source_captures: matched.source_captures.clone(),
            hoster_captures: matched.hoster_captures.clone(),
            filename_captures: matched.filename_captures.clone(),
            package_captures: matched.package_captures.clone(),
            now_ms: self.clock.now_ms(),
            env: self.env.clone(),
            properties: link.properties.clone(),
            global_properties: self.global_properties.clone(),
            default_download_path: self.default_download_folder.clone(),
            subfolder_by_plugin: props::string_prop(link, props::SUBFOLDER_BY_PLUGIN)
                .unwrap_or_default(),
            job_id: ctx.job_id.map(|j| j.0),
            job_source,
            index_of: index,
            index_of_total: index_total,
            comment: if comment.is_empty() {
                None
            } else {
                Some(comment)
            },
            append: None,
        }
    }

    fn apply_actions(
        &self,
        rule: &PackagizerRule,
        link: &mut CrawledLink,
        ctx: &mut PackagizerContext,
        matched: &ConditionMatch,
    ) -> bool {
        let actions = &rule.actions;
        let mut tags = self.build_tag_context(link, ctx, matched);
        let mut dpi = props::desired_package_info(link);
        let mut dpi_changed = false;

        if let Some(chunks) = actions.chunks {
            if chunks > 0 {
                link.properties
                    .insert(props::CHUNKS.to_owned(), json!(chunks));
            }
        }
        if let Some(dest) = actions
            .download_destination
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            tags.append = Some(current_folder(link, ctx));
            let expanded = expand_tags_for(dest, &tags, TagField::Directory);
            if !expanded.is_empty() {
                dpi.download_folder = Some(expanded.clone());
                ctx.download_folder = Some(expanded);
                dpi_changed = true;
            }
        }
        if let Some(enabled) = actions.link_enabled {
            link.enabled = enabled;
        }
        if let Some(name) = actions.package_name.as_deref().filter(|s| !s.is_empty()) {
            tags.append = Some(current_package_name(link, Some(ctx)));
            let expanded = expand_tags_for(name, &tags, TagField::PackageName);
            if !expanded.is_empty() {
                dpi.name = Some(expanded.clone());
                ctx.package_name = Some(expanded);
                dpi_changed = true;
            }
        }
        if let Some(priority) = actions.priority {
            link.properties.insert(
                props::PRIORITY.to_owned(),
                Value::String(priority_to_legacy_str(priority).to_owned()),
            );
            dpi.priority = Some(priority);
            dpi_changed = true;
        }
        if let Some(filename) = actions.filename.as_deref().filter(|s| !s.is_empty()) {
            tags.append = Some(link.name.clone());
            let expanded = expand_tags_for(filename, &tags, TagField::Filename);
            if !expanded.is_empty() {
                link.name = expanded.clone();
                link.properties
                    .insert(props::FORCED_FILENAME.to_owned(), json!(expanded));
            }
        }
        if let Some(comment) = actions.comment.as_deref().filter(|s| !s.is_empty()) {
            tags.append = Some(current_comment(link));
            let expanded = expand_tags_for(comment, &tags, TagField::Comment);
            link.properties
                .insert(props::COMMENT.to_owned(), json!(expanded));
        }
        if let Some(key) = actions.package_key.as_deref().filter(|s| !s.is_empty()) {
            tags.append = dpi.package_key.clone();
            let expanded = expand_tags_for(key, &tags, TagField::PackageKey);
            if !expanded.is_empty() {
                dpi.package_key = Some(expanded);
                dpi_changed = true;
            }
        }
        if let Some(auto) = actions.auto_extraction {
            link.properties
                .insert(props::AUTO_EXTRACT.to_owned(), json!(auto));
            let archive = link.archive.get_or_insert_with(Default::default);
            archive.auto_extract = auto;
        }
        if let Some(mode) = actions.move_to_downloadlist_mode {
            let (confirm, start, forced, name) = match mode {
                MoveToDownloadlistMode::Confirm => (true, false, false, "CONFIRM"),
                MoveToDownloadlistMode::ConfirmAndStart => (true, true, false, "CONFIRM_AND_START"),
                MoveToDownloadlistMode::ConfirmAndStartForced => {
                    (true, false, true, "CONFIRM_AND_START_FORCED")
                }
            };
            link.properties
                .insert(props::AUTO_CONFIRM.to_owned(), json!(confirm));
            link.properties
                .insert(props::AUTO_START.to_owned(), json!(start));
            link.properties
                .insert(props::FORCED_AUTO_START.to_owned(), json!(forced));
            link.properties
                .insert(props::MOVE_MODE.to_owned(), Value::String(name.to_owned()));
        }
        if dpi_changed {
            props::set_desired_package_info(link, &dpi);
        }
        link.modified = self.clock.now_ms();
        true
    }
}

impl PackagizerHook for PackagizerEngine {
    fn run_by_url(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome {
        self.run_phase(link, ctx, false)
    }

    fn run_by_file(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome {
        self.run_phase(link, ctx, true)
    }
}

fn current_folder(link: &CrawledLink, ctx: &PackagizerContext) -> String {
    if let Some(folder) = &ctx.download_folder {
        if !folder.is_empty() {
            return folder.clone();
        }
    }
    props::string_prop(link, props::DOWNLOAD_FOLDER).unwrap_or_default()
}

fn compile_rules(
    rules: Vec<PackagizerRule>,
) -> (
    Vec<PackagizerRule>,
    Vec<Option<CompiledConditions>>,
    Vec<BrokenRule>,
) {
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
                    "packagizer rule disabled after compile failure"
                );
                out_rules.push(rule);
                compiled.push(None);
            }
        }
    }
    (out_rules, compiled, broken)
}

// ---- default rules (docs 13 §2.5) ----

/// Canonical built-in packagizer rules in legacy tail order.
#[must_use]
pub fn default_packagizer_rules() -> Vec<PackagizerRule> {
    vec![
        disable_rev_rule(),
        disable_par_rule(),
        subfolder_by_package_rule(),
        subfolder_by_plugin_rule(),
    ]
}

fn subfolder_by_package_rule() -> PackagizerRule {
    PackagizerRule {
        id: RuleId(SUBFOLDER_BY_PACKAGE_ID.to_owned()),
        name: "Create subfolder by package name".to_owned(),
        enabled: true,
        static_rule: true,
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: crate::packagizer::rule::PackagizerActions {
            download_destination: Some("<jd:packagename>".to_owned()),
            ..crate::packagizer::rule::PackagizerActions::default()
        },
        ..PackagizerRule::default()
    }
}

fn subfolder_by_plugin_rule() -> PackagizerRule {
    PackagizerRule {
        id: RuleId(SUBFOLDER_BY_PLUGIN_ID.to_owned()),
        name: "Create subfolder by plugin".to_owned(),
        enabled: true,
        static_rule: true,
        conditions: RuleCondition {
            match_always: Some(BooleanFilter { enabled: true }),
            ..RuleCondition::default()
        },
        actions: crate::packagizer::rule::PackagizerActions {
            download_destination: Some("<jd:subfolderbyplugin>".to_owned()),
            ..crate::packagizer::rule::PackagizerActions::default()
        },
        ..PackagizerRule::default()
    }
}

fn filetype_ext_rule(id: &str, name: &str, customs: &str) -> PackagizerRule {
    PackagizerRule {
        id: RuleId(id.to_owned()),
        name: name.to_owned(),
        enabled: true,
        static_rule: true,
        conditions: RuleCondition {
            filetype: FiletypeFilter {
                enabled: true,
                match_type: TypeMatchType::Is,
                customs: customs.to_owned(),
                ..FiletypeFilter::default()
            },
            ..RuleCondition::default()
        },
        actions: crate::packagizer::rule::PackagizerActions {
            link_enabled: Some(false),
            ..crate::packagizer::rule::PackagizerActions::default()
        },
        ..PackagizerRule::default()
    }
}

fn disable_par_rule() -> PackagizerRule {
    filetype_ext_rule(DISABLE_PAR_ID, "Disable .par/.par2 files", "par,par2")
}

fn disable_rev_rule() -> PackagizerRule {
    filetype_ext_rule(DISABLE_REV_ID, "Disable .rev files", "rev")
}

/// Re-adds missing default rules by stable ID; returns true when the list changed.
///
/// `SubFolderByPackageRule` is skipped when the default download folder already
/// contains `<jd:packagename>` (docs 13 §2.5).
pub fn seed_packagizer_defaults(
    rules: &mut Vec<PackagizerRule>,
    default_download_folder: &str,
) -> bool {
    let canonical = default_packagizer_rules();
    let original = rules.clone();
    let mut seen_keys = std::collections::BTreeSet::new();
    let mut seeded: Vec<PackagizerRule> = Vec::with_capacity(rules.len() + canonical.len());
    let mut present_ids = std::collections::BTreeSet::new();

    for rule in rules.drain(..) {
        if !seen_keys.insert(dedupe_key(&rule)) {
            continue;
        }
        if let Some(template) = canonical.iter().find(|d| d.id == rule.id) {
            let mut fresh = template.clone();
            fresh.enabled = rule.enabled;
            present_ids.insert(fresh.id.clone());
            seeded.push(fresh);
        } else {
            seeded.push(rule);
        }
    }
    for template in &canonical {
        if present_ids.contains(&template.id) {
            continue;
        }
        if template.id.0 == SUBFOLDER_BY_PACKAGE_ID
            && default_download_folder.contains(DEFAULT_DOWNLOAD_TAG)
        {
            continue;
        }
        seeded.push(template.clone());
    }
    let changed = seeded != original;
    *rules = seeded;
    changed
}

fn dedupe_key(rule: &PackagizerRule) -> String {
    let mut value = serde_json::to_value(rule).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        map.remove("created");
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_seed_and_reseed() {
        let mut rules = Vec::new();
        assert!(seed_packagizer_defaults(&mut rules, ""));
        let ids: Vec<&str> = rules.iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                DISABLE_REV_ID,
                DISABLE_PAR_ID,
                SUBFOLDER_BY_PACKAGE_ID,
                SUBFOLDER_BY_PLUGIN_ID
            ]
        );
        assert!(!seed_packagizer_defaults(&mut rules, ""));

        let mut no_package = Vec::new();
        assert!(seed_packagizer_defaults(
            &mut no_package,
            "/downloads/<jd:packagename>/"
        ));
        assert!(!no_package.iter().any(|r| r.id.0 == SUBFOLDER_BY_PACKAGE_ID));
    }
}
