//! Automation service handle: rule persistence, default seeding and hook forwarding.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use rd_config::ConfigService;
use rd_core::{
    CrawledLink, EventBus, FilterDecision, LinkFilterHook, PackagizerContext, PackagizerHook,
    PackagizerOutcome, RuleId, SharedClock, SystemClock,
};
use rd_store::Store;
use serde_json::Value;

use crate::error::AutomationError;
use crate::filter::rule::{seed_filter_defaults, LinkFilterEngine};
use crate::packagizer::engine::{seed_packagizer_defaults, BrokenRule, PackagizerEngine};
use crate::packagizer::rule::{LinkFilterRule, PackagizerRule};

#[derive(Clone)]
struct EngineOptions {
    default_download_folder: String,
    events: Option<Arc<EventBus>>,
    clock: SharedClock,
    global_properties: BTreeMap<String, Value>,
    env: Option<BTreeMap<String, String>>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            default_download_folder: String::new(),
            events: None,
            clock: Arc::new(SystemClock),
            global_properties: BTreeMap::new(),
            env: None,
        }
    }
}

struct HandleState {
    packagizer_enabled: bool,
    link_filter_enabled: bool,
    packagizer_rules: Vec<PackagizerRule>,
    filter_rules: Vec<LinkFilterRule>,
    packagizer: Arc<PackagizerEngine>,
    filter: Arc<LinkFilterEngine>,
}

fn rebuild_engines(options: &EngineOptions, state: &mut HandleState) {
    let mut packagizer = PackagizerEngine::new_with_default_folder(
        std::mem::take(&mut state.packagizer_rules),
        &options.default_download_folder,
    )
    .with_enabled(state.packagizer_enabled)
    .with_clock(Arc::clone(&options.clock))
    .with_global_properties(options.global_properties.clone());
    if let Some(bus) = &options.events {
        packagizer = packagizer.with_event_bus(Arc::clone(bus));
    }
    if let Some(env) = &options.env {
        packagizer = packagizer.with_env(env.clone());
    }
    state.packagizer_rules = packagizer.rules().to_vec();
    state.packagizer = Arc::new(packagizer);

    let filter = LinkFilterEngine::new(std::mem::take(&mut state.filter_rules))
        .with_enabled(state.link_filter_enabled);
    state.filter_rules = filter.rules().to_vec();
    state.filter = Arc::new(filter);
}

/// Shared packagizer + link filter service implementing both hooks.
pub struct PackagizerHandle {
    store: Option<Arc<Store>>,
    config: Option<Arc<ConfigService>>,
    options: EngineOptions,
    state: RwLock<HandleState>,
}

impl PackagizerHandle {
    /// In-memory handle with default rules seeded (no store persistence).
    #[must_use]
    pub fn in_memory() -> Self {
        Self::in_memory_with_default_folder(String::new())
    }

    /// In-memory handle seeded with a default download folder.
    #[must_use]
    pub fn in_memory_with_default_folder(folder: impl Into<String>) -> Self {
        let options = EngineOptions {
            default_download_folder: folder.into(),
            ..EngineOptions::default()
        };
        let mut packagizer_rules = Vec::new();
        seed_packagizer_defaults(&mut packagizer_rules, &options.default_download_folder);
        let mut filter_rules = Vec::new();
        seed_filter_defaults(&mut filter_rules);
        let mut state = HandleState {
            packagizer_enabled: true,
            link_filter_enabled: true,
            packagizer_rules,
            filter_rules,
            packagizer: Arc::new(PackagizerEngine::new(Vec::new())),
            filter: Arc::new(LinkFilterEngine::new(Vec::new())),
        };
        rebuild_engines(&options, &mut state);
        Self {
            store: None,
            config: None,
            options,
            state: RwLock::new(state),
        }
    }

    /// Opens the handle against `store`, loading persisted rules and seeding defaults.
    pub fn open(store: Arc<Store>) -> Result<Self, AutomationError> {
        let mut handle = Self::in_memory();
        handle.store = Some(store);
        handle.reload()?;
        Ok(handle)
    }

    /// Opens the handle against `store` with an explicit default download folder.
    pub fn open_with_default_folder(
        store: Arc<Store>,
        default_download_folder: impl Into<String>,
    ) -> Result<Self, AutomationError> {
        let mut handle = Self::in_memory_with_default_folder(default_download_folder);
        handle.store = Some(store);
        handle.reload()?;
        Ok(handle)
    }

    /// Attaches a config service; enable flags initialize from config keys.
    #[must_use]
    pub fn with_config(mut self, config: Arc<ConfigService>) -> Self {
        let packagizer_enabled = config.get_key(&rd_config::keys::packagizer::PACKAGIZER_ENABLED);
        let link_filter_enabled = config.get_key(&rd_config::keys::linkfilter::LINK_FILTER_ENABLED);
        self.config = Some(config);
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            state.packagizer_enabled = packagizer_enabled;
            state.link_filter_enabled = link_filter_enabled;
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Sets the default download folder used by default-rule seeding and tags.
    #[must_use]
    pub fn with_default_download_folder(mut self, folder: impl Into<String>) -> Self {
        self.options.default_download_folder = folder.into();
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            let mut rules = std::mem::take(&mut state.packagizer_rules);
            seed_packagizer_defaults(&mut rules, &self.options.default_download_folder);
            state.packagizer_rules = rules;
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Publishes packagizer before/after events on the bus.
    #[must_use]
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.options.events = Some(bus);
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Injects a clock used for dates and event timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: SharedClock) -> Self {
        self.options.clock = clock;
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Injects global properties for `<jd:globprop:key/>`.
    #[must_use]
    pub fn with_global_properties(mut self, props: BTreeMap<String, Value>) -> Self {
        self.options.global_properties = props;
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Injects environment variables for `<jd:env:VAR/>`.
    #[must_use]
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.options.env = Some(env);
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            rebuild_engines(&self.options, &mut state);
        }
        self
    }

    /// Re-loads rules from the attached store and re-seeds defaults.
    pub fn reload(&self) -> Result<(), AutomationError> {
        let (mut packagizer_rules, mut filter_rules) = match &self.store {
            Some(store) => (
                store
                    .list_packagizer_rules()?
                    .into_iter()
                    .map(PackagizerRule::from_store)
                    .collect::<Vec<_>>(),
                store
                    .list_link_filter_rules()?
                    .into_iter()
                    .map(LinkFilterRule::from_store)
                    .collect::<Vec<_>>(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        seed_packagizer_defaults(&mut packagizer_rules, &self.options.default_download_folder);
        seed_filter_defaults(&mut filter_rules);
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            state.packagizer_rules = packagizer_rules;
            state.filter_rules = filter_rules;
            rebuild_engines(&self.options, &mut state);
        }
        self.persist()
    }

    /// Re-adds missing default rules/views; returns true when anything changed.
    pub fn seed_defaults(&self) -> Result<bool, AutomationError> {
        let changed = {
            let mut state = self.state.write().expect("automation state lock poisoned");
            let mut packagizer_rules = std::mem::take(&mut state.packagizer_rules);
            let pack_changed = seed_packagizer_defaults(
                &mut packagizer_rules,
                &self.options.default_download_folder,
            );
            let mut filter_rules = std::mem::take(&mut state.filter_rules);
            let filter_changed = seed_filter_defaults(&mut filter_rules);
            state.packagizer_rules = packagizer_rules;
            state.filter_rules = filter_rules;
            if pack_changed || filter_changed {
                rebuild_engines(&self.options, &mut state);
            }
            pack_changed || filter_changed
        };
        if changed {
            self.persist()?;
        }
        Ok(changed)
    }

    /// Current packagizer rules (with broken/disabled flags applied).
    #[must_use]
    pub fn packagizer_rules(&self) -> Vec<PackagizerRule> {
        self.state
            .read()
            .expect("automation state lock poisoned")
            .packagizer_rules
            .clone()
    }

    /// Current link filter rules (with broken/disabled flags applied).
    #[must_use]
    pub fn link_filter_rules(&self) -> Vec<LinkFilterRule> {
        self.state
            .read()
            .expect("automation state lock poisoned")
            .filter_rules
            .clone()
    }

    /// Current compiled packagizer snapshot.
    #[must_use]
    pub fn packagizer_engine(&self) -> Arc<PackagizerEngine> {
        Arc::clone(
            &self
                .state
                .read()
                .expect("automation state lock poisoned")
                .packagizer,
        )
    }

    /// Current compiled link filter snapshot.
    #[must_use]
    pub fn filter_engine(&self) -> Arc<LinkFilterEngine> {
        Arc::clone(
            &self
                .state
                .read()
                .expect("automation state lock poisoned")
                .filter,
        )
    }

    /// Rules that failed compilation.
    #[must_use]
    pub fn broken_packagizer_rules(&self) -> Vec<BrokenRule> {
        self.packagizer_engine().broken_rules().to_vec()
    }

    /// Filter rules that failed compilation.
    #[must_use]
    pub fn broken_link_filters(&self) -> Vec<BrokenRule> {
        self.filter_engine().broken_rules().to_vec()
    }

    /// Replaces the packagizer rule list, compiles it and persists when a store is attached.
    pub fn set_packagizer_rules(&self, rules: Vec<PackagizerRule>) -> Result<(), AutomationError> {
        let rules = ensure_packagizer_ids(rules, self.options.clock.now_ms());
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            state.packagizer_rules = rules;
            rebuild_engines(&self.options, &mut state);
        }
        self.persist()
    }

    /// Replaces the link filter rule list, compiles it and persists when a store is attached.
    pub fn set_link_filter_rules(&self, rules: Vec<LinkFilterRule>) -> Result<(), AutomationError> {
        let rules = ensure_filter_ids(rules, self.options.clock.now_ms());
        {
            let mut state = self.state.write().expect("automation state lock poisoned");
            state.filter_rules = rules;
            rebuild_engines(&self.options, &mut state);
        }
        self.persist()
    }

    /// True when packagizer evaluation is enabled.
    #[must_use]
    pub fn packagizer_enabled(&self) -> bool {
        self.state
            .read()
            .expect("automation state lock poisoned")
            .packagizer_enabled
    }

    /// True when link filter evaluation is enabled.
    #[must_use]
    pub fn link_filter_enabled(&self) -> bool {
        self.state
            .read()
            .expect("automation state lock poisoned")
            .link_filter_enabled
    }

    /// Enables/disables packagizer evaluation (persisted to config when attached).
    pub fn set_packagizer_enabled(&self, enabled: bool) -> Result<(), AutomationError> {
        if let Some(config) = &self.config {
            config.set_key(&rd_config::keys::packagizer::PACKAGIZER_ENABLED, enabled)?;
        }
        let mut state = self.state.write().expect("automation state lock poisoned");
        state.packagizer_enabled = enabled;
        rebuild_engines(&self.options, &mut state);
        Ok(())
    }

    /// Enables/disables link filter evaluation (persisted to config when attached).
    pub fn set_link_filter_enabled(&self, enabled: bool) -> Result<(), AutomationError> {
        if let Some(config) = &self.config {
            config.set_key(&rd_config::keys::linkfilter::LINK_FILTER_ENABLED, enabled)?;
        }
        let mut state = self.state.write().expect("automation state lock poisoned");
        state.link_filter_enabled = enabled;
        rebuild_engines(&self.options, &mut state);
        Ok(())
    }

    fn persist(&self) -> Result<(), AutomationError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let (packagizer_rules, filter_rules) = {
            let state = self.state.read().expect("automation state lock poisoned");
            (state.packagizer_rules.clone(), state.filter_rules.clone())
        };
        let existing_pack: Vec<RuleId> = store
            .list_packagizer_rules()?
            .into_iter()
            .map(|r| r.id)
            .collect();
        for id in existing_pack {
            if !packagizer_rules.iter().any(|r| r.id == id) {
                store.delete_packagizer_rule(&id)?;
            }
        }
        for (idx, rule) in packagizer_rules.iter().enumerate() {
            store.upsert_packagizer_rule(&rule.to_store(idx as i32))?;
        }
        let existing_filters: Vec<RuleId> = store
            .list_link_filter_rules()?
            .into_iter()
            .map(|r| r.id)
            .collect();
        for id in existing_filters {
            if !filter_rules.iter().any(|r| r.id == id) {
                store.delete_link_filter_rule(&id)?;
            }
        }
        for (idx, rule) in filter_rules.iter().enumerate() {
            store.upsert_link_filter_rule(&rule.to_store(idx as i32))?;
        }
        Ok(())
    }
}

impl PackagizerHook for PackagizerHandle {
    fn run_by_url(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome {
        self.packagizer_engine().run_by_url(link, ctx)
    }

    fn run_by_file(&self, link: &mut CrawledLink, ctx: &PackagizerContext) -> PackagizerOutcome {
        self.packagizer_engine().run_by_file(link, ctx)
    }
}

impl LinkFilterHook for PackagizerHandle {
    fn drop_by_url(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.filter_engine().drop_by_url(link)
    }

    fn drop_by_file(&self, link: &CrawledLink) -> Option<FilterDecision> {
        self.filter_engine().drop_by_file(link)
    }
}

fn ensure_packagizer_ids(mut rules: Vec<PackagizerRule>, now_ms: i64) -> Vec<PackagizerRule> {
    for (idx, rule) in rules.iter_mut().enumerate() {
        if rule.id.0.is_empty() {
            rule.id = RuleId(format!("rule-{now_ms}-{idx}"));
        }
    }
    rules
}

fn ensure_filter_ids(mut rules: Vec<LinkFilterRule>, now_ms: i64) -> Vec<LinkFilterRule> {
    for (idx, rule) in rules.iter_mut().enumerate() {
        if rule.id.0.is_empty() {
            rule.id = RuleId(format!("filter-{now_ms}-{idx}"));
        }
    }
    rules
}
