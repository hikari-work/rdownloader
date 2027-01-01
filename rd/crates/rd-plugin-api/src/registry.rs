//! Immutable plugin registry snapshot: host lookup, rewrite chains, ordering and dedupe.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use rd_core::PluginId;
use regex::Regex;
use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::context::{ContainerInput, PluginContext};
use crate::features::PluginFeatures;
use crate::manifest::{
    host_matches_pattern, ManifestError, PluginKind, PluginManifest, ValidatedManifest,
};
use crate::traits::{ContainerPlugin, DecrypterPlugin, HostPlugin};

/// Maximum number of `REWRITE_HOST` hops followed for one lookup.
pub const MAX_REWRITE_DEPTH: usize = 8;

/// Why a plugin is not registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuarantineReason {
    ApiTooNew,
    ApiTooOld,
    UpdateRequired,
    FeatureUnavailable,
    InvalidManifest(String),
    DependencyMissing(String),
    DependencyCycle,
    RuntimeLoadError(String),
}

impl From<&ManifestError> for QuarantineReason {
    fn from(err: &ManifestError) -> Self {
        match err {
            ManifestError::ApiMismatch(version) if *version > 1 => Self::ApiTooNew,
            ManifestError::ApiMismatch(_) => Self::ApiTooOld,
            other => Self::InvalidManifest(other.to_string()),
        }
    }
}

/// Metadata for one registered or quarantined plugin.
#[derive(Debug, Clone, PartialEq)]
pub struct PluginDescriptor {
    pub id: PluginId,
    pub manifest: PluginManifest,
    pub kind: PluginKind,
    pub enabled: bool,
    pub quarantined: Option<QuarantineReason>,
}

impl PluginDescriptor {
    /// True when the plugin is enabled and not quarantined.
    pub fn is_active(&self) -> bool {
        self.enabled && self.quarantined.is_none()
    }
}

/// Loader failure while constructing a [`LoadedPlugin`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginLoadError {
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error("plugin {id} has runtime kind {actual:?} but manifest declares {expected:?}")]
    KindMismatch {
        id: PluginId,
        expected: PluginKind,
        actual: PluginKind,
    },
    #[error("plugin id {plugin} does not match manifest id {manifest}")]
    IdMismatch {
        manifest: PluginId,
        plugin: PluginId,
    },
}

/// Loaded runtime object behind a plugin descriptor.
#[derive(Clone)]
pub enum PluginRuntime {
    Host(Arc<dyn HostPlugin>),
    Decrypter(Arc<dyn DecrypterPlugin>),
    Container(Arc<dyn ContainerPlugin>),
}

impl fmt::Debug for PluginRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Host(_) => "Host",
            Self::Decrypter(_) => "Decrypter",
            Self::Container(_) => "Container",
        })
    }
}

/// Validated manifest paired with a runtime object.
#[derive(Clone)]
pub struct LoadedPlugin {
    descriptor: PluginDescriptor,
    runtime: PluginRuntime,
    hosts: Vec<String>,
    url_patterns: Vec<Regex>,
}

impl fmt::Debug for LoadedPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedPlugin")
            .field("id", &self.descriptor.id)
            .field("kind", &self.descriptor.kind)
            .field("enabled", &self.descriptor.enabled)
            .field("quarantined", &self.descriptor.quarantined)
            .finish()
    }
}

impl LoadedPlugin {
    /// Validate `manifest` and bind a host plugin runtime.
    pub fn host(
        manifest: PluginManifest,
        plugin: Arc<dyn HostPlugin>,
    ) -> Result<Self, PluginLoadError> {
        let validated = manifest.validate()?;
        if validated.kind != PluginKind::Host {
            return Err(PluginLoadError::KindMismatch {
                id: validated.id,
                expected: validated.kind,
                actual: PluginKind::Host,
            });
        }
        if plugin.id() != &validated.id {
            return Err(PluginLoadError::IdMismatch {
                manifest: validated.id.clone(),
                plugin: plugin.id().clone(),
            });
        }
        Ok(Self::from_validated(validated, PluginRuntime::Host(plugin)))
    }

    /// Validate `manifest` and bind a decrypter plugin runtime.
    pub fn decrypter(
        manifest: PluginManifest,
        plugin: Arc<dyn DecrypterPlugin>,
    ) -> Result<Self, PluginLoadError> {
        let validated = manifest.validate()?;
        if validated.kind != PluginKind::Decrypter {
            return Err(PluginLoadError::KindMismatch {
                id: validated.id,
                expected: validated.kind,
                actual: PluginKind::Decrypter,
            });
        }
        if plugin.id() != &validated.id {
            return Err(PluginLoadError::IdMismatch {
                manifest: validated.id.clone(),
                plugin: plugin.id().clone(),
            });
        }
        Ok(Self::from_validated(
            validated,
            PluginRuntime::Decrypter(plugin),
        ))
    }

    /// Validate `manifest` and bind a container plugin runtime.
    pub fn container(
        manifest: PluginManifest,
        plugin: Arc<dyn ContainerPlugin>,
    ) -> Result<Self, PluginLoadError> {
        let validated = manifest.validate()?;
        if validated.kind != PluginKind::Container {
            return Err(PluginLoadError::KindMismatch {
                id: validated.id,
                expected: validated.kind,
                actual: PluginKind::Container,
            });
        }
        if plugin.id() != &validated.id {
            return Err(PluginLoadError::IdMismatch {
                manifest: validated.id.clone(),
                plugin: plugin.id().clone(),
            });
        }
        Ok(Self::from_validated(
            validated,
            PluginRuntime::Container(plugin),
        ))
    }

    fn from_validated(validated: ValidatedManifest, runtime: PluginRuntime) -> Self {
        let descriptor = PluginDescriptor {
            id: validated.id.clone(),
            manifest: validated.manifest.clone(),
            kind: validated.kind,
            enabled: true,
            quarantined: None,
        };
        Self {
            descriptor,
            runtime,
            hosts: validated.hosts,
            url_patterns: validated.url_patterns,
        }
    }

    /// Mark the loaded plugin enabled or disabled.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.descriptor.enabled = enabled;
        self
    }

    /// Attach a quarantine reason; quarantined plugins are listed but not indexed.
    pub fn with_quarantine(mut self, reason: QuarantineReason) -> Self {
        self.descriptor.quarantined = Some(reason);
        self
    }

    /// Descriptor for this plugin.
    pub fn descriptor(&self) -> &PluginDescriptor {
        &self.descriptor
    }

    /// Runtime object.
    pub fn runtime(&self) -> &PluginRuntime {
        &self.runtime
    }

    /// Plugin id.
    pub fn id(&self) -> &PluginId {
        &self.descriptor.id
    }

    /// Validated manifest.
    pub fn manifest(&self) -> &PluginManifest {
        &self.descriptor.manifest
    }
}

/// Host lookup index: exact hosts first, then `*.suffix` wildcards with longest suffix winning.
#[derive(Default)]
pub struct HostIndex {
    exact: BTreeMap<String, Vec<Arc<dyn HostPlugin>>>,
    wildcards: Vec<(String, Vec<Arc<dyn HostPlugin>>)>,
}

impl fmt::Debug for HostIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIndex")
            .field("exact_hosts", &self.exact.len())
            .field("wildcard_suffixes", &self.wildcards.len())
            .finish()
    }
}

impl HostIndex {
    /// Look up a concrete host plugin by exact host or `*.suffix` wildcard.
    pub fn lookup(&self, host: &str) -> Option<Arc<dyn HostPlugin>> {
        self.lookup_skipping(host, &BTreeSet::new())
    }

    fn lookup_skipping(
        &self,
        host: &str,
        blacklist: &BTreeSet<PluginId>,
    ) -> Option<Arc<dyn HostPlugin>> {
        let host = normalize_host(host);
        if let Some(candidates) = self.exact.get(&host) {
            if let Some(plugin) = candidates.iter().find(|p| !blacklist.contains(p.id())) {
                return Some(plugin.clone());
            }
        }
        for (suffix, candidates) in &self.wildcards {
            if wildcard_matches(&host, suffix) {
                if let Some(plugin) = candidates.iter().find(|p| !blacklist.contains(p.id())) {
                    return Some(plugin.clone());
                }
            }
        }
        None
    }
}

#[derive(Clone)]
struct HostRuntime {
    plugin: Arc<dyn HostPlugin>,
    hosts: Vec<String>,
    patterns: Vec<Regex>,
}

impl HostRuntime {
    fn matches_url(&self, url: &Url) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.is_match(url.as_str()))
    }

    fn matches_host(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|pattern| host_matches_pattern(host, pattern))
    }
}

struct DecrypterRuntime {
    plugin: Arc<dyn DecrypterPlugin>,
    patterns: Vec<Regex>,
}

/// Record of a plugin dropped during dedupe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryDiagnostic {
    pub id: PluginId,
    pub message: String,
}

/// Immutable registry snapshot. Build with [`PluginRegistryBuilder`] or [`PluginRegistry::register`].
pub struct PluginRegistry {
    loaded: Vec<LoadedPlugin>,
    descriptors: Arc<Vec<PluginDescriptor>>,
    host_by_id: BTreeMap<PluginId, Arc<dyn HostPlugin>>,
    host_index: HostIndex,
    multihost: Vec<Arc<dyn HostPlugin>>,
    generic: Vec<HostRuntime>,
    assign: Vec<Arc<dyn HostPlugin>>,
    decrypters: Vec<DecrypterRuntime>,
    decrypter_by_id: BTreeMap<PluginId, Arc<dyn DecrypterPlugin>>,
    containers: Vec<Arc<dyn ContainerPlugin>>,
    container_by_id: BTreeMap<PluginId, Arc<dyn ContainerPlugin>>,
    diagnostics: Vec<RegistryDiagnostic>,
}

impl fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("descriptors", &self.descriptors.len())
            .field("hosts", &self.host_by_id.len())
            .field("decrypters", &self.decrypter_by_id.len())
            .field("containers", &self.container_by_id.len())
            .finish()
    }
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::empty()
    }
}

impl PluginRegistry {
    /// Empty registry snapshot.
    pub fn empty() -> Self {
        Self::from_loaded(Vec::new())
    }

    /// Add a plugin snapshot, re-running dedupe, ordering and index construction.
    pub fn register(self, plugin: LoadedPlugin) -> Result<Self, PluginLoadError> {
        let mut loaded = self.loaded;
        loaded.push(plugin);
        Ok(Self::from_loaded(loaded))
    }

    /// Resolve the concrete or generic host plugin for `url`.
    ///
    /// Follows `REWRITE_HOST` chains (max depth 8, visited-host guard, broken rewrites blacklisted),
    /// then evaluates `GENERIC` host plugins in registry order.
    pub fn host_plugin_for(&self, url: &Url) -> Option<Arc<dyn HostPlugin>> {
        let host = url.host_str().map(normalize_host)?;
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut blacklist: BTreeSet<PluginId> = BTreeSet::new();
        let mut current = host.clone();
        let mut depth = 0usize;
        let mut last_rewrite: Option<PluginId> = None;
        while visited.insert(current.clone()) {
            loop {
                let Some(plugin) = self.host_index.lookup_skipping(&current, &blacklist) else {
                    if let Some(id) = last_rewrite.take() {
                        tracing::warn!(
                            plugin = %id,
                            host = %current,
                            "rewrite_host targets a host without a plugin"
                        );
                        blacklist.insert(id);
                    }
                    break;
                };
                if !plugin.features().contains(PluginFeatures::REWRITE_HOST) {
                    return Some(plugin);
                }
                match plugin.rewrite_host(&current).map(|h| normalize_host(&h)) {
                    Some(target) if target != current => {
                        if depth >= MAX_REWRITE_DEPTH || visited.contains(&target) {
                            tracing::warn!(
                                plugin = %plugin.id(),
                                host = %current,
                                target = %target,
                                "rewrite_host cycle or depth limit reached"
                            );
                            blacklist.insert(plugin.id().clone());
                            continue;
                        }
                        depth += 1;
                        last_rewrite = Some(plugin.id().clone());
                        current = target;
                        break;
                    }
                    _ => {
                        tracing::warn!(
                            plugin = %plugin.id(),
                            host = %current,
                            "broken rewrite_host result"
                        );
                        blacklist.insert(plugin.id().clone());
                    }
                }
            }
        }
        for runtime in &self.generic {
            if runtime.matches_url(url) || runtime.matches_host(&host) {
                return Some(runtime.plugin.clone());
            }
        }
        None
    }

    /// Host plugin by id.
    pub fn host_plugin_by_id(&self, id: &PluginId) -> Option<Arc<dyn HostPlugin>> {
        self.host_by_id.get(id).cloned()
    }

    /// Host index for raw exact/wildcard lookups.
    pub fn host_index(&self) -> &HostIndex {
        &self.host_index
    }

    /// Multihost host plugins in registry order.
    pub fn multihost_plugins(&self) -> &[Arc<dyn HostPlugin>] {
        &self.multihost
    }

    /// `ASSIGN_PLUGIN` hosters in registry order.
    pub fn assign_plugins(&self) -> &[Arc<dyn HostPlugin>] {
        &self.assign
    }

    /// Decrypter plugins whose URL patterns match `url`, in evaluation order.
    /// `GENERIC`-featured decrypters come after concrete ones.
    pub fn decrypter_chain(&self, url: &Url) -> Vec<Arc<dyn DecrypterPlugin>> {
        let mut concrete = Vec::new();
        let mut generic = Vec::new();
        for runtime in &self.decrypters {
            if runtime.plugin.features().contains(PluginFeatures::GENERIC) {
                if runtime.patterns.iter().any(|p| p.is_match(url.as_str())) {
                    generic.push(runtime.plugin.clone());
                }
            } else if runtime.patterns.iter().any(|p| p.is_match(url.as_str())) {
                concrete.push(runtime.plugin.clone());
            }
        }
        concrete.extend(generic);
        concrete
    }

    /// Decrypter plugin by id.
    pub fn decrypter_by_id(&self, id: &PluginId) -> Option<Arc<dyn DecrypterPlugin>> {
        self.decrypter_by_id.get(id).cloned()
    }

    /// Container plugin that accepts `input`, in registry order.
    pub fn container_for(&self, input: &ContainerInput) -> Option<Arc<dyn ContainerPlugin>> {
        self.containers
            .iter()
            .find(|plugin| plugin.can_handle(input))
            .cloned()
    }

    /// Container plugin declaring an extension (with or without leading dot, case-insensitive).
    pub fn container_for_extension(&self, ext: &str) -> Option<Arc<dyn ContainerPlugin>> {
        let wanted = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        if wanted.is_empty() {
            return None;
        }
        self.containers
            .iter()
            .find(|plugin| {
                plugin
                    .extensions()
                    .iter()
                    .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&wanted))
            })
            .cloned()
    }

    /// Container plugin by id.
    pub fn container_by_id(&self, id: &PluginId) -> Option<Arc<dyn ContainerPlugin>> {
        self.container_by_id.get(id).cloned()
    }

    /// Descriptors in registry order `(kind rank, name lowercase)`.
    pub fn descriptors(&self) -> Arc<Vec<PluginDescriptor>> {
        self.descriptors.clone()
    }

    /// Descriptor by id.
    pub fn descriptor(&self, id: &PluginId) -> Option<&PluginDescriptor> {
        self.descriptors.iter().find(|d| &d.id == id)
    }

    /// Descriptor lookup by case-insensitive name or display name.
    pub fn plugin_by_name(&self, name: &str) -> Option<&PluginDescriptor> {
        self.descriptors.iter().find(|d| {
            d.manifest.name.eq_ignore_ascii_case(name)
                || d.manifest.display_name().eq_ignore_ascii_case(name)
        })
    }

    /// Plugins dropped during dedupe.
    pub fn diagnostics(&self) -> &[RegistryDiagnostic] {
        &self.diagnostics
    }

    /// Number of registered descriptors.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// True when no descriptors are registered.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    fn from_loaded(mut loaded: Vec<LoadedPlugin>) -> Self {
        let mut diagnostics = Vec::new();
        loaded = dedupe_by_name(loaded, &mut diagnostics);
        loaded = dedupe_by_id(loaded, &mut diagnostics);
        loaded.sort_by(|a, b| {
            let a_desc = a.descriptor();
            let b_desc = b.descriptor();
            a_desc
                .kind
                .rank()
                .cmp(&b_desc.kind.rank())
                .then_with(|| {
                    a_desc
                        .manifest
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b_desc.manifest.name.to_ascii_lowercase())
                })
                .then_with(|| a_desc.id.cmp(&b_desc.id))
        });

        let mut descriptors = Vec::with_capacity(loaded.len());
        let mut host_by_id = BTreeMap::new();
        let mut exact: BTreeMap<String, Vec<Arc<dyn HostPlugin>>> = BTreeMap::new();
        let mut wildcard: BTreeMap<String, Vec<Arc<dyn HostPlugin>>> = BTreeMap::new();
        let mut multihost = Vec::new();
        let mut generic = Vec::new();
        let mut assign = Vec::new();
        let mut decrypters = Vec::new();
        let mut decrypter_by_id = BTreeMap::new();
        let mut containers = Vec::new();
        let mut container_by_id = BTreeMap::new();

        for plugin in &loaded {
            descriptors.push(plugin.descriptor().clone());
            if !plugin.descriptor().is_active() {
                continue;
            }
            match plugin.runtime() {
                PluginRuntime::Host(host) => {
                    host_by_id.insert(plugin.id().clone(), host.clone());
                    let features = host.features();
                    if features.contains(PluginFeatures::MULTIHOST) {
                        multihost.push(host.clone());
                        continue;
                    }
                    if features.contains(PluginFeatures::ASSIGN_PLUGIN) {
                        assign.push(host.clone());
                        continue;
                    }
                    if features.contains(PluginFeatures::GENERIC) || plugin.hosts.is_empty() {
                        generic.push(HostRuntime {
                            plugin: host.clone(),
                            hosts: plugin.hosts.clone(),
                            patterns: plugin.url_patterns.clone(),
                        });
                        continue;
                    }
                    for pattern in &plugin.hosts {
                        if let Some(suffix) = pattern.strip_prefix("*.") {
                            wildcard
                                .entry(suffix.to_string())
                                .or_default()
                                .push(host.clone());
                        } else {
                            exact.entry(pattern.clone()).or_default().push(host.clone());
                        }
                    }
                }
                PluginRuntime::Decrypter(decrypter) => {
                    decrypter_by_id.insert(plugin.id().clone(), decrypter.clone());
                    decrypters.push(DecrypterRuntime {
                        plugin: decrypter.clone(),
                        patterns: plugin.url_patterns.clone(),
                    });
                }
                PluginRuntime::Container(container) => {
                    container_by_id.insert(plugin.id().clone(), container.clone());
                    containers.push(container.clone());
                }
            }
        }

        let mut wildcards: Vec<(String, Vec<Arc<dyn HostPlugin>>)> = wildcard.into_iter().collect();
        wildcards.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        Self {
            loaded,
            descriptors: Arc::new(descriptors),
            host_by_id,
            host_index: HostIndex { exact, wildcards },
            multihost,
            generic,
            assign,
            decrypters,
            decrypter_by_id,
            containers,
            container_by_id,
            diagnostics,
        }
    }
}

/// Builder for a [`PluginRegistry`] snapshot.
#[derive(Default)]
pub struct PluginRegistryBuilder {
    loaded: Vec<LoadedPlugin>,
}

impl PluginRegistryBuilder {
    /// Empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and add a host plugin.
    pub fn add_host(
        mut self,
        manifest: PluginManifest,
        plugin: Arc<dyn HostPlugin>,
    ) -> Result<Self, PluginLoadError> {
        self.loaded.push(LoadedPlugin::host(manifest, plugin)?);
        Ok(self)
    }

    /// Validate and add a decrypter plugin.
    pub fn add_decrypter(
        mut self,
        manifest: PluginManifest,
        plugin: Arc<dyn DecrypterPlugin>,
    ) -> Result<Self, PluginLoadError> {
        self.loaded.push(LoadedPlugin::decrypter(manifest, plugin)?);
        Ok(self)
    }

    /// Validate and add a container plugin.
    pub fn add_container(
        mut self,
        manifest: PluginManifest,
        plugin: Arc<dyn ContainerPlugin>,
    ) -> Result<Self, PluginLoadError> {
        self.loaded.push(LoadedPlugin::container(manifest, plugin)?);
        Ok(self)
    }

    /// Add an already validated loaded plugin.
    pub fn register(mut self, plugin: LoadedPlugin) -> Result<Self, PluginLoadError> {
        self.loaded.push(plugin);
        Ok(self)
    }

    /// Build the immutable snapshot.
    pub fn build(self) -> PluginRegistry {
        PluginRegistry::from_loaded(self.loaded)
    }
}

fn dedupe_by_name(
    loaded: Vec<LoadedPlugin>,
    diagnostics: &mut Vec<RegistryDiagnostic>,
) -> Vec<LoadedPlugin> {
    let mut winners: BTreeMap<(PluginKind, String), LoadedPlugin> = BTreeMap::new();
    for plugin in loaded {
        let key = (
            plugin.descriptor().kind,
            plugin.manifest().name.to_ascii_lowercase(),
        );
        match winners.remove(&key) {
            None => {
                winners.insert(key, plugin);
            }
            Some(current) => {
                if plugin_rank(&plugin) > plugin_rank(&current) {
                    diagnostics.push(RegistryDiagnostic {
                        id: current.id().clone(),
                        message: format!(
                            "duplicate name {} kept {} {}",
                            key.1,
                            plugin.id(),
                            plugin.manifest().version
                        ),
                    });
                    winners.insert(key, plugin);
                } else {
                    diagnostics.push(RegistryDiagnostic {
                        id: plugin.id().clone(),
                        message: format!(
                            "duplicate name {} kept {} {}",
                            key.1,
                            current.id(),
                            current.manifest().version
                        ),
                    });
                    winners.insert(key, current);
                }
            }
        }
    }
    winners.into_values().collect()
}

fn dedupe_by_id(
    loaded: Vec<LoadedPlugin>,
    diagnostics: &mut Vec<RegistryDiagnostic>,
) -> Vec<LoadedPlugin> {
    let mut winners: BTreeMap<PluginId, LoadedPlugin> = BTreeMap::new();
    for plugin in loaded {
        let key = plugin.id().clone();
        match winners.remove(&key) {
            None => {
                winners.insert(key, plugin);
            }
            Some(current) => {
                if plugin_rank(&plugin) > plugin_rank(&current) {
                    diagnostics.push(RegistryDiagnostic {
                        id: current.id().clone(),
                        message: format!("duplicate id kept version {}", plugin.manifest().version),
                    });
                    winners.insert(key, plugin);
                } else {
                    diagnostics.push(RegistryDiagnostic {
                        id: plugin.id().clone(),
                        message: format!(
                            "duplicate id kept version {}",
                            current.manifest().version
                        ),
                    });
                    winners.insert(key, current);
                }
            }
        }
    }
    winners.into_values().collect()
}

fn plugin_rank(plugin: &LoadedPlugin) -> (u32, Option<Version>) {
    (
        plugin.manifest().api_version,
        Version::parse(&plugin.manifest().version).ok(),
    )
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn wildcard_matches(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"))
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PluginRegistry>();
    assert_send_sync::<PluginContext>();
    assert_send_sync::<LoadedPlugin>();
    assert_send_sync::<HostIndex>();
};
