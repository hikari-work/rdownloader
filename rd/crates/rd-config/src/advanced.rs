//! Advanced-settings metadata and query API backing the RemoteAPI `config`
//! namespace and the settings UI.

use serde_json::Value;

use crate::error::ConfigError;
use crate::registry::{self, Bounds, ConfigKeyDef, TypeTag};
use crate::service::{ChangeOutcome, ConfigService};

/// Owner of an advanced-settings entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryOwner {
    /// Built-in registry entry.
    Base,
    /// Entry contributed by a plugin.
    Plugin(String),
}

/// Metadata for one advanced-settings key plus its current value.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvancedEntry {
    /// Unique id `Namespace.Key`.
    pub id: String,
    /// Legacy-style display key `SimpleInterfaceName.Key`.
    pub display_key: String,
    /// Namespace.
    pub namespace: String,
    /// Key name.
    pub key: String,
    /// Type tag.
    pub type_tag: TypeTag,
    /// Default value.
    pub default: Value,
    /// Current effective value.
    pub current: Value,
    /// Numeric bounds for spinner clamping.
    pub bounds: Option<Bounds>,
    /// English description.
    pub description: String,
    /// Search keywords.
    pub keywords: Vec<String>,
    /// Legacy aliases.
    pub legacy: Vec<String>,
    /// True when a restart is needed to apply a change.
    pub requires_restart: bool,
    /// True when the value is a secret and must be masked.
    pub secret: bool,
    /// Entry owner.
    pub owner: EntryOwner,
}

fn entry_for(cfg: &ConfigService, def: &'static dyn ConfigKeyDef) -> AdvancedEntry {
    let current = cfg
        .get(def.namespace(), def.key())
        .unwrap_or_else(|| def.default_json());
    AdvancedEntry {
        id: def.id(),
        display_key: def.display_key(),
        namespace: def.namespace().to_owned(),
        key: def.key().to_owned(),
        type_tag: def.type_tag(),
        default: def.default_json(),
        current,
        bounds: def.bounds(),
        description: def.description().to_owned(),
        keywords: def
            .search_keywords()
            .iter()
            .map(|k| (*k).to_owned())
            .collect(),
        legacy: def.legacy().iter().map(|k| (*k).to_owned()).collect(),
        requires_restart: def.requires_restart(),
        secret: def.secret(),
        owner: EntryOwner::Base,
    }
}

/// Lists every advanced registry key with its metadata and current value.
#[must_use]
pub fn list(cfg: &ConfigService) -> Vec<AdvancedEntry> {
    let mut entries: Vec<AdvancedEntry> = registry::ALL_KEYS
        .iter()
        .copied()
        .filter(|def| def.advanced())
        .map(|def| entry_for(cfg, def))
        .collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

/// Normalizes a search term using legacy spelling parity
/// (`colour` -> `color`, `directory` -> `folder`).
#[must_use]
pub fn normalize_search_term(term: &str) -> String {
    term.to_lowercase()
        .replace("colour", "color")
        .replace("directory", "folder")
}

/// Searches advanced settings by tokens across display key, key, description,
/// keywords, and legacy aliases. Every whitespace-separated token must match.
#[must_use]
pub fn search(cfg: &ConfigService, query: &str) -> Vec<AdvancedEntry> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(normalize_search_term)
        .filter(|token| !token.is_empty())
        .collect();
    let entries = list(cfg);
    if tokens.is_empty() {
        return entries;
    }
    entries
        .into_iter()
        .filter(|entry| {
            let mut haystack = format!(
                "{} {} {} {}",
                entry.id, entry.display_key, entry.key, entry.description
            );
            for keyword in &entry.keywords {
                haystack.push(' ');
                haystack.push_str(keyword);
            }
            for legacy in &entry.legacy {
                haystack.push(' ');
                haystack.push_str(legacy);
            }
            let haystack = normalize_search_term(&haystack);
            tokens.iter().all(|token| haystack.contains(token.as_str()))
        })
        .collect()
}

fn resolve_key(
    namespace_or_interface: &str,
    key: &str,
) -> Result<&'static dyn ConfigKeyDef, ConfigError> {
    let namespace = registry::resolve_namespace_alias(namespace_or_interface)
        .ok_or_else(|| ConfigError::Namespace(namespace_or_interface.to_owned()))?;
    registry::lookup(namespace, key)
        .ok_or_else(|| ConfigError::UnknownKey(format!("{namespace}.{key}")))
}

/// Reads one advanced entry. Accepts namespace, simple interface name, or
/// legacy FQCN in `namespace_or_interface`.
pub fn get(
    cfg: &ConfigService,
    namespace_or_interface: &str,
    key: &str,
) -> Result<AdvancedEntry, ConfigError> {
    let def = resolve_key(namespace_or_interface, key)?;
    Ok(entry_for(cfg, def))
}

/// Sets one advanced entry from raw JSON, validating through the registry.
pub fn set(
    cfg: &ConfigService,
    namespace_or_interface: &str,
    key: &str,
    raw: Value,
) -> Result<ChangeOutcome, ConfigError> {
    let def = resolve_key(namespace_or_interface, key)?;
    cfg.set(def.namespace(), def.key(), raw)
}

/// Resets one advanced entry to its registered default.
pub fn reset(
    cfg: &ConfigService,
    namespace_or_interface: &str,
    key: &str,
) -> Result<ChangeOutcome, ConfigError> {
    let def = resolve_key(namespace_or_interface, key)?;
    cfg.reset(def.namespace(), def.key())
}
