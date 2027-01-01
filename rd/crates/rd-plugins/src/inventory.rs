//! Optional coverage reporting against the generated legacy plugin inventory
//! (`rd/plugins/inventory.json`). Missing or malformed files never panic.

use std::path::{Path, PathBuf};

use rd_plugin_api::PluginRegistry;
use serde::{Deserialize, Serialize};
use url::Url;

/// Total legacy plugin counts from the generated inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventorySummary {
    pub hosters: usize,
    pub decrypters: usize,
}

/// How many scanned legacy plugins currently match a registered built-in plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryCoverage {
    pub hosters_scanned: usize,
    pub hosters_covered: usize,
    pub decrypters_scanned: usize,
    pub decrypters_covered: usize,
}

#[derive(Debug, Deserialize)]
struct InventoryDoc {
    counts: InventorySummary,
    #[serde(default)]
    hosters: Vec<InventoryEntry>,
    #[serde(default)]
    decrypters: Vec<InventoryEntry>,
}

#[derive(Debug, Deserialize)]
struct InventoryEntry {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
}

impl InventoryEntry {
    fn hosts(&self) -> impl Iterator<Item = &str> {
        self.names
            .iter()
            .chain(self.domains.iter())
            .map(String::as_str)
    }
}

/// Default location of the generated inventory, relative to this crate.
pub fn inventory_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/inventory.json")
}

fn parse_doc(path: &Path) -> Option<InventoryDoc> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_doc_str(&raw)
}

fn parse_doc_str(raw: &str) -> Option<InventoryDoc> {
    serde_json::from_str(raw).ok()
}

/// Read and parse `path`; returns `None` when the file is missing or malformed.
pub fn load_inventory_summary(path: &Path) -> Option<InventorySummary> {
    parse_doc(path).map(|doc| doc.counts)
}

/// Compute coverage for `registry` from an inventory JSON document.
pub fn coverage_for(registry: &PluginRegistry, inventory_json: &str) -> Option<InventoryCoverage> {
    let doc = parse_doc_str(inventory_json)?;
    Some(coverage_from_doc(registry, &doc))
}

/// Compute coverage for `registry` using the default inventory path, if present.
pub fn inventory_coverage(registry: &PluginRegistry) -> Option<InventoryCoverage> {
    let doc = parse_doc(&inventory_path())?;
    Some(coverage_from_doc(registry, &doc))
}

fn coverage_from_doc(registry: &PluginRegistry, doc: &InventoryDoc) -> InventoryCoverage {
    let hosters_covered = doc
        .hosters
        .iter()
        .filter(|entry| {
            entry.hosts().any(|host| {
                let Some(url) = host_url(host, "") else {
                    return false;
                };
                registry
                    .host_plugin_for(&url)
                    .is_some_and(|plugin| plugin.id().as_str() != "hoster:directhttp")
            })
        })
        .count();
    let decrypters_covered = doc
        .decrypters
        .iter()
        .filter(|entry| {
            entry.hosts().any(|host| {
                let Some(url) = host_url(host, "probe") else {
                    return false;
                };
                !registry.decrypter_chain(&url).is_empty()
            })
        })
        .count();
    InventoryCoverage {
        hosters_scanned: doc.hosters.len(),
        hosters_covered,
        decrypters_scanned: doc.decrypters.len(),
        decrypters_covered,
    }
}

fn host_url(host: &str, path: &str) -> Option<Url> {
    let host = host.trim().trim_start_matches("*.").to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Url::parse(&format!("https://{host}/{path}")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_counts_configured_hosters_and_redirectors() {
        let json = r#"{
            "counts": {"hosters": 3, "decrypters": 2},
            "hosters": [
                {"names": ["apkadmin.com"], "domains": []},
                {"names": [], "domains": ["unknown-host.test"]},
                {"names": [], "domains": ["www.anafast.org"]}
            ],
            "decrypters": [
                {"names": ["bit.ly"], "domains": []},
                {"names": ["missing-redirector.test"], "domains": []}
            ]
        }"#;
        let coverage = coverage_for(&crate::registry(), json).expect("coverage");
        assert_eq!(coverage.hosters_scanned, 3);
        assert_eq!(coverage.hosters_covered, 2);
        assert_eq!(coverage.decrypters_scanned, 2);
        assert_eq!(coverage.decrypters_covered, 1);
    }

    #[test]
    fn missing_or_malformed_inventory_is_none() {
        assert!(load_inventory_summary(Path::new("/nonexistent/rd/inventory.json")).is_none());
        assert!(coverage_for(&crate::registry(), "not json").is_none());
    }

    #[test]
    fn generated_inventory_counts_match_entries_when_present() {
        let path = inventory_path();
        let Some(summary) = load_inventory_summary(&path) else {
            return;
        };
        assert!(summary.hosters > 0);
        assert!(summary.decrypters > 0);
        let coverage = inventory_coverage(&crate::registry()).expect("coverage");
        assert_eq!(coverage.hosters_scanned, summary.hosters);
        assert_eq!(coverage.decrypters_scanned, summary.decrypters);
        assert!(coverage.hosters_covered <= coverage.hosters_scanned);
        assert!(coverage.decrypters_covered <= coverage.decrypters_scanned);
    }
}
