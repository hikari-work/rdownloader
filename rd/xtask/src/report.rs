//! `cargo xtask crawler-report`: validate the tracked crawler catalog artifacts offline.
//!
//! Gates:
//! (a) inventory has 662 decrypters and the ledger accounts for exactly 662/662 scanned classes;
//! (b) every built-in/generated manifest URL pattern compiles with Rust `regex` or is covered by a
//!     bounded entry in `url-dialect-exceptions.json`;
//! (c) URL-corpus fixtures under `tests/fixtures/plugin_urls/` agree with resolved patterns and
//!     their valid/invalid cases pass;
//! (d) report counts by state/tier and pending count.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::corpus::{fixture_file_name, read_corpus, PluginCorpus};
use crate::dialect::{compiles, ExceptionFile};
use crate::inventory::Inventory;
use crate::ledger::Ledger;
use regex::Regex;

/// Expected number of `@DecrypterPlugin` classes in the legacy scan.
pub const EXPECTED_DECRYPTER_CLASSES: usize = 662;

/// Errors aborting the report before gate evaluation.
#[derive(Debug)]
pub enum ReportError {
    /// A required tracked artifact is missing or unreadable.
    Read {
        /// Artifact path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A tracked artifact failed JSON parsing.
    Json {
        /// Artifact path.
        path: PathBuf,
        /// Underlying parse error.
        source: serde_json::Error,
    },
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "failed reading {}: {source}", path.display()),
            Self::Json { path, source } => write!(f, "failed parsing {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for ReportError {}

/// Result of running all crawler-report gates.
#[derive(Debug, Default)]
pub struct CrawlerReport {
    /// Gates that failed; empty means success.
    pub failures: Vec<String>,
    /// Inventory decrypter classes.
    pub scanned: usize,
    /// Ledger state counts.
    pub native: usize,
    /// Ledger state counts.
    pub declarative: usize,
    /// Ledger state counts.
    pub wasm: usize,
    /// Ledger state counts.
    pub unsupported: usize,
    /// Pending (`pending:` reason) entries.
    pub pending: usize,
    /// Tier -> count.
    pub tiers: BTreeMap<String, usize>,
    /// Inventory URL patterns checked by gate (b).
    pub patterns_checked: usize,
    /// Patterns allowed via bounded exceptions.
    pub exception_covered: usize,
    /// Built-in native manifest URL patterns checked.
    pub builtin_patterns_checked: usize,
    /// Corpus fixture files checked.
    pub fixtures: usize,
    /// Valid/invalid cases exercised.
    pub cases: usize,
}

impl CrawlerReport {
    /// True when no gate failed.
    pub fn is_valid(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Runs all gates against tracked artifacts rooted at the repository containing `rd_root`.
pub fn run_crawler_report(rd_root: &Path) -> Result<CrawlerReport, ReportError> {
    let repo_root = rd_root.parent().unwrap_or(rd_root);
    let generated = repo_root.join("docs/rust-gpui/_generated");
    let inventory_path = generated.join("java-crawler-inventory.json");
    let ledger_path = generated.join("crawler-ledger.json");
    let exceptions_path = generated.join("url-dialect-exceptions.json");
    let fixtures_dir = rd_root.join("tests/fixtures/plugin_urls");

    let inventory: Inventory = read_json(&inventory_path)?;
    let ledger: Ledger = read_json(&ledger_path)?;
    let exceptions: ExceptionFile = read_json(&exceptions_path)?;

    let mut report = CrawlerReport::default();
    gate_inventory_and_ledger(&inventory, &ledger, &mut report);
    gate_patterns(&inventory, &exceptions, &mut report);
    gate_fixtures(&inventory, &ledger, &fixtures_dir, &mut report);
    gate_implemented_registration(&ledger, &fixtures_dir, &mut report);
    Ok(report)
}

/// Gate (e): implemented native/declarative entries have a registered manifest and URL corpus;
/// unsupported entries carry an explicit non-pending reason.
fn gate_implemented_registration(ledger: &Ledger, fixtures_dir: &Path, report: &mut CrawlerReport) {
    let manifest_ids: BTreeSet<String> = rd_plugins::builtin_manifests()
        .into_iter()
        .map(|manifest| manifest.id)
        .collect();
    for entry in &ledger.entries {
        match entry.state.as_str() {
            "native" | "declarative" => {
                if entry.reason.contains("abstract base") {
                    continue;
                }
                if !manifest_ids.contains(&entry.plugin_id) {
                    report.failures.push(format!(
                        "ledger {} is {} but no built-in manifest is registered",
                        entry.class, entry.state
                    ));
                }
                let fixture = fixtures_dir.join(fixture_file_name(&entry.plugin_id));
                if !fixture.is_file() {
                    report.failures.push(format!(
                        "ledger {} is {} but URL corpus fixture is missing",
                        entry.class, entry.state
                    ));
                }
            }
            "unsupported"
                if !entry.reason.starts_with("unsupported:")
                    || entry.reason.starts_with("pending:") =>
            {
                report.failures.push(format!(
                    "ledger {} unsupported reason must be permanent: {}",
                    entry.class, entry.reason
                ));
            }
            "unsupported" => {}
            _ => {}
        }
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, ReportError> {
    let raw = fs::read_to_string(path).map_err(|source| ReportError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&raw).map_err(|source| ReportError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn gate_inventory_and_ledger(inventory: &Inventory, ledger: &Ledger, report: &mut CrawlerReport) {
    report.scanned = inventory.decrypters.len();
    if inventory.schema != crate::inventory::CATALOG_SCHEMA {
        report.failures.push(format!(
            "inventory schema {} != {}",
            inventory.schema,
            crate::inventory::CATALOG_SCHEMA
        ));
    }
    if inventory.decrypters.len() != EXPECTED_DECRYPTER_CLASSES {
        report.failures.push(format!(
            "inventory decrypters {} != expected {}",
            inventory.decrypters.len(),
            EXPECTED_DECRYPTER_CLASSES
        ));
    }
    if inventory.counts.decrypters != inventory.decrypters.len() {
        report.failures.push(format!(
            "inventory counts.decrypters {} != {} records",
            inventory.counts.decrypters,
            inventory.decrypters.len()
        ));
    }
    if inventory.counts.decrypter_instances != inventory.decrypter_instances.len() {
        report.failures.push(format!(
            "inventory counts.decrypter_instances {} != {} records",
            inventory.counts.decrypter_instances,
            inventory.decrypter_instances.len()
        ));
    }

    let inventory_classes: BTreeSet<&str> = inventory
        .decrypters
        .iter()
        .map(|record| record.class.as_str())
        .collect();
    if inventory_classes.len() != inventory.decrypters.len() {
        report
            .failures
            .push("inventory has duplicate decrypter class records".to_string());
    }
    if ledger.schema != crate::ledger::LEDGER_SCHEMA {
        report.failures.push(format!(
            "ledger schema {} != {}",
            ledger.schema,
            crate::ledger::LEDGER_SCHEMA
        ));
    }

    for tier in 0..=4 {
        report.tiers.insert(tier.to_string(), 0);
    }
    let mut seen = BTreeMap::new();
    for entry in &ledger.entries {
        *seen.entry(entry.class.as_str()).or_insert(0usize) += 1;
        if !inventory_classes.contains(entry.class.as_str()) {
            report.failures.push(format!(
                "ledger has extra class not in inventory: {}",
                entry.class
            ));
        }
        let simple = entry.class.rsplit('.').next().unwrap_or(&entry.class);
        let expected_id = format!("decrypter:{simple}");
        if entry.plugin_id != expected_id {
            report.failures.push(format!(
                "ledger {} plugin_id {} != {}",
                entry.class, entry.plugin_id, expected_id
            ));
        }
        if entry.tier > 4 {
            report.failures.push(format!(
                "ledger {} invalid tier {}",
                entry.class, entry.tier
            ));
        }
        if !matches!(
            entry.state.as_str(),
            "native" | "declarative" | "wasm" | "unsupported"
        ) {
            report.failures.push(format!(
                "ledger {} invalid state {}",
                entry.class, entry.state
            ));
        }
        if entry.reason.trim().is_empty() {
            report
                .failures
                .push(format!("ledger {} empty reason", entry.class));
        }
        if entry.evidence.trim().is_empty() {
            report
                .failures
                .push(format!("ledger {} empty evidence", entry.class));
        }
        if entry.tier == 4 && entry.reason.trim() == "unresolved metadata" {
            report.failures.push(format!(
                "ledger {} uses unresolved metadata reason",
                entry.class
            ));
        }
        if entry.reason.starts_with("pending:") && entry.planned_slice.is_none() {
            report.failures.push(format!(
                "ledger {} pending reason without planned_slice",
                entry.class
            ));
        }
        if matches!(entry.state.as_str(), "native" | "declarative" | "wasm")
            && entry.reason.starts_with("pending:")
        {
            report.failures.push(format!(
                "ledger {} implemented state has pending reason",
                entry.class
            ));
        }
        match entry.state.as_str() {
            "declarative" => report.declarative += 1,
            "wasm" => report.wasm += 1,
            "unsupported" => report.unsupported += 1,
            _ => {}
        }
        if entry.reason.starts_with("pending:") {
            report.pending += 1;
        }
        *report.tiers.entry(entry.tier.to_string()).or_insert(0) += 1;
    }
    for (class, count) in &seen {
        if *count > 1 {
            report
                .failures
                .push(format!("ledger duplicate class {class} x{count}"));
        }
    }
    for class in &inventory_classes {
        if !seen.contains_key(class) {
            report
                .failures
                .push(format!("ledger missing scanned class {class}"));
        }
    }
    if ledger.entries.len() != EXPECTED_DECRYPTER_CLASSES {
        report.failures.push(format!(
            "ledger entries {} != expected {}",
            ledger.entries.len(),
            EXPECTED_DECRYPTER_CLASSES
        ));
    }
    let totals = &ledger.totals;
    if totals.classes != ledger.entries.len() {
        report.failures.push(format!(
            "ledger totals.classes {} != {} entries",
            totals.classes,
            ledger.entries.len()
        ));
    }
    if totals.unsupported != report.unsupported
        || totals.declarative != report.declarative
        || totals.wasm != report.wasm
        || totals.pending != report.pending
    {
        report
            .failures
            .push("ledger totals do not match entry counts".to_string());
    }
    let native_total = ledger
        .entries
        .iter()
        .filter(|entry| entry.state == "native")
        .count();
    if totals.native != native_total {
        report
            .failures
            .push("ledger totals.native does not match entry count".to_string());
    }
    report.native = native_total;
    if totals.by_tier != report.tiers {
        report
            .failures
            .push("ledger totals.by_tier does not match entry tiers".to_string());
    }
}

fn gate_patterns(inventory: &Inventory, exceptions: &ExceptionFile, report: &mut CrawlerReport) {
    if exceptions.schema != crate::dialect::EXCEPTION_SCHEMA {
        report.failures.push(format!(
            "exceptions schema {} != {}",
            exceptions.schema,
            crate::dialect::EXCEPTION_SCHEMA
        ));
    }
    let mut exception_keys = BTreeSet::new();
    for entry in &exceptions.exceptions {
        if entry.class.trim().is_empty()
            || entry.legacy_pattern.trim().is_empty()
            || entry.bounded_exception.trim().is_empty()
            || entry.feature.is_empty()
        {
            report
                .failures
                .push("exception entry has empty required field".to_string());
        }
        if !matches!(
            entry.strategy.as_str(),
            "rewrite" | "native-family-matcher" | "fancy-regex-allowlist"
        ) {
            report.failures.push(format!(
                "exception {} has invalid strategy {}",
                entry.class, entry.strategy
            ));
        }
        if entry.strategy == "rewrite" {
            match entry.rewritten_pattern.as_deref() {
                Some(rewritten) if compiles(rewritten) => {}
                Some(rewritten) => report.failures.push(format!(
                    "exception {} rewritten pattern does not compile: {rewritten}",
                    entry.class
                )),
                None => report.failures.push(format!(
                    "exception {} rewrite missing rewritten_pattern",
                    entry.class
                )),
            }
        }
        if entry.strategy == "native-family-matcher" && entry.family_matcher.is_none() {
            report.failures.push(format!(
                "exception {} native-family-matcher missing family_matcher",
                entry.class
            ));
        }
        if !exception_keys.insert((entry.class.clone(), entry.legacy_pattern.clone())) {
            report.failures.push(format!(
                "duplicate exception entry for {} {}",
                entry.class, entry.legacy_pattern
            ));
        }
    }

    for record in inventory.hosters.iter().chain(inventory.decrypters.iter()) {
        for rewrite in &record.url_rewrites {
            let covered = exceptions.exceptions.iter().any(|entry| {
                entry.class == record.class
                    && entry.legacy_pattern == rewrite.legacy
                    && entry.strategy == "rewrite"
                    && entry.rewritten_pattern.as_deref() == Some(rewrite.rewritten.as_str())
            });
            if !covered {
                report.failures.push(format!(
                    "missing rewrite exception for {} legacy pattern",
                    record.class
                ));
            }
        }
        for pattern in &record.urls {
            report.patterns_checked += 1;
            if pattern.is_empty() {
                // Degenerate legacy helper annotation (`urls = { "" }`): Rust regex compiles
                // an empty pattern; decrypter samples are skipped with an explicit ledger note.
                continue;
            }
            if compiles(pattern) {
                continue;
            }
            if crate::dialect::covered_by_exception(exceptions, record, pattern) {
                report.exception_covered += 1;
            } else {
                report.failures.push(format!(
                    "uncompilable pattern without bounded exception: {} :: {}",
                    record.class, pattern
                ));
            }
        }
    }

    // Built-in native manifests: every URL pattern must compile with Rust `regex`.
    for manifest in rd_plugins::builtin_manifests() {
        for pattern in &manifest.url_patterns {
            report.builtin_patterns_checked += 1;
            if let Err(err) = Regex::new(pattern) {
                report.failures.push(format!(
                    "built-in manifest {} uncompilable URL pattern: {err}",
                    manifest.id
                ));
            }
        }
    }
}

fn gate_fixtures(
    inventory: &Inventory,
    ledger: &Ledger,
    fixtures_dir: &Path,
    report: &mut CrawlerReport,
) {
    let ledger_by_class: BTreeMap<&str, &crate::ledger::LedgerEntry> = ledger
        .entries
        .iter()
        .map(|entry| (entry.class.as_str(), entry))
        .collect();
    let inventory_by_class: BTreeMap<&str, &crate::inventory::PluginRecord> = inventory
        .decrypters
        .iter()
        .map(|record| (record.class.as_str(), record))
        .collect();

    let fixtures = match read_corpus(fixtures_dir) {
        Ok(fixtures) => fixtures,
        Err(err) => {
            report
                .failures
                .push(format!("failed reading URL corpus fixtures: {err}"));
            return;
        }
    };
    let mut seen_classes = BTreeSet::new();
    for (file_name, corpus) in &fixtures {
        report.fixtures += 1;
        validate_corpus_file(
            file_name,
            corpus,
            &inventory_by_class,
            &ledger_by_class,
            report,
        );
        seen_classes.insert(corpus.class.clone());
    }
    for record in &inventory.decrypters {
        let resolvable = record.urls.iter().any(|pattern| !pattern.is_empty());
        if resolvable && !seen_classes.contains(&record.class) {
            let simple = record.class.rsplit('.').next().unwrap_or(&record.class);
            let expected = fixture_file_name(&format!("decrypter:{simple}"));
            report.failures.push(format!(
                "missing URL corpus fixture {expected} for resolvable class {}",
                record.class
            ));
        }
    }
}

fn validate_corpus_file(
    file_name: &str,
    corpus: &PluginCorpus,
    inventory_by_class: &BTreeMap<&str, &crate::inventory::PluginRecord>,
    ledger_by_class: &BTreeMap<&str, &crate::ledger::LedgerEntry>,
    report: &mut CrawlerReport,
) {
    if corpus.schema != crate::corpus::CORPUS_SCHEMA {
        report.failures.push(format!(
            "{file_name}: corpus schema {} != {}",
            corpus.schema,
            crate::corpus::CORPUS_SCHEMA
        ));
    }
    if file_name != fixture_file_name(&corpus.plugin_id) {
        report.failures.push(format!(
            "{file_name}: filename does not match plugin_id {}",
            corpus.plugin_id
        ));
    }
    let Some(record) = inventory_by_class.get(corpus.class.as_str()) else {
        report.failures.push(format!(
            "{file_name}: class {} not in inventory",
            corpus.class
        ));
        return;
    };
    let simple = corpus.class.rsplit('.').next().unwrap_or(&corpus.class);
    let expected_id = format!("decrypter:{simple}");
    if corpus.plugin_id != expected_id {
        report.failures.push(format!(
            "{file_name}: plugin_id {} != {expected_id}",
            corpus.plugin_id
        ));
    }
    if corpus.url_source != record.url_source {
        report.failures.push(format!(
            "{file_name}: url_source {} != inventory {}",
            corpus.url_source, record.url_source
        ));
    }
    if corpus.patterns.len() != record.urls.len() {
        report.failures.push(format!(
            "{file_name}: {} pattern cases != {} inventory patterns",
            corpus.patterns.len(),
            record.urls.len()
        ));
    }
    for (index, case) in corpus.patterns.iter().enumerate() {
        if case.index != index {
            report
                .failures
                .push(format!("{file_name}: case index {} != {index}", case.index));
        }
        let Some(inventory_pattern) = record.urls.get(index) else {
            report.failures.push(format!(
                "{file_name}: pattern index {index} not in inventory"
            ));
            continue;
        };
        if &case.pattern != inventory_pattern {
            report.failures.push(format!(
                "{file_name}: pattern index {index} differs from inventory"
            ));
            continue;
        }
        let Ok(regex) = Regex::new(&case.pattern) else {
            report.failures.push(format!(
                "{file_name}: pattern index {index} does not compile"
            ));
            continue;
        };
        let explain = ledger_by_class
            .get(corpus.class.as_str())
            .is_some_and(|entry| entry.reason.contains("fixture:"));
        if case.valid.is_empty() {
            match case.note.as_deref() {
                Some(note) if !note.is_empty() && explain => {}
                _ => report.failures.push(format!(
                    "{file_name}: pattern index {index} has no valid sample and no ledger note"
                )),
            }
        }
        if case.invalid.is_empty() {
            match case.note.as_deref() {
                Some(note) if !note.is_empty() && explain => {}
                _ => report.failures.push(format!(
                    "{file_name}: pattern index {index} has no invalid sample and no ledger note"
                )),
            }
        }
        for url in &case.valid {
            report.cases += 1;
            if !regex.is_match(url) {
                report.failures.push(format!(
                    "{file_name}: valid sample does not match pattern {index}: {url}"
                ));
            }
        }
        for url in &case.invalid {
            report.cases += 1;
            if regex.is_match(url) {
                report.failures.push(format!(
                    "{file_name}: invalid sample matches pattern {index}: {url}"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Inventory, InventoryCounts, PluginInstance, PluginRecord, SourceInfo};
    use std::fs;

    fn synthetic_inventory(classes: usize) -> Inventory {
        let mut decrypters = Vec::new();
        let mut instances = Vec::new();
        for index in 0..classes {
            let class = format!("jd.plugins.decrypter.Synthetic{index}");
            let pattern = format!("https?://host{index}\\.example/file/([0-9]+)");
            let plugin = format!("decrypter:Synthetic{index}");
            decrypters.push(PluginRecord {
                class: class.clone(),
                file: format!("decrypter/Synthetic{index}.java"),
                names: vec![format!("host{index}.example")],
                domains: vec![format!("host{index}.example")],
                interface_version: Some(3),
                revision: Some(index as u64 + 1),
                extends: Some("PluginForDecrypt".to_string()),
                annotation_line: 5,
                abstract_class: false,
                urls: vec![pattern.clone()],
                url_source: "generated".to_string(),
                url_builder: Some("getAnnotationUrls".to_string()),
                dependencies: Vec::new(),
                script_indicators: Vec::new(),
                captcha_indicators: Vec::new(),
                login_indicators: Vec::new(),
                drm_indicators: Vec::new(),
                password_indicators: Vec::new(),
                uses_br_get_page: false,
                instance_count: 1,
                fixture_note: None,
                family: None,
                url_rewrites: Vec::new(),
            });
            instances.push(PluginInstance {
                class,
                index: 0,
                name: format!("host{index}.example"),
                domains: vec![format!("host{index}.example")],
                pattern,
                url_source: "generated".to_string(),
            });
            let _ = plugin;
        }
        Inventory {
            schema: crate::inventory::CATALOG_SCHEMA,
            source: SourceInfo {
                root: "fixture".to_string(),
                file_count: classes,
                plugin_file_count: classes,
                revision_min: Some(1),
                revision_max: Some(classes as u64),
            },
            counts: InventoryCounts {
                hosters: 0,
                decrypters: classes,
                decrypter_instances: classes,
            },
            hosters: Vec::new(),
            decrypters,
            decrypter_instances: instances,
        }
    }

    fn write_synthetic_workspace(root: &Path) -> Inventory {
        let inventory = synthetic_inventory(EXPECTED_DECRYPTER_CLASSES);
        let generated = root.join("docs/rust-gpui/_generated");
        fs::create_dir_all(&generated).unwrap();
        let rd_root = root.join("rd");
        let fixtures_dir = rd_root.join("tests/fixtures/plugin_urls");
        fs::create_dir_all(&fixtures_dir).unwrap();
        let (fixtures, notes) = crate::corpus::generate_corpus(&inventory);
        crate::corpus::write_corpus(&fixtures, &fixtures_dir).unwrap();
        let ledger = crate::ledger::build_ledger(&inventory, &notes);
        let exceptions = crate::dialect::build_exceptions(&inventory);
        crate::inventory::write_inventory(
            &inventory,
            &generated.join("java-crawler-inventory.json"),
        )
        .unwrap();
        crate::ledger::write_ledger(&ledger, &generated.join("crawler-ledger.json")).unwrap();
        crate::dialect::write_exceptions(
            &exceptions,
            &generated.join("url-dialect-exceptions.json"),
        )
        .unwrap();
        inventory
    }

    #[test]
    fn passes_synthetic_workspace_and_catches_corrupt_ledger_and_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let inventory = write_synthetic_workspace(dir.path());
        let rd_root = dir.path().join("rd");
        let report = run_crawler_report(&rd_root).expect("report");
        assert!(report.is_valid(), "{:?}", report.failures);
        assert_eq!(report.scanned, EXPECTED_DECRYPTER_CLASSES);
        assert_eq!(report.fixtures, EXPECTED_DECRYPTER_CLASSES);
        assert_eq!(report.pending, 0);

        // Corrupt one fixture valid URL so gate (c) must fail.
        let fixture = rd_root.join("tests/fixtures/plugin_urls/decrypter%3ASynthetic0.json");
        let mut corpus: crate::corpus::PluginCorpus =
            serde_json::from_str(&fs::read_to_string(&fixture).unwrap()).unwrap();
        corpus.patterns[0].valid[0] = "https://wrong-host.example/nope".to_string();
        fs::write(&fixture, serde_json::to_string_pretty(&corpus).unwrap()).unwrap();
        let report = run_crawler_report(&rd_root).expect("report");
        assert!(!report.is_valid());
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("valid sample does not match")),
            "{:?}",
            report.failures
        );

        // Restore fixture, then drop one ledger entry so gate (a) must fail.
        let (fixtures, _) = crate::corpus::generate_corpus(&inventory);
        crate::corpus::write_corpus(&fixtures, &rd_root.join("tests/fixtures/plugin_urls"))
            .unwrap();
        let ledger_path = dir
            .path()
            .join("docs/rust-gpui/_generated/crawler-ledger.json");
        let mut ledger: crate::ledger::Ledger =
            serde_json::from_str(&fs::read_to_string(&ledger_path).unwrap()).unwrap();
        ledger.entries.pop();
        crate::ledger::write_ledger(&ledger, &ledger_path).unwrap();
        let report = run_crawler_report(&rd_root).expect("report");
        assert!(!report.is_valid());
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("ledger missing scanned class")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn tracked_catalog_artifacts_pass_all_gates() {
        let rd_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask crate lives under rd/");
        let report = run_crawler_report(rd_root).expect("tracked catalog artifacts readable");
        assert!(report.is_valid(), "{:?}", report.failures);
        assert_eq!(report.scanned, EXPECTED_DECRYPTER_CLASSES);
    }
}
