//! Advanced settings searchable table model (doc 16 §8).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::bridge::AppBackend;
use crate::state::AppState;
use crate::views::settings::{
    all_fields, EditorKind, SettingsError, SettingsFieldDef, SettingsFieldKind, SettingsModel,
};

/// Debounce before an advanced-settings search is applied (doc 16 §8).
pub const ADVANCED_SEARCH_DEBOUNCE_MS: i64 = 150;
/// Mask shown for non-empty secret values.
pub const SECRET_MASK: &str = "********";

/// Legacy simple interface name for a config namespace.
///
/// Technical identifier shown in `<Interface>.<Key>`; never translated.
pub fn interface_simple_name(namespace: &'static str) -> &'static str {
    match namespace {
        "general" => "GeneralSettings",
        "gui" => "GraphicalUserInterfaceSettings",
        "captcha" => "CaptchaSettings",
        "reconnect" => "ReconnectConfig",
        "extraction" => "ExtractionConfig",
        "linkgrabber" => "LinkGrabberSettings",
        "linkfilter" => "LinkFilterSettings",
        "packagizer" => "PackagizerSettings",
        "accounts" => "AccountSettings",
        "proxy" => "InternetConnectionSettings",
        "myjdownloader" => "MyJDownloaderSettings",
        "api" => "RemoteAPIConfig",
        other => other,
    }
}

/// Lowercases and applies the legacy spelling normalization
/// (`colour` → `color`, `directory` → `folder`).
pub fn normalize_search_text(text: &str) -> String {
    text.to_lowercase()
        .replace("colour", "color")
        .replace("directory", "folder")
}

/// Normalized non-empty search tokens. Empty or punctuation-only queries yield
/// no tokens, which matches every row.
pub fn search_tokens(query: &str) -> Vec<String> {
    normalize_search_text(query)
        .split_whitespace()
        .filter(|token| token.chars().any(char::is_alphanumeric))
        .map(str::to_owned)
        .collect()
}

/// Text shown for a value in the table; secrets are masked.
pub fn display_value(value: &Value, kind: SettingsFieldKind) -> String {
    if kind.is_secret() {
        let empty = match value {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            _ => false,
        };
        return if empty {
            String::new()
        } else {
            SECRET_MASK.to_owned()
        };
    }
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One row of the advanced-settings table.
#[derive(Clone, Debug, PartialEq)]
pub struct AdvancedRow {
    /// Field definition (namespace, key, title key, kind, default, editor).
    pub field: SettingsFieldDef,
    /// Legacy interface simple name for the namespace.
    pub interface: &'static str,
    /// Legacy display id `<Interface>.<Key>`.
    pub display_key: String,
    /// Current value read from [`AppState`], or the field default.
    pub value: Value,
    /// Display-formatted current value; secrets masked.
    pub value_display: String,
    /// Default value.
    pub default: Value,
    /// Display-formatted default value; secrets masked.
    pub default_display: String,
    /// True when the current value equals the default.
    pub is_default: bool,
    search_text: String,
}

impl AdvancedRow {
    /// Config namespace.
    pub fn namespace(&self) -> &'static str {
        self.field.namespace
    }

    /// Config key.
    pub fn key(&self) -> &'static str {
        self.field.key
    }

    /// `rd-i18n` key for the row label.
    pub fn title_key(&self) -> &'static str {
        self.field.title_key
    }

    /// Input shape and validation.
    pub fn kind(&self) -> SettingsFieldKind {
        self.field.kind
    }

    /// Editor control for the value.
    pub fn editor(&self) -> EditorKind {
        self.field.editor
    }

    /// True when changing the value needs a restart.
    pub fn requires_restart(&self) -> bool {
        self.field.requires_restart
    }

    /// Reset action is available when the value differs from the default.
    pub fn can_reset(&self) -> bool {
        !self.is_default
    }

    /// Validates a candidate value against the field definition.
    pub fn validate(&self, value: &Value) -> Result<(), SettingsError> {
        self.field.validate_value(value)
    }

    /// Validates and sends a config write for this row.
    pub fn set(&self, backend: &dyn AppBackend, value: Value) -> Result<(), SettingsError> {
        SettingsModel::set(backend, self.field.namespace, self.field.key, value)
    }

    /// Sends a reset-to-default for this row.
    pub fn reset(&self, backend: &dyn AppBackend) -> Result<(), SettingsError> {
        SettingsModel::reset(backend, self.field.namespace, self.field.key)
    }

    fn matches(&self, tokens: &[String]) -> bool {
        tokens
            .iter()
            .all(|token| self.search_text.contains(token.as_str()))
    }
}

/// Rows of one interface/namespace group.
#[derive(Clone, Debug, PartialEq)]
pub struct AdvancedGroup {
    /// Config namespace shared by every row.
    pub namespace: &'static str,
    /// Legacy interface simple name shown as the group header.
    pub interface: &'static str,
    /// Matching rows in key order.
    pub rows: Vec<AdvancedRow>,
}

#[derive(Clone, Debug)]
struct PendingSearch {
    text: String,
    deadline_ms: i64,
}

/// Searchable advanced-settings table model.
#[derive(Clone, Debug)]
pub struct AdvancedSettingsModel {
    rows: Vec<AdvancedRow>,
    applied_query: String,
    pending: Option<PendingSearch>,
}

impl AdvancedSettingsModel {
    /// Builds the table from every field definition in `settings.rs`,
    /// reading current values from the snapshot config.
    pub fn from_state(state: &AppState) -> Self {
        let mut rows: Vec<AdvancedRow> = all_fields()
            .into_iter()
            .map(|field| {
                let interface = interface_simple_name(field.namespace);
                let default = field.default_value();
                let value = state
                    .config_value(field.namespace, field.key)
                    .cloned()
                    .unwrap_or_else(|| default.clone());
                let value_display = display_value(&value, field.kind);
                let default_display = display_value(&default, field.kind);
                let display_key = format!("{interface}.{}", field.key);
                let search_text = normalize_search_text(&format!(
                    "{display_key} {} {} {} {}",
                    field.namespace,
                    interface,
                    field.title_key,
                    field.keywords.join(" ")
                ));
                AdvancedRow {
                    field,
                    interface,
                    display_key,
                    is_default: value == default,
                    value,
                    value_display,
                    default,
                    default_display,
                    search_text,
                }
            })
            .collect();
        rows.sort_by(|a, b| (a.interface, a.field.key).cmp(&(b.interface, b.field.key)));
        Self {
            rows,
            applied_query: String::new(),
            pending: None,
        }
    }

    /// All rows in grouped order.
    pub fn rows(&self) -> &[AdvancedRow] {
        &self.rows
    }

    /// Total number of rows before filtering.
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Looks up a row by namespace and key.
    pub fn row(&self, namespace: &str, key: &str) -> Option<&AdvancedRow> {
        self.rows
            .iter()
            .find(|row| row.field.namespace == namespace && row.field.key == key)
    }

    /// Records typed search text and schedules it to apply after the debounce.
    pub fn input(&mut self, text: impl Into<String>, now_ms: i64) {
        self.pending = Some(PendingSearch {
            text: text.into(),
            deadline_ms: now_ms + ADVANCED_SEARCH_DEBOUNCE_MS,
        });
    }

    /// Deadline of the pending debounced search, if any.
    pub fn next_deadline_ms(&self) -> Option<i64> {
        self.pending.as_ref().map(|pending| pending.deadline_ms)
    }

    /// True while a debounced query waits to be applied.
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Applies the pending query when `now_ms` reached its deadline.
    pub fn apply_due(&mut self, now_ms: i64) -> bool {
        match &self.pending {
            Some(pending) if now_ms >= pending.deadline_ms => self.apply_pending(),
            _ => false,
        }
    }

    /// Applies the pending query immediately (focus loss, Enter).
    pub fn apply_pending(&mut self) -> bool {
        let Some(pending) = self.pending.take() else {
            return false;
        };
        self.applied_query = pending.text;
        true
    }

    /// Applies a query immediately and clears any pending debounce.
    pub fn apply_query(&mut self, query: &str) {
        self.pending = None;
        self.applied_query = query.to_owned();
    }

    /// Query currently used for filtering.
    pub fn applied_query(&self) -> &str {
        &self.applied_query
    }

    /// Normalized tokens of the applied query.
    pub fn tokens(&self) -> Vec<String> {
        search_tokens(&self.applied_query)
    }

    /// True while a non-empty search filters the table.
    pub fn is_filtered(&self) -> bool {
        !self.tokens().is_empty()
    }

    /// Rows matching the applied query, in grouped order.
    ///
    /// Empty or invalid (punctuation-only) queries show every row.
    pub fn filtered_rows(&self) -> Vec<&AdvancedRow> {
        let tokens = self.tokens();
        if tokens.is_empty() {
            self.rows.iter().collect()
        } else {
            self.rows
                .iter()
                .filter(|row| row.matches(&tokens))
                .collect()
        }
    }

    /// Number of rows matching the applied query.
    pub fn match_count(&self) -> usize {
        self.filtered_rows().len()
    }

    /// Matching rows grouped by interface/namespace in namespace order.
    pub fn groups(&self) -> Vec<AdvancedGroup> {
        let mut groups: BTreeMap<&'static str, AdvancedGroup> = BTreeMap::new();
        for row in self.filtered_rows() {
            let group = groups
                .entry(row.field.namespace)
                .or_insert_with(|| AdvancedGroup {
                    namespace: row.field.namespace,
                    interface: row.interface,
                    rows: Vec::new(),
                });
            group.rows.push(row.clone());
        }
        groups.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{fixture_state, InMemoryBackend, UiCommand};

    #[test]
    fn normalization_is_case_insensitive_and_maps_legacy_spelling() {
        assert_eq!(normalize_search_text("Colour"), "color");
        assert_eq!(normalize_search_text("DIRECTORY"), "folder");
        assert_eq!(
            normalize_search_text("Colour Directory Theme"),
            "color folder theme"
        );
        assert_eq!(search_tokens("  "), Vec::<String>::new());
        assert_eq!(search_tokens("---!!!"), Vec::<String>::new());
        assert_eq!(search_tokens("Colour  port"), vec!["color", "port"]);
    }

    #[test]
    fn empty_and_invalid_search_show_all_rows() {
        let state = fixture_state();
        let mut model = AdvancedSettingsModel::from_state(&state);
        let total = model.row_count();
        assert_eq!(total, all_fields().len());
        assert_eq!(model.match_count(), total);
        model.apply_query("");
        assert_eq!(model.match_count(), total);
        assert!(!model.is_filtered());
        model.apply_query("   ");
        assert_eq!(model.match_count(), total);
        model.apply_query("!!!***");
        assert_eq!(model.match_count(), total);
        let groups = model.groups();
        assert!(groups.iter().all(|group| !group.rows.is_empty()));
        assert_eq!(groups.iter().map(|g| g.rows.len()).sum::<usize>(), total);
    }

    #[test]
    fn keyword_normalization_finds_rows() {
        let state = fixture_state();
        let mut model = AdvancedSettingsModel::from_state(&state);
        let by_color = {
            model.apply_query("colour");
            model.match_count()
        };
        model.apply_query("COLOR");
        assert_eq!(model.match_count(), by_color);
        assert!(by_color > 0);
        model.apply_query("colour");
        assert!(model
            .filtered_rows()
            .iter()
            .any(|row| row.field.namespace == "gui" && row.field.key == "theme"));
        model.apply_query("directory");
        assert!(model.filtered_rows().iter().any(
            |row| row.field.namespace == "general" && row.field.key == "DefaultDownloadFolder"
        ));
        model.apply_query("port");
        assert!(model
            .filtered_rows()
            .iter()
            .any(|row| row.field.key == "RemoteAPIPort"));
        assert!(model
            .filtered_rows()
            .iter()
            .any(|row| row.field.key == "CNL2Port"));
        model.apply_query("nonexistent-keyword-xyz");
        assert_eq!(model.match_count(), 0);
        assert!(model.groups().is_empty());
    }

    #[test]
    fn rows_group_by_interface_in_stable_order() {
        let state = fixture_state();
        let model = AdvancedSettingsModel::from_state(&state);
        let groups = model.groups();
        assert!(groups.len() > 1);
        let mut namespaces: Vec<&str> = groups.iter().map(|g| g.namespace).collect();
        let sorted = {
            let mut s = namespaces.clone();
            s.sort_unstable();
            s
        };
        assert_eq!(namespaces, sorted, "groups sorted by namespace");
        namespaces.dedup();
        for group in &groups {
            assert_eq!(group.interface, interface_simple_name(group.namespace));
            assert!(!group.rows.is_empty());
            for row in &group.rows {
                assert_eq!(row.field.namespace, group.namespace);
                assert!(row.display_key.starts_with(group.interface));
                assert!(row.display_key.ends_with(row.field.key));
            }
        }
        assert_eq!(
            interface_simple_name("gui"),
            "GraphicalUserInterfaceSettings"
        );
        assert_eq!(interface_simple_name("general"), "GeneralSettings");
        assert_eq!(
            model
                .row("general", "MaxSimultaneDownloads")
                .map(|r| r.display_key.as_str()),
            Some("GeneralSettings.MaxSimultaneDownloads")
        );
    }

    #[test]
    fn values_and_restart_flags_come_from_state_and_defs() {
        let mut state = fixture_state();
        state
            .config
            .insert("gui.title_pattern".into(), Value::from("custom"));
        state.config.insert(
            "gui.password_protection_hash".into(),
            Value::from("secret-hash"),
        );
        let model = AdvancedSettingsModel::from_state(&state);
        let title = model.row("gui", "title_pattern").expect("title pattern");
        assert_eq!(title.value, Value::from("custom"));
        assert_eq!(title.value_display, "custom");
        assert_eq!(
            title.default_display,
            "RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|"
        );
        assert!(!title.is_default);
        assert!(title.can_reset());
        assert_eq!(title.editor(), EditorKind::Text);
        assert!(!title.requires_restart());
        let hash = model
            .row("gui", "password_protection_hash")
            .expect("hash row");
        assert_eq!(hash.value_display, SECRET_MASK);
        assert_eq!(hash.default_display, "");
        assert_eq!(hash.editor(), EditorKind::Password);
        let retries = model
            .row("general", "MaxPluginRetries")
            .expect("retries row");
        assert!(retries.requires_restart());
        assert!(!model
            .row("general", "MaxSimultaneDownloads")
            .expect("max downloads")
            .requires_restart());
        assert!(model
            .row("api", "RemoteAPIPort")
            .expect("api port")
            .requires_restart());
        assert!(model
            .row("myjdownloader", "ServerHost")
            .expect("myjd host")
            .requires_restart());
        assert_eq!(
            model.row("gui", "theme").expect("theme").editor(),
            EditorKind::Enum
        );
        assert!(model.row("gui", "theme").expect("theme").is_default);
        assert!(!model.row("gui", "theme").expect("theme").can_reset());
    }

    #[test]
    fn row_set_and_reset_dispatch_through_settings_model() {
        let backend = InMemoryBackend::fixture();
        let model = AdvancedSettingsModel::from_state(&backend.snapshot());
        let remote = model.row("api", "RemoteAPIPort").expect("api port");
        assert!(remote.set(&backend, Value::from(0)).is_err());
        assert!(backend.sent_commands().is_empty(), "invalid not sent");
        remote.set(&backend, Value::from(4000)).expect("valid set");
        assert_eq!(
            backend.sent_commands(),
            vec![UiCommand::SetConfig {
                namespace: "api".into(),
                key: "RemoteAPIPort".into(),
                value: Value::from(4000),
            }]
        );
        remote.reset(&backend).expect("reset");
        assert_eq!(
            backend.sent_commands().last(),
            Some(&UiCommand::ResetConfig {
                namespace: "api".into(),
                key: "RemoteAPIPort".into(),
            })
        );
    }

    #[test]
    fn debounce_applies_query_after_150ms() {
        let state = fixture_state();
        let mut model = AdvancedSettingsModel::from_state(&state);
        let total = model.row_count();
        model.input("port", 1_000);
        assert!(model.is_pending());
        assert_eq!(model.next_deadline_ms(), Some(1_150));
        assert!(!model.apply_due(1_149));
        assert_eq!(model.applied_query(), "");
        assert_eq!(model.match_count(), total);
        assert!(model.apply_due(1_150));
        assert_eq!(model.applied_query(), "port");
        assert!(!model.is_pending());
        assert!(model.match_count() < total);
        // Retrying resets the deadline.
        model.input("colour", 2_000);
        model.input("theme", 2_050);
        assert_eq!(model.next_deadline_ms(), Some(2_200));
        assert!(!model.apply_due(2_199));
        assert!(model.apply_due(2_200));
        assert_eq!(model.applied_query(), "theme");
        // Immediate apply clears any pending debounce.
        model.input("port", 3_000);
        model.apply_query("colour");
        assert!(!model.is_pending());
        assert_eq!(model.applied_query(), "colour");
        assert!(model.match_count() > 0);
    }
}
