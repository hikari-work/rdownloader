//! Settings view-models: section list and the General panel bound to config
//! get/set through [`AppBackend`] (doc 16 §8).

use std::collections::BTreeMap;

use rd_core::ServiceError;
use serde_json::Value;

use crate::bridge::{AppBackend, UiCommand};
use crate::state::AppState;

/// One settings sidebar entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsSection {
    /// Stable section id used for persisted selection.
    pub id: &'static str,
    /// `rd-i18n` key for the section title.
    pub title_key: &'static str,
}

/// Sidebar sections in legacy order (doc 16 §8).
pub const SETTINGS_SECTIONS: &[SettingsSection] = &[
    SettingsSection {
        id: "general",
        title_key: "settings.section.general",
    },
    SettingsSection {
        id: "gui",
        title_key: "settings.section.gui",
    },
    SettingsSection {
        id: "captcha",
        title_key: "settings.section.captcha",
    },
    SettingsSection {
        id: "reconnect",
        title_key: "settings.section.reconnect",
    },
    SettingsSection {
        id: "extraction",
        title_key: "settings.section.extraction",
    },
    SettingsSection {
        id: "linkgrabber",
        title_key: "settings.section.linkgrabber",
    },
    SettingsSection {
        id: "packagizer",
        title_key: "settings.section.packagizer",
    },
    SettingsSection {
        id: "hoster",
        title_key: "settings.section.hoster",
    },
    SettingsSection {
        id: "plugins",
        title_key: "settings.section.plugins",
    },
    SettingsSection {
        id: "proxy",
        title_key: "settings.section.proxy",
    },
    SettingsSection {
        id: "advanced",
        title_key: "settings.section.advanced",
    },
    SettingsSection {
        id: "backup",
        title_key: "settings.section.backup",
    },
    SettingsSection {
        id: "myjd",
        title_key: "settings.section.myjd",
    },
    SettingsSection {
        id: "api",
        title_key: "settings.section.api",
    },
    SettingsSection {
        id: "extensions",
        title_key: "settings.section.extensions",
    },
];

/// Config namespace owned by the General settings panel.
pub const GENERAL_NAMESPACE: &str = "general";

/// Default value of a General config field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldDefault {
    /// Integer default.
    Int(i64),
    /// Boolean default.
    Bool(bool),
    /// String default.
    Str(&'static str),
}

impl FieldDefault {
    /// JSON value of the default.
    pub fn value(self) -> Value {
        match self {
            Self::Int(v) => Value::from(v),
            Self::Bool(v) => Value::from(v),
            Self::Str(s) => Value::from(s),
        }
    }
}

/// Input shape and validation range for a config field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigFieldKind {
    /// Integer with inclusive bounds.
    Int {
        /// Minimum accepted value.
        min: i64,
        /// Maximum accepted value.
        max: i64,
    },
    /// Byte size with inclusive bounds.
    Bytes {
        /// Minimum accepted value.
        min: i64,
        /// Maximum accepted value.
        max: i64,
    },
    /// Byte-per-second rate with inclusive bounds.
    BytesPerSec {
        /// Minimum accepted value.
        min: i64,
        /// Maximum accepted value.
        max: i64,
    },
    /// Boolean toggle.
    Bool,
    /// Free-form string.
    String,
    /// One of a fixed set of string values.
    Enum(&'static [&'static str]),
}

/// General settings field definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigFieldDef {
    /// Config key inside the `general` namespace.
    pub key: &'static str,
    /// `rd-i18n` key for the field label.
    pub title_key: &'static str,
    /// Input shape and validation.
    pub kind: ConfigFieldKind,
    /// Default value from contract §6.
    pub default: FieldDefault,
}

const IF_FILE_EXISTS_OPTIONS: &[&str] = &[
    "ASK_FOR_EACH_FILE",
    "OVERWRITE_FILE",
    "SKIP_FILE",
    "AUTO_RENAME",
];

/// General settings fields and defaults (contract §6, doc 17).
pub const GENERAL_FIELDS: &[ConfigFieldDef] = &[
    ConfigFieldDef {
        key: "MaxSimultaneDownloads",
        title_key: "settings.general.max_simultaneous",
        kind: ConfigFieldKind::Int { min: 1, max: 20 },
        default: FieldDefault::Int(3),
    },
    ConfigFieldDef {
        key: "MaxForcedDownloads",
        title_key: "settings.general.max_forced",
        kind: ConfigFieldKind::Int { min: 1, max: 40 },
        default: FieldDefault::Int(5),
    },
    ConfigFieldDef {
        key: "MaxSimultaneDownloadsPerHost",
        title_key: "settings.general.max_per_host",
        kind: ConfigFieldKind::Int { min: 1, max: 40 },
        default: FieldDefault::Int(1),
    },
    ConfigFieldDef {
        key: "MaxChunksPerFile",
        title_key: "settings.general.max_chunks",
        kind: ConfigFieldKind::Int { min: 1, max: 20 },
        default: FieldDefault::Int(1),
    },
    ConfigFieldDef {
        key: "MaxPluginRetries",
        title_key: "settings.general.max_retries",
        kind: ConfigFieldKind::Int { min: 0, max: 20 },
        default: FieldDefault::Int(3),
    },
    ConfigFieldDef {
        key: "ForcedFreeSpaceOnDisk",
        title_key: "settings.general.forced_free_space",
        kind: ConfigFieldKind::Bytes {
            min: 0,
            max: 1024 * 1024 * 1024 * 1024,
        },
        default: FieldDefault::Int(128 * 1024 * 1024),
    },
    ConfigFieldDef {
        key: "DownloadSpeedLimit",
        title_key: "settings.general.speed_limit",
        kind: ConfigFieldKind::BytesPerSec {
            min: 0,
            max: 1024 * 1024 * 1024,
        },
        default: FieldDefault::Int(51_200),
    },
    ConfigFieldDef {
        key: "PauseSpeed",
        title_key: "settings.general.pause_speed",
        kind: ConfigFieldKind::BytesPerSec {
            min: 0,
            max: 10 * 1024 * 1024,
        },
        default: FieldDefault::Int(10_240),
    },
    ConfigFieldDef {
        key: "LinkCheckThreads",
        title_key: "settings.general.linkcheck_threads",
        kind: ConfigFieldKind::Int { min: 1, max: 64 },
        default: FieldDefault::Int(4),
    },
    ConfigFieldDef {
        key: "CrawlerThreads",
        title_key: "settings.general.crawler_threads",
        kind: ConfigFieldKind::Int { min: 1, max: 64 },
        default: FieldDefault::Int(12),
    },
    ConfigFieldDef {
        key: "IfFileExistsAction",
        title_key: "settings.general.if_file_exists",
        kind: ConfigFieldKind::Enum(IF_FILE_EXISTS_OPTIONS),
        default: FieldDefault::Str("ASK_FOR_EACH_FILE"),
    },
    ConfigFieldDef {
        key: "DefaultDownloadFolder",
        title_key: "settings.general.download_folder",
        kind: ConfigFieldKind::String,
        default: FieldDefault::Str(""),
    },
];

/// Looks up a General field definition by key.
pub fn general_field(key: &str) -> Option<&'static ConfigFieldDef> {
    GENERAL_FIELDS.iter().find(|f| f.key == key)
}

/// Settings validation and dispatch errors.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// Key is not part of the General settings panel.
    #[error("unknown settings key: {0}")]
    UnknownKey(String),
    /// Value did not match the field type or bounds.
    #[error("invalid value for {key}: {reason_key}")]
    Invalid {
        /// Field key.
        key: &'static str,
        /// `rd-i18n` reason key.
        reason_key: &'static str,
    },
    /// Backend rejected the command.
    #[error("backend error: {0}")]
    Backend(#[from] ServiceError),
}

/// General settings panel model bound to config values.
#[derive(Clone, Debug, PartialEq)]
pub struct GeneralSettingsModel {
    values: BTreeMap<&'static str, Value>,
}

impl GeneralSettingsModel {
    /// Reads General values from a host snapshot, falling back to defaults.
    pub fn from_state(state: &AppState) -> Self {
        let mut values = BTreeMap::new();
        for def in GENERAL_FIELDS {
            let value = state
                .config_value(GENERAL_NAMESPACE, def.key)
                .cloned()
                .unwrap_or_else(|| def.default.value());
            values.insert(def.key, value);
        }
        Self { values }
    }

    /// Current value for a field key.
    pub fn value(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    /// All field values in definition order.
    pub fn values(&self) -> impl Iterator<Item = (&'static str, &Value)> {
        GENERAL_FIELDS
            .iter()
            .filter_map(|d| self.values.get(d.key).map(|v| (d.key, v)))
    }

    /// Validates a candidate value for a General field.
    pub fn validate(key: &'static str, value: &Value) -> Result<(), SettingsError> {
        let Some(def) = general_field(key) else {
            return Err(SettingsError::UnknownKey(key.to_owned()));
        };
        let invalid = |reason_key: &'static str| SettingsError::Invalid { key, reason_key };
        match def.kind {
            ConfigFieldKind::Int { min, max }
            | ConfigFieldKind::Bytes { min, max }
            | ConfigFieldKind::BytesPerSec { min, max } => {
                let Some(v) = value.as_i64() else {
                    return Err(invalid("settings.validation.invalid_value"));
                };
                if v < min || v > max {
                    return Err(invalid("settings.validation.out_of_range"));
                }
                Ok(())
            }
            ConfigFieldKind::Bool => {
                if value.is_boolean() {
                    Ok(())
                } else {
                    Err(invalid("settings.validation.invalid_value"))
                }
            }
            ConfigFieldKind::String => {
                if value.is_string() {
                    Ok(())
                } else {
                    Err(invalid("settings.validation.invalid_value"))
                }
            }
            ConfigFieldKind::Enum(options) => match value.as_str() {
                Some(s) if options.contains(&s) => Ok(()),
                _ => Err(invalid("settings.validation.invalid_value")),
            },
        }
    }

    /// Validates and sends `general.<key>` write through the backend.
    pub fn set(
        backend: &dyn AppBackend,
        key: &'static str,
        value: Value,
    ) -> Result<(), SettingsError> {
        Self::validate(key, &value)?;
        backend.send(UiCommand::SetConfig {
            namespace: GENERAL_NAMESPACE.to_owned(),
            key: key.to_owned(),
            value,
        })?;
        Ok(())
    }

    /// Sends a reset-to-default for `general.<key>`.
    pub fn reset(backend: &dyn AppBackend, key: &'static str) -> Result<(), SettingsError> {
        if general_field(key).is_none() {
            return Err(SettingsError::UnknownKey(key.to_owned()));
        }
        backend.send(UiCommand::ResetConfig {
            namespace: GENERAL_NAMESPACE.to_owned(),
            key: key.to_owned(),
        })?;
        Ok(())
    }

    /// Default value for `key`.
    pub fn default_value(key: &str) -> Option<Value> {
        general_field(key).map(|d| d.default.value())
    }
}

/// Maps a stored `IfFileExistsAction` string to the core enum.
pub fn if_file_exists_action(value: &str) -> Option<rd_core::IfFileExistsAction> {
    use rd_core::IfFileExistsAction as A;
    match value {
        "ASK_FOR_EACH_FILE" => Some(A::AskForEachFile),
        "OVERWRITE_FILE" => Some(A::OverwriteFile),
        "SKIP_FILE" => Some(A::SkipFile),
        "AUTO_RENAME" => Some(A::AutoRename),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;

    #[test]
    fn sections_mirror_legacy_order_and_keys_resolve() {
        let i18n = crate::i18n_keys::i18n();
        let ids: Vec<&str> = SETTINGS_SECTIONS.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            vec![
                "general",
                "gui",
                "captcha",
                "reconnect",
                "extraction",
                "linkgrabber",
                "packagizer",
                "hoster",
                "plugins",
                "proxy",
                "advanced",
                "backup",
                "myjd",
                "api",
                "extensions",
            ]
        );
        for section in SETTINGS_SECTIONS {
            assert_ne!(i18n.t(section.title_key), section.title_key);
        }
        for field in GENERAL_FIELDS {
            assert_ne!(i18n.t(field.title_key), field.title_key, "{}", field.key);
        }
    }

    #[test]
    fn general_model_reads_config_with_contract_defaults() {
        let state = fixture_state();
        let model = GeneralSettingsModel::from_state(&state);
        assert_eq!(model.value("MaxSimultaneDownloads"), Some(&Value::from(3)));
        assert_eq!(
            model.value("ForcedFreeSpaceOnDisk"),
            Some(&Value::from(128 * 1024 * 1024))
        );
        assert_eq!(
            model.value("IfFileExistsAction"),
            Some(&Value::from("ASK_FOR_EACH_FILE"))
        );
        assert_eq!(
            model.value("DefaultDownloadFolder"),
            Some(&Value::from("/downloads"))
        );
        assert_eq!(model.values().count(), GENERAL_FIELDS.len());
        assert_eq!(GENERAL_FIELDS.len(), 12);
    }

    #[test]
    fn validation_enforces_types_and_bounds() {
        assert!(GeneralSettingsModel::validate("MaxSimultaneDownloads", &Value::from(20)).is_ok());
        assert!(matches!(
            GeneralSettingsModel::validate("MaxSimultaneDownloads", &Value::from(21)),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.out_of_range",
                ..
            })
        ));
        assert!(matches!(
            GeneralSettingsModel::validate("MaxChunksPerFile", &Value::from(0)),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.out_of_range",
                ..
            })
        ));
        assert!(matches!(
            GeneralSettingsModel::validate("MaxPluginRetries", &Value::from("3")),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.invalid_value",
                ..
            })
        ));
        assert!(GeneralSettingsModel::validate("MaxPluginRetries", &Value::from(0)).is_ok());
        assert!(
            GeneralSettingsModel::validate("IfFileExistsAction", &Value::from("AUTO_RENAME"))
                .is_ok()
        );
        assert!(
            GeneralSettingsModel::validate("IfFileExistsAction", &Value::from("NOPE")).is_err()
        );
        assert!(matches!(
            GeneralSettingsModel::validate("NoSuchKey", &Value::from(1)),
            Err(SettingsError::UnknownKey(_))
        ));
    }

    #[test]
    fn set_and_reset_send_typed_commands_to_backend() {
        let backend = crate::bridge::InMemoryBackend::fixture();
        GeneralSettingsModel::set(&backend, "MaxSimultaneDownloads", Value::from(5))
            .expect("valid set");
        assert_eq!(
            backend.sent_commands(),
            vec![UiCommand::SetConfig {
                namespace: "general".into(),
                key: "MaxSimultaneDownloads".into(),
                value: Value::from(5)
            }]
        );
        let err = GeneralSettingsModel::set(&backend, "MaxChunksPerFile", Value::from(99));
        assert!(err.is_err());
        assert_eq!(backend.sent_commands().len(), 1, "invalid value not sent");
        GeneralSettingsModel::reset(&backend, "MaxChunksPerFile").expect("reset");
        assert_eq!(
            backend.sent_commands().last(),
            Some(&UiCommand::ResetConfig {
                namespace: "general".into(),
                key: "MaxChunksPerFile".into()
            })
        );
        assert!(matches!(
            GeneralSettingsModel::reset(&backend, "Unknown"),
            Err(SettingsError::UnknownKey(_))
        ));
        assert_eq!(
            GeneralSettingsModel::default_value("MaxSimultaneDownloads"),
            Some(Value::from(3))
        );
    }

    #[test]
    fn if_file_exists_maps_to_core_enum() {
        use rd_core::IfFileExistsAction as A;
        assert_eq!(
            if_file_exists_action("ASK_FOR_EACH_FILE"),
            Some(A::AskForEachFile)
        );
        assert_eq!(
            if_file_exists_action("OVERWRITE_FILE"),
            Some(A::OverwriteFile)
        );
        assert_eq!(if_file_exists_action("SKIP_FILE"), Some(A::SkipFile));
        assert_eq!(if_file_exists_action("AUTO_RENAME"), Some(A::AutoRename));
        assert_eq!(if_file_exists_action("x"), None);
    }
}
