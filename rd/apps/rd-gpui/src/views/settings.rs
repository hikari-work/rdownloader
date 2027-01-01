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
    /// Legacy icon key for the sidebar entry.
    pub icon_key: &'static str,
}

/// Sidebar sections in legacy order (doc 16 §8).
pub const SETTINGS_SECTIONS: &[SettingsSection] = &[
    SettingsSection {
        id: "general",
        title_key: "settings.section.general",
        icon_key: "settings",
    },
    SettingsSection {
        id: "reconnect",
        title_key: "settings.section.reconnect",
        icon_key: "reconnect",
    },
    SettingsSection {
        id: "proxy",
        title_key: "settings.section.proxy",
        icon_key: "proxy_rotate",
    },
    SettingsSection {
        id: "hoster",
        title_key: "settings.section.hoster",
        icon_key: "premium",
    },
    SettingsSection {
        id: "basicauth",
        title_key: "settings.section.basicauth",
        icon_key: "basicauth",
    },
    SettingsSection {
        id: "plugins",
        title_key: "settings.section.plugins",
        icon_key: "plugin",
    },
    SettingsSection {
        id: "captcha",
        title_key: "settings.section.captcha",
        icon_key: "ocr",
    },
    SettingsSection {
        id: "gui",
        title_key: "settings.section.gui",
        icon_key: "gui",
    },
    SettingsSection {
        id: "bubble",
        title_key: "settings.section.bubble",
        icon_key: "bubble",
    },
    SettingsSection {
        id: "myjd",
        title_key: "settings.section.myjd",
        icon_key: "logo/myjdownloader",
    },
    SettingsSection {
        id: "linkgrabber",
        title_key: "settings.section.linkgrabber",
        icon_key: "linkgrabber",
    },
    SettingsSection {
        id: "packagizer",
        title_key: "settings.section.packagizer",
        icon_key: "packagizer",
    },
    SettingsSection {
        id: "extraction",
        title_key: "settings.section.extraction",
        icon_key: "extract",
    },
    SettingsSection {
        id: "tray",
        title_key: "settings.section.tray",
        icon_key: "minimize",
    },
    SettingsSection {
        id: "advanced",
        title_key: "settings.section.advanced",
        icon_key: "advancedConfig",
    },
    SettingsSection {
        id: "extensions",
        title_key: "settings.section.extensions",
        icon_key: "extension",
    },
    SettingsSection {
        id: "backup",
        title_key: "settings.section.backup",
        icon_key: "backup",
    },
    SettingsSection {
        id: "api",
        title_key: "settings.section.api",
        icon_key: "server",
    },
];

/// Config namespace owned by the General settings panel.
pub const GENERAL_NAMESPACE: &str = "general";

/// Default value of a config field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldDefault {
    /// Integer default.
    Int(i64),
    /// Boolean default.
    Bool(bool),
    /// String default.
    Str(&'static str),
    /// Static JSON literal default for list and object fields.
    Json(&'static str),
}

impl FieldDefault {
    /// JSON value of the default.
    pub fn value(self) -> Value {
        match self {
            Self::Int(v) => Value::from(v),
            Self::Bool(v) => Value::from(v),
            Self::Str(s) => Value::from(s),
            Self::Json(raw) => serde_json::from_str(raw).expect("static JSON default parses"),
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
    /// True when changing the value needs a restart.
    pub requires_restart: bool,
    /// Extra advanced-settings search keywords.
    pub keywords: &'static [&'static str],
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
        requires_restart: false,
        keywords: &["downloads", "parallel", "concurrent", "slots"],
    },
    ConfigFieldDef {
        key: "MaxForcedDownloads",
        title_key: "settings.general.max_forced",
        kind: ConfigFieldKind::Int { min: 1, max: 40 },
        default: FieldDefault::Int(5),
        requires_restart: false,
        keywords: &["forced", "slots", "downloads"],
    },
    ConfigFieldDef {
        key: "MaxSimultaneDownloadsPerHost",
        title_key: "settings.general.max_per_host",
        kind: ConfigFieldKind::Int { min: 1, max: 40 },
        default: FieldDefault::Int(1),
        requires_restart: false,
        keywords: &["host", "parallel", "downloads"],
    },
    ConfigFieldDef {
        key: "MaxChunksPerFile",
        title_key: "settings.general.max_chunks",
        kind: ConfigFieldKind::Int { min: 1, max: 20 },
        default: FieldDefault::Int(1),
        requires_restart: false,
        keywords: &["chunks", "segments", "file"],
    },
    ConfigFieldDef {
        key: "MaxPluginRetries",
        title_key: "settings.general.max_retries",
        kind: ConfigFieldKind::Int { min: 0, max: 20 },
        default: FieldDefault::Int(3),
        requires_restart: true,
        keywords: &["retries", "plugin", "attempts"],
    },
    ConfigFieldDef {
        key: "ForcedFreeSpaceOnDisk",
        title_key: "settings.general.forced_free_space",
        kind: ConfigFieldKind::Bytes {
            min: 0,
            max: 1024 * 1024 * 1024 * 1024,
        },
        default: FieldDefault::Int(128 * 1024 * 1024),
        requires_restart: false,
        keywords: &["disk", "space", "reserve", "free space"],
    },
    ConfigFieldDef {
        key: "DownloadSpeedLimit",
        title_key: "settings.general.speed_limit",
        kind: ConfigFieldKind::BytesPerSec {
            min: 0,
            max: 1024 * 1024 * 1024,
        },
        default: FieldDefault::Int(51_200),
        requires_restart: false,
        keywords: &["speed", "limit", "bandwidth", "throttle"],
    },
    ConfigFieldDef {
        key: "PauseSpeed",
        title_key: "settings.general.pause_speed",
        kind: ConfigFieldKind::BytesPerSec {
            min: 0,
            max: 10 * 1024 * 1024,
        },
        default: FieldDefault::Int(10_240),
        requires_restart: false,
        keywords: &["speed", "pause", "slow"],
    },
    ConfigFieldDef {
        key: "LinkCheckThreads",
        title_key: "settings.general.linkcheck_threads",
        kind: ConfigFieldKind::Int { min: 1, max: 64 },
        default: FieldDefault::Int(4),
        requires_restart: true,
        keywords: &["linkcheck", "threads", "workers"],
    },
    ConfigFieldDef {
        key: "CrawlerThreads",
        title_key: "settings.general.crawler_threads",
        kind: ConfigFieldKind::Int { min: 1, max: 64 },
        default: FieldDefault::Int(12),
        requires_restart: true,
        keywords: &["crawler", "threads", "workers"],
    },
    ConfigFieldDef {
        key: "IfFileExistsAction",
        title_key: "settings.general.if_file_exists",
        kind: ConfigFieldKind::Enum(IF_FILE_EXISTS_OPTIONS),
        default: FieldDefault::Str("ASK_FOR_EACH_FILE"),
        requires_restart: false,
        keywords: &["exists", "overwrite", "rename", "skip", "file"],
    },
    ConfigFieldDef {
        key: "DefaultDownloadFolder",
        title_key: "settings.general.download_folder",
        kind: ConfigFieldKind::String,
        default: FieldDefault::Str(""),
        requires_restart: false,
        keywords: &["download", "folder", "directory", "path"],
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
    /// Key is not registered in any settings panel.
    #[error("unknown settings field: {namespace}.{key}")]
    UnknownField {
        /// Config namespace.
        namespace: String,
        /// Config key.
        key: String,
    },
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

/// Input shape and validation for a settings field in any panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsFieldKind {
    /// Checkbox boolean.
    Bool,
    /// Toggle switch boolean.
    Toggle,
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
    /// Free-form string.
    String,
    /// One of a fixed set of string values.
    Enum(&'static [&'static str]),
    /// Secret string; masked in tables and editors.
    Secret,
    /// Arbitrary JSON list or object stored as a value.
    Value,
}

impl SettingsFieldKind {
    /// Validates `value`; returns the `rd-i18n` reason key on failure.
    pub fn validate(self, value: &Value) -> Result<(), &'static str> {
        const INVALID: &str = "settings.validation.invalid_value";
        const OUT_OF_RANGE: &str = "settings.validation.out_of_range";
        match self {
            Self::Bool | Self::Toggle => {
                if value.is_boolean() {
                    Ok(())
                } else {
                    Err(INVALID)
                }
            }
            Self::Int { min, max } | Self::Bytes { min, max } | Self::BytesPerSec { min, max } => {
                let Some(v) = value.as_i64() else {
                    return Err(INVALID);
                };
                if v < min || v > max {
                    return Err(OUT_OF_RANGE);
                }
                Ok(())
            }
            Self::String | Self::Secret => {
                if value.is_string() {
                    Ok(())
                } else {
                    Err(INVALID)
                }
            }
            Self::Enum(options) => match value.as_str() {
                Some(s) if options.contains(&s) => Ok(()),
                _ => Err(INVALID),
            },
            Self::Value => {
                if value.is_null() {
                    Err(INVALID)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// True when the value is masked in display.
    pub fn is_secret(self) -> bool {
        matches!(self, Self::Secret)
    }
}

/// Editor control used to render a field in the settings panels and the
/// advanced-settings table (doc 16 §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditorKind {
    /// Checkbox.
    Checkbox,
    /// Toggle switch.
    Toggle,
    /// Numeric spinner clamped to the field bounds.
    Spinner,
    /// Plain text field.
    Text,
    /// Masked password field.
    Password,
    /// Dropdown of the field's enum options.
    Enum,
    /// Folder/path chooser field.
    Folder,
    /// Color picker.
    Color,
    /// Structured JSON value editor.
    Value,
}

/// Definition of one settings field in any panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsFieldDef {
    /// Config namespace, e.g. `gui`.
    pub namespace: &'static str,
    /// Config key inside the namespace.
    pub key: &'static str,
    /// `rd-i18n` key for the field label.
    pub title_key: &'static str,
    /// Input shape and validation.
    pub kind: SettingsFieldKind,
    /// Default value.
    pub default: FieldDefault,
    /// True when changing the value needs a restart.
    pub requires_restart: bool,
    /// Editor control for the value.
    pub editor: EditorKind,
    /// Extra search keywords for the advanced-settings table.
    pub keywords: &'static [&'static str],
}

impl SettingsFieldDef {
    /// Config id `namespace.key`.
    pub fn id(&self) -> String {
        format!("{}.{}", self.namespace, self.key)
    }

    /// Default value as JSON.
    pub fn default_value(&self) -> Value {
        self.default.value()
    }

    /// Validates a candidate value against this field.
    pub fn validate_value(&self, value: &Value) -> Result<(), SettingsError> {
        self.kind
            .validate(value)
            .map_err(|reason_key| SettingsError::Invalid {
                key: self.key,
                reason_key,
            })
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructor mirrors the SettingsFieldDef fields for static tables"
)]
const fn field(
    namespace: &'static str,
    key: &'static str,
    title_key: &'static str,
    kind: SettingsFieldKind,
    default: FieldDefault,
    requires_restart: bool,
    editor: EditorKind,
    keywords: &'static [&'static str],
) -> SettingsFieldDef {
    SettingsFieldDef {
        namespace,
        key,
        title_key,
        kind,
        default,
        requires_restart,
        editor,
        keywords,
    }
}

/// Stable section ids in sidebar order.
pub const SECTION_IDS: &[&str] = &[
    "general",
    "reconnect",
    "proxy",
    "hoster",
    "basicauth",
    "plugins",
    "captcha",
    "gui",
    "bubble",
    "myjd",
    "linkgrabber",
    "packagizer",
    "extraction",
    "tray",
    "advanced",
    "extensions",
    "backup",
    "api",
];

const THEME_OPTIONS: &[&str] = &["light", "dark"];
const ICON_SET_OPTIONS: &[&str] = &["standard", "flat", "simple"];
const ON_CLOSE_OPTIONS: &[&str] = &["ASK", "EXIT", "TO_TRAY", "TO_TASKBAR"];
const ON_MINIMIZE_OPTIONS: &[&str] = &["TO_TASKBAR", "TO_TRAY"];
const NEW_LINKS_OPTIONS: &[&str] = &["SWITCH", "NOTHING", "TO_FRONT", "FOCUS"];
const BOTTOM_BAR_OPTIONS: &[&str] = &["BOTTOM", "TOP"];
const CAPTCHA_MODE_OPTIONS: &[&str] = &["NORMAL", "SKIP_ALL"];
const TIMEOUT_ACTION_OPTIONS: &[&str] = &["SKIP", "SKIP_HOSTER", "RETRY", "ASK"];
const HOSTER_CAPTCHA_ACTION_OPTIONS: &[&str] = &[
    "SKIP_SINGLE",
    "BLOCK_HOSTER",
    "BLOCK_PACKAGE",
    "BLOCK_ALL_CAPTCHAS",
    "STOP_DOWNLOADS",
];
const ORPHANED_ARCHIVE_OPTIONS: &[&str] = &["ASK", "DELETE", "RECYCLE"];
const DIRECT_CONNECT_OPTIONS: &[&str] = &["none", "lan", "lan_wan_manual", "lan_wan_upnp"];

const GUI_FIELDS: &[SettingsFieldDef] = &[
    field(
        "gui",
        "theme",
        "settings.gui.theme",
        SettingsFieldKind::Enum(THEME_OPTIONS),
        FieldDefault::Str("light"),
        false,
        EditorKind::Enum,
        &["theme", "color", "colour", "dark", "light", "appearance"],
    ),
    field(
        "gui",
        "icon_set",
        "settings.gui.icon_set",
        SettingsFieldKind::Enum(ICON_SET_OPTIONS),
        FieldDefault::Str("standard"),
        false,
        EditorKind::Enum,
        &["icon", "icons", "set", "theme"],
    ),
    field(
        "gui",
        "always_on_top",
        "settings.gui.always_on_top",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["always", "on top", "window", "front"],
    ),
    field(
        "gui",
        "title_pattern",
        "settings.gui.title_pattern",
        SettingsFieldKind::String,
        FieldDefault::Str("RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|"),
        false,
        EditorKind::Text,
        &["title", "window", "pattern", "speed", "running"],
    ),
    field(
        "gui",
        "window_geometry",
        "settings.gui.window_geometry",
        SettingsFieldKind::Value,
        FieldDefault::Json("{\"width\":800,\"height\":600,\"maximized\":false}"),
        false,
        EditorKind::Value,
        &["window", "geometry", "size", "position", "bounds"],
    ),
    field(
        "gui",
        "linkgrabber_sidebar_visible",
        "settings.gui.linkgrabber_sidebar_visible",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["linkgrabber", "sidebar", "visible", "quick filter"],
    ),
    field(
        "gui",
        "downloads_overview_visible",
        "settings.gui.downloads_overview_visible",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["downloads", "overview", "panel", "visible"],
    ),
    field(
        "gui",
        "properties_visible",
        "settings.gui.properties_visible",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["properties", "panel", "visible"],
    ),
    field(
        "gui",
        "downloads_table_state",
        "settings.gui.downloads_table_state",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["downloads", "table", "columns", "sort", "state"],
    ),
    field(
        "gui",
        "linkgrabber_table_state",
        "settings.gui.linkgrabber_table_state",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["linkgrabber", "table", "columns", "sort", "state"],
    ),
    field(
        "gui",
        "settings_section",
        "settings.gui.settings_section",
        SettingsFieldKind::Enum(SECTION_IDS),
        FieldDefault::Str("general"),
        false,
        EditorKind::Enum,
        &["settings", "section", "sidebar", "selected"],
    ),
    field(
        "gui",
        "dialog_state",
        "settings.gui.dialog_state",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["dialog", "state", "position", "size"],
    ),
    field(
        "gui",
        "dont_show_again",
        "settings.gui.dont_show_again",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["dialog", "dont show again", "confirm"],
    ),
    field(
        "gui",
        "dialog_sizes",
        "settings.gui.dialog_sizes",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["dialog", "sizes", "geometry"],
    ),
    field(
        "gui",
        "password_protection_enabled",
        "settings.gui.password_protection_enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["password", "protection", "lock", "enabled"],
    ),
    field(
        "gui",
        "password_protection_hash",
        "settings.gui.password_protection_hash",
        SettingsFieldKind::Secret,
        FieldDefault::Str(""),
        false,
        EditorKind::Password,
        &["password", "protection", "hash", "secret", "lock"],
    ),
    field(
        "gui",
        "on_close_action",
        "settings.gui.on_close_action",
        SettingsFieldKind::Enum(ON_CLOSE_OPTIONS),
        FieldDefault::Str("ASK"),
        false,
        EditorKind::Enum,
        &["close", "exit", "tray", "minimize", "window"],
    ),
    field(
        "gui",
        "on_minimize_action",
        "settings.gui.on_minimize_action",
        SettingsFieldKind::Enum(ON_MINIMIZE_OPTIONS),
        FieldDefault::Str("TO_TASKBAR"),
        false,
        EditorKind::Enum,
        &["minimize", "tray", "taskbar", "window"],
    ),
    field(
        "gui",
        "new_links_action",
        "settings.gui.new_links_action",
        SettingsFieldKind::Enum(NEW_LINKS_OPTIONS),
        FieldDefault::Str("SWITCH"),
        false,
        EditorKind::Enum,
        &["new links", "linkgrabber", "focus", "switch", "attention"],
    ),
    field(
        "gui",
        "flash_taskbar",
        "settings.gui.flash_taskbar",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["flash", "taskbar", "attention", "new links"],
    ),
    field(
        "gui",
        "search_history",
        "settings.gui.search_history",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["search", "history"],
    ),
    field(
        "gui",
        "advanced_settings_search_history",
        "settings.gui.advanced_settings_search_history",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["advanced", "settings", "search", "history"],
    ),
    field(
        "gui",
        "bottom_bar_position",
        "settings.gui.bottom_bar_position",
        SettingsFieldKind::Enum(BOTTOM_BAR_OPTIONS),
        FieldDefault::Str("BOTTOM"),
        false,
        EditorKind::Enum,
        &["bottom", "bar", "position", "top"],
    ),
    field(
        "gui",
        "downloads_bottom_bar",
        "settings.gui.downloads_bottom_bar",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["downloads", "bottom bar", "menu", "actions"],
    ),
    field(
        "gui",
        "linkgrabber_bottom_bar",
        "settings.gui.linkgrabber_bottom_bar",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["linkgrabber", "bottom bar", "menu", "actions"],
    ),
    field(
        "gui",
        "menu_structures",
        "settings.gui.menu_structures",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["menu", "menus", "structure", "customize"],
    ),
    field(
        "gui",
        "search_history_max_length",
        "settings.gui.search_history_max_length",
        SettingsFieldKind::Int { min: 0, max: 250 },
        FieldDefault::Int(25),
        false,
        EditorKind::Spinner,
        &["search", "history", "length", "max"],
    ),
    field(
        "gui",
        "ClipboardMonitored",
        "settings.gui.clipboard_monitored",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["clipboard", "monitor", "links"],
    ),
];

const BUBBLE_FIELDS: &[SettingsFieldDef] = &[
    field(
        "gui",
        "silent_mode",
        "settings.gui.silent_mode",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["silent", "quiet", "mode"],
    ),
    field(
        "gui",
        "bubble_notify",
        "settings.gui.bubble_notify",
        SettingsFieldKind::Value,
        FieldDefault::Json("{}"),
        false,
        EditorKind::Value,
        &["bubble", "notify", "notification", "toast"],
    ),
];

const TRAY_FIELDS: &[SettingsFieldDef] = &[
    field(
        "gui",
        "tray_grey_icon",
        "settings.gui.tray_grey_icon",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["tray", "icon", "grey", "idle"],
    ),
    field(
        "gui",
        "tray_tooltip_enabled",
        "settings.gui.tray_tooltip_enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["tray", "tooltip"],
    ),
    field(
        "gui",
        "tray_single_click_toggle",
        "settings.gui.tray_single_click_toggle",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["tray", "click", "window", "toggle"],
    ),
    field(
        "gui",
        "tray_clipboard_indicator",
        "settings.gui.tray_clipboard_indicator",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["tray", "clipboard", "indicator"],
    ),
    field(
        "gui",
        "start_minimized",
        "settings.gui.tray_start_minimized",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["tray", "start", "minimized", "window"],
    ),
    field(
        "gui",
        "tray_only_if_window_hidden",
        "settings.gui.tray_only_if_window_hidden",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["tray", "window", "hidden", "minimized"],
    ),
];

const CAPTCHA_FIELDS: &[SettingsFieldDef] = &[
    field(
        "captcha",
        "CaptchaMode",
        "settings.captcha.mode",
        SettingsFieldKind::Enum(CAPTCHA_MODE_OPTIONS),
        FieldDefault::Str("NORMAL"),
        false,
        EditorKind::Enum,
        &["captcha", "mode", "solver", "normal", "skip"],
    ),
    field(
        "captcha",
        "DefaultChallengeTimeout",
        "settings.captcha.default_timeout",
        SettingsFieldKind::Int {
            min: 1_000,
            max: 86_400_000,
        },
        FieldDefault::Int(600_000),
        false,
        EditorKind::Spinner,
        &["captcha", "timeout", "challenge", "default"],
    ),
    field(
        "captcha",
        "AutoCaptchaPriorityThreshold",
        "settings.captcha.auto_priority_threshold",
        SettingsFieldKind::Int { min: 0, max: 100 },
        FieldDefault::Int(95),
        false,
        EditorKind::Spinner,
        &["captcha", "priority", "threshold", "auto", "solver"],
    ),
    field(
        "captcha",
        "AvoidAutoSolverForLoginCaptchas",
        "settings.captcha.avoid_login",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["captcha", "login", "auto", "solver", "avoid"],
    ),
    field(
        "captcha",
        "OnHosterCaptchaTimeoutAction",
        "settings.captcha.on_hoster_timeout_action",
        SettingsFieldKind::Enum(TIMEOUT_ACTION_OPTIONS),
        FieldDefault::Str("SKIP"),
        false,
        EditorKind::Enum,
        &["captcha", "timeout", "action", "hoster"],
    ),
    field(
        "captcha",
        "HosterCaptchaDialogDefaultAction",
        "settings.captcha.hoster_dialog_default_action",
        SettingsFieldKind::Enum(HOSTER_CAPTCHA_ACTION_OPTIONS),
        FieldDefault::Str("SKIP_SINGLE"),
        false,
        EditorKind::Enum,
        &["captcha", "dialog", "default", "action", "hoster"],
    ),
    field(
        "captcha",
        "ShowFileNameInCaptchaDialogEnabled",
        "settings.captcha.show_filename",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["captcha", "dialog", "filename", "show"],
    ),
];

const RECONNECT_FIELDS: &[SettingsFieldDef] = &[
    field(
        "reconnect",
        "AutoReconnectEnabled",
        "settings.reconnect.auto_reconnect",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["reconnect", "auto", "enabled", "ip"],
    ),
    field(
        "reconnect",
        "ActivePluginID",
        "settings.reconnect.active_plugin",
        SettingsFieldKind::String,
        FieldDefault::Str(""),
        false,
        EditorKind::Text,
        &["reconnect", "plugin", "active"],
    ),
    field(
        "reconnect",
        "GlobalIPCheckUrl",
        "settings.reconnect.ip_check_url",
        SettingsFieldKind::String,
        FieldDefault::Str("https://api.ipify.org"),
        false,
        EditorKind::Text,
        &["reconnect", "ip", "check", "url"],
    ),
    field(
        "reconnect",
        "GlobalIPCheckPattern",
        "settings.reconnect.ip_check_pattern",
        SettingsFieldKind::String,
        FieldDefault::Str(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
        false,
        EditorKind::Text,
        &["reconnect", "ip", "check", "pattern", "regex"],
    ),
    field(
        "reconnect",
        "SecondsToWaitForIPChange",
        "settings.reconnect.wait_for_ip_change",
        SettingsFieldKind::Int { min: 0, max: 3_600 },
        FieldDefault::Int(300),
        false,
        EditorKind::Spinner,
        &["reconnect", "wait", "ip", "change", "seconds"],
    ),
    field(
        "reconnect",
        "MaxReconnectRetryNum",
        "settings.reconnect.max_retries",
        SettingsFieldKind::Int { min: 0, max: 100 },
        FieldDefault::Int(5),
        false,
        EditorKind::Spinner,
        &["reconnect", "retry", "max"],
    ),
    field(
        "reconnect",
        "SecondsBeforeFirstIPCheck",
        "settings.reconnect.before_first_check",
        SettingsFieldKind::Int { min: 0, max: 3_600 },
        FieldDefault::Int(5),
        false,
        EditorKind::Spinner,
        &["reconnect", "first", "ip", "check", "delay"],
    ),
];

const EXTRACTION_FIELDS: &[SettingsFieldDef] = &[
    field(
        "extraction",
        "ExtractionPath",
        "settings.extraction.path",
        SettingsFieldKind::String,
        FieldDefault::Str(""),
        false,
        EditorKind::Folder,
        &["extraction", "path", "folder", "directory"],
    ),
    field(
        "extraction",
        "SubfolderByPackage",
        "settings.extraction.subfolder_by_package",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["extraction", "subfolder", "package"],
    ),
    field(
        "extraction",
        "DeleteArchiveAfterExtraction",
        "settings.extraction.delete_archive",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["extraction", "delete", "archive", "after"],
    ),
    field(
        "extraction",
        "IfFileExistsAction",
        "settings.extraction.if_file_exists",
        SettingsFieldKind::Enum(IF_FILE_EXISTS_OPTIONS),
        FieldDefault::Str("ASK_FOR_EACH_FILE"),
        false,
        EditorKind::Enum,
        &[
            "extraction",
            "exists",
            "overwrite",
            "rename",
            "skip",
            "file",
        ],
    ),
    field(
        "extraction",
        "OrphanedArchivesAction",
        "settings.extraction.orphaned_archives",
        SettingsFieldKind::Enum(ORPHANED_ARCHIVE_OPTIONS),
        FieldDefault::Str("ASK"),
        false,
        EditorKind::Enum,
        &["extraction", "orphaned", "archives", "action"],
    ),
    field(
        "extraction",
        "DeleteInfoFiles",
        "settings.extraction.delete_info_files",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["extraction", "info", "files", "delete"],
    ),
    field(
        "extraction",
        "KeepOriginalDate",
        "settings.extraction.keep_original_date",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["extraction", "date", "original", "keep"],
    ),
];

const LINKGRABBER_FIELDS: &[SettingsFieldDef] = &[
    field(
        "linkgrabber",
        "auto_confirm_enabled",
        "settings.linkgrabber.auto_confirm",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["linkgrabber", "auto confirm", "confirm"],
    ),
    field(
        "linkgrabber",
        "auto_start_enabled",
        "settings.linkgrabber.auto_start",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["linkgrabber", "auto start", "start"],
    ),
    field(
        "linkgrabber",
        "add_at_top",
        "settings.linkgrabber.add_at_top",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        false,
        EditorKind::Toggle,
        &["linkgrabber", "add at top", "top", "order"],
    ),
    field(
        "linkgrabber",
        "auto_confirm_delay_seconds",
        "settings.linkgrabber.auto_confirm_delay",
        SettingsFieldKind::Int { min: 0, max: 3_600 },
        FieldDefault::Int(10),
        false,
        EditorKind::Spinner,
        &["linkgrabber", "auto confirm", "delay", "seconds"],
    ),
    field(
        "linkgrabber",
        "quick_filter_selection_enabled",
        "settings.linkgrabber.quick_filter_selection",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["linkgrabber", "quick filter", "selection", "sidebar"],
    ),
    field(
        "linkfilter",
        "LinkFilterEnabled",
        "settings.linkfilter.enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["linkfilter", "filter", "rules", "enabled"],
    ),
    field(
        "linkfilter",
        "FilterList",
        "settings.linkfilter.rules",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["linkfilter", "filter", "rules", "exceptions", "list"],
    ),
];

const PACKAGIZER_FIELDS: &[SettingsFieldDef] = &[
    field(
        "packagizer",
        "PackagizerEnabled",
        "settings.packagizer.enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["packagizer", "rules", "enabled"],
    ),
    field(
        "packagizer",
        "RuleList",
        "settings.packagizer.rules",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["packagizer", "rules", "list"],
    ),
];

const HOSTER_FIELDS: &[SettingsFieldDef] = &[field(
    "accounts",
    "use_available_accounts",
    "settings.accounts.use_available_accounts",
    SettingsFieldKind::Toggle,
    FieldDefault::Bool(true),
    false,
    EditorKind::Toggle,
    &["accounts", "premium", "available", "use", "hoster"],
)];

const PROXY_FIELDS: &[SettingsFieldDef] = &[
    field(
        "proxy",
        "ProxyHostBanTimeout",
        "settings.proxy.host_ban_timeout",
        SettingsFieldKind::Int {
            min: 0,
            max: 86_400_000,
        },
        FieldDefault::Int(900_000),
        false,
        EditorKind::Spinner,
        &["proxy", "ban", "timeout", "host"],
    ),
    field(
        "proxy",
        "ProxyList",
        "settings.proxy.list",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["proxy", "list", "proxies"],
    ),
];

const MYJD_FIELDS: &[SettingsFieldDef] = &[
    field(
        "myjdownloader",
        "ServerHost",
        "settings.myjd.server_host",
        SettingsFieldKind::String,
        FieldDefault::Str("api.jdownloader.org"),
        true,
        EditorKind::Text,
        &["myjd", "myjdownloader", "server", "host"],
    ),
    field(
        "myjdownloader",
        "AutoConnect",
        "settings.myjd.auto_connect",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        false,
        EditorKind::Toggle,
        &["myjd", "auto", "connect"],
    ),
    field(
        "myjdownloader",
        "DeviceName",
        "settings.myjd.device_name",
        SettingsFieldKind::String,
        FieldDefault::Str(""),
        false,
        EditorKind::Text,
        &["myjd", "device", "name"],
    ),
    field(
        "myjdownloader",
        "DirectConnectMode",
        "settings.myjd.direct_connect_mode",
        SettingsFieldKind::Enum(DIRECT_CONNECT_OPTIONS),
        FieldDefault::Str("lan"),
        true,
        EditorKind::Enum,
        &["myjd", "direct", "connect", "mode"],
    ),
];

const API_FIELDS: &[SettingsFieldDef] = &[
    field(
        "api",
        "RemoteAPIEnabled",
        "settings.api.remote_enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(false),
        true,
        EditorKind::Toggle,
        &["api", "remote", "enabled", "server"],
    ),
    field(
        "api",
        "RemoteAPIPort",
        "settings.api.remote_port",
        SettingsFieldKind::Int {
            min: 1,
            max: 65_535,
        },
        FieldDefault::Int(3128),
        true,
        EditorKind::Spinner,
        &["api", "remote", "port"],
    ),
    field(
        "api",
        "CNL2Enabled",
        "settings.api.cnl2_enabled",
        SettingsFieldKind::Toggle,
        FieldDefault::Bool(true),
        true,
        EditorKind::Toggle,
        &["api", "cnl2", "flashgot", "enabled"],
    ),
    field(
        "api",
        "CNL2Port",
        "settings.api.cnl2_port",
        SettingsFieldKind::Int {
            min: 1,
            max: 65_535,
        },
        FieldDefault::Int(9666),
        true,
        EditorKind::Spinner,
        &["api", "cnl2", "port"],
    ),
    field(
        "api",
        "CNL2Whitelist",
        "settings.api.cnl2_whitelist",
        SettingsFieldKind::Value,
        FieldDefault::Json("[]"),
        false,
        EditorKind::Value,
        &["api", "cnl2", "whitelist", "domains"],
    ),
];

/// Empty-state keys for panels with no configurable fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyStateKeys {
    /// `rd-i18n` key for the empty-state title.
    pub title_key: &'static str,
    /// `rd-i18n` key for the empty-state hint.
    pub hint_key: &'static str,
}

/// Empty-state metadata for the Plugins panel.
pub const PLUGINS_EMPTY_STATE: EmptyStateKeys = EmptyStateKeys {
    title_key: "settings.plugins.empty.title",
    hint_key: "settings.plugins.empty.hint",
};

/// Empty-state metadata for the Basic Authentication panel.
pub const BASICAUTH_EMPTY_STATE: EmptyStateKeys = EmptyStateKeys {
    title_key: "settings.basicauth.empty.title",
    hint_key: "settings.basicauth.empty.hint",
};

/// Empty-state metadata for a sidebar section, when it can be empty.
pub fn section_empty_state(section: &str) -> Option<EmptyStateKeys> {
    match section {
        "plugins" => Some(PLUGINS_EMPTY_STATE),
        "basicauth" => Some(BASICAUTH_EMPTY_STATE),
        _ => None,
    }
}

fn general_def(def: &ConfigFieldDef) -> SettingsFieldDef {
    let (kind, editor) = match def.kind {
        ConfigFieldKind::Int { min, max } => {
            (SettingsFieldKind::Int { min, max }, EditorKind::Spinner)
        }
        ConfigFieldKind::Bytes { min, max } => {
            (SettingsFieldKind::Bytes { min, max }, EditorKind::Spinner)
        }
        ConfigFieldKind::BytesPerSec { min, max } => (
            SettingsFieldKind::BytesPerSec { min, max },
            EditorKind::Spinner,
        ),
        ConfigFieldKind::Bool => (SettingsFieldKind::Bool, EditorKind::Checkbox),
        ConfigFieldKind::String => (SettingsFieldKind::String, EditorKind::Text),
        ConfigFieldKind::Enum(options) => (SettingsFieldKind::Enum(options), EditorKind::Enum),
    };
    SettingsFieldDef {
        namespace: GENERAL_NAMESPACE,
        key: def.key,
        title_key: def.title_key,
        kind,
        default: def.default,
        requires_restart: def.requires_restart,
        editor,
        keywords: def.keywords,
    }
}

fn static_section_fields(section: &str) -> Option<&'static [SettingsFieldDef]> {
    match section {
        "gui" => Some(GUI_FIELDS),
        "bubble" => Some(BUBBLE_FIELDS),
        "tray" => Some(TRAY_FIELDS),
        "captcha" => Some(CAPTCHA_FIELDS),
        "reconnect" => Some(RECONNECT_FIELDS),
        "extraction" => Some(EXTRACTION_FIELDS),
        "linkgrabber" => Some(LINKGRABBER_FIELDS),
        "packagizer" => Some(PACKAGIZER_FIELDS),
        "hoster" => Some(HOSTER_FIELDS),
        "proxy" => Some(PROXY_FIELDS),
        "myjd" => Some(MYJD_FIELDS),
        "api" => Some(API_FIELDS),
        _ => None,
    }
}

/// Field definitions for one sidebar section in display order.
pub fn section_fields(section: &str) -> Vec<SettingsFieldDef> {
    if section == "general" {
        return GENERAL_FIELDS.iter().map(general_def).collect();
    }
    static_section_fields(section).map_or_else(Vec::new, |fields| fields.to_vec())
}

/// Every field definition across all sections in sidebar order.
pub fn all_fields() -> Vec<SettingsFieldDef> {
    let mut fields = Vec::new();
    for section in SETTINGS_SECTIONS {
        fields.extend(section_fields(section.id));
    }
    fields
}

/// Looks up a field definition by namespace and key.
pub fn field_def(namespace: &str, key: &str) -> Option<SettingsFieldDef> {
    if namespace == GENERAL_NAMESPACE {
        return general_field(key).map(general_def);
    }
    [
        GUI_FIELDS,
        BUBBLE_FIELDS,
        TRAY_FIELDS,
        CAPTCHA_FIELDS,
        RECONNECT_FIELDS,
        EXTRACTION_FIELDS,
        LINKGRABBER_FIELDS,
        PACKAGIZER_FIELDS,
        HOSTER_FIELDS,
        PROXY_FIELDS,
        MYJD_FIELDS,
        API_FIELDS,
    ]
    .into_iter()
    .flatten()
    .find(|def| def.namespace == namespace && def.key == key)
    .copied()
}

/// All settings panels model bound to config values.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsModel {
    values: BTreeMap<(&'static str, &'static str), Value>,
}

impl SettingsModel {
    /// Reads every panel field from a host snapshot, falling back to defaults.
    pub fn from_state(state: &AppState) -> Self {
        let mut values = BTreeMap::new();
        for def in all_fields() {
            let value = state
                .config_value(def.namespace, def.key)
                .cloned()
                .unwrap_or_else(|| def.default_value());
            values.insert((def.namespace, def.key), value);
        }
        Self { values }
    }

    /// Current value for a field.
    pub fn value(&self, namespace: &'static str, key: &'static str) -> Option<&Value> {
        self.values.get(&(namespace, key))
    }

    /// Field definitions and current values for one sidebar section.
    pub fn panel_values(&self, section: &str) -> Vec<(SettingsFieldDef, Value)> {
        section_fields(section)
            .into_iter()
            .map(|def| {
                let value = self
                    .values
                    .get(&(def.namespace, def.key))
                    .cloned()
                    .unwrap_or_else(|| def.default_value());
                (def, value)
            })
            .collect()
    }

    /// Validates a candidate value for any panel field.
    pub fn validate(
        namespace: &'static str,
        key: &'static str,
        value: &Value,
    ) -> Result<(), SettingsError> {
        let Some(def) = field_def(namespace, key) else {
            return Err(SettingsError::UnknownField {
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            });
        };
        def.validate_value(value)
    }

    /// Validates and sends `<namespace>.<key>` write through the backend.
    pub fn set(
        backend: &dyn AppBackend,
        namespace: &'static str,
        key: &'static str,
        value: Value,
    ) -> Result<(), SettingsError> {
        Self::validate(namespace, key, &value)?;
        backend.send(UiCommand::SetConfig {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            value,
        })?;
        Ok(())
    }

    /// Sends a reset-to-default for `<namespace>.<key>`.
    pub fn reset(
        backend: &dyn AppBackend,
        namespace: &'static str,
        key: &'static str,
    ) -> Result<(), SettingsError> {
        if field_def(namespace, key).is_none() {
            return Err(SettingsError::UnknownField {
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            });
        }
        backend.send(UiCommand::ResetConfig {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
        })?;
        Ok(())
    }

    /// Default value for a field in any panel.
    pub fn default_value(namespace: &str, key: &str) -> Option<Value> {
        field_def(namespace, key).map(|def| def.default_value())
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
                "reconnect",
                "proxy",
                "hoster",
                "basicauth",
                "plugins",
                "captcha",
                "gui",
                "bubble",
                "myjd",
                "linkgrabber",
                "packagizer",
                "extraction",
                "tray",
                "advanced",
                "extensions",
                "backup",
                "api",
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

    #[test]
    fn sections_carry_distinct_legacy_icon_keys() {
        let icons: Vec<&str> = SETTINGS_SECTIONS.iter().map(|s| s.icon_key).collect();
        assert_eq!(
            icons,
            vec![
                "settings",
                "reconnect",
                "proxy_rotate",
                "premium",
                "basicauth",
                "plugin",
                "ocr",
                "gui",
                "bubble",
                "logo/myjdownloader",
                "linkgrabber",
                "packagizer",
                "extract",
                "minimize",
                "advancedConfig",
                "extension",
                "backup",
                "server",
            ]
        );
        for section in SETTINGS_SECTIONS {
            assert!(!section.icon_key.is_empty(), "{}", section.id);
        }
        let ids: Vec<&str> = SETTINGS_SECTIONS.iter().map(|s| s.id).collect();
        assert_eq!(ids, SECTION_IDS);
    }

    #[test]
    fn field_defs_are_unique_and_defaults_validate() {
        let fields = all_fields();
        let mut seen = std::collections::BTreeSet::new();
        for def in &fields {
            assert!(
                seen.insert((def.namespace, def.key)),
                "duplicate field {}.{}",
                def.namespace,
                def.key
            );
            assert!(
                def.title_key.starts_with("settings."),
                "non-settings title key on {}.{}",
                def.namespace,
                def.key
            );
            def.validate_value(&def.default_value())
                .unwrap_or_else(|e| panic!("default invalid for {}: {e}", def.id()));
        }
        // All 30 GUI keys from the shared config contract are present.
        let gui = section_fields("gui");
        assert_eq!(gui.len(), 28);
        assert_eq!(section_fields("bubble").len(), 2);
        assert_eq!(section_fields("tray").len(), 6);
        assert_eq!(section_fields("general").len(), GENERAL_FIELDS.len());
        assert_eq!(section_fields("captcha").len(), 7);
        assert_eq!(section_fields("reconnect").len(), 7);
        assert_eq!(section_fields("extraction").len(), 7);
        assert_eq!(section_fields("linkgrabber").len(), 7);
        assert_eq!(section_fields("packagizer").len(), 2);
        assert_eq!(section_fields("hoster").len(), 1);
        assert_eq!(section_fields("proxy").len(), 2);
        assert_eq!(section_fields("myjd").len(), 4);
        assert_eq!(section_fields("api").len(), 5);
        assert!(section_fields("basicauth").is_empty());
        assert!(section_fields("plugins").is_empty());
        assert!(section_fields("advanced").is_empty());
        assert!(section_fields("backup").is_empty());
        assert!(section_fields("extensions").is_empty());
    }

    #[test]
    fn section_empty_state_is_available_for_plugins_and_basicauth() {
        let empty = section_empty_state("plugins").expect("plugins empty state");
        assert_eq!(empty.title_key, "settings.plugins.empty.title");
        assert_eq!(empty.hint_key, "settings.plugins.empty.hint");
        let basic = section_empty_state("basicauth").expect("basicauth empty state");
        assert_eq!(basic.title_key, "settings.basicauth.empty.title");
        assert_eq!(basic.hint_key, "settings.basicauth.empty.hint");
        assert!(section_empty_state("general").is_none());
    }

    #[test]
    fn settings_model_reads_all_sections_from_state_with_defaults() {
        let mut state = fixture_state();
        state.config.insert("gui.theme".into(), Value::from("dark"));
        state
            .config
            .insert("api.RemoteAPIPort".into(), Value::from(4000));
        let model = SettingsModel::from_state(&state);
        assert_eq!(model.value("gui", "theme"), Some(&Value::from("dark")));
        assert_eq!(
            model.value("api", "RemoteAPIPort"),
            Some(&Value::from(4000))
        );
        assert_eq!(
            model.value("extraction", "SubfolderByPackage"),
            Some(&Value::from(true))
        );
        assert_eq!(
            model.value("linkgrabber", "auto_confirm_delay_seconds"),
            Some(&Value::from(10))
        );
        assert_eq!(
            model.value("general", "MaxSimultaneDownloads"),
            Some(&Value::from(3))
        );
        assert_eq!(model.value("gui", "missing"), None);
        let gui = model.panel_values("gui");
        assert_eq!(gui.len(), 28);
        assert_eq!(model.panel_values("bubble").len(), 2);
        assert_eq!(model.panel_values("tray").len(), 6);
        assert_eq!(
            gui.iter().find(|(d, _)| d.key == "theme").map(|(_, v)| v),
            Some(&Value::from("dark"))
        );
    }

    #[test]
    fn settings_model_validates_field_kinds() {
        assert!(SettingsModel::validate("gui", "theme", &Value::from("dark")).is_ok());
        assert!(matches!(
            SettingsModel::validate("gui", "theme", &Value::from("neon")),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.invalid_value",
                ..
            })
        ));
        assert!(matches!(
            SettingsModel::validate("gui", "search_history_max_length", &Value::from(251)),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.out_of_range",
                ..
            })
        ));
        assert!(
            SettingsModel::validate("gui", "search_history_max_length", &Value::from(0)).is_ok()
        );
        assert!(matches!(
            SettingsModel::validate("gui", "silent_mode", &Value::from("yes")),
            Err(SettingsError::Invalid {
                reason_key: "settings.validation.invalid_value",
                ..
            })
        ));
        assert!(SettingsModel::validate("gui", "silent_mode", &Value::from(true)).is_ok());
        assert!(SettingsModel::validate("api", "RemoteAPIPort", &Value::from(65535)).is_ok());
        assert!(SettingsModel::validate("api", "RemoteAPIPort", &Value::from(0)).is_err());
        assert!(matches!(
            SettingsModel::validate("packagizer", "RuleList", &Value::Null),
            Err(SettingsError::Invalid { .. })
        ));
        assert!(SettingsModel::validate(
            "packagizer",
            "RuleList",
            &Value::from(Vec::<Value>::new())
        )
        .is_ok());
        assert!(
            SettingsModel::validate("gui", "password_protection_hash", &Value::from("hash"))
                .is_ok()
        );
        assert!(SettingsModel::validate(
            "myjdownloader",
            "DirectConnectMode",
            &Value::from("lan_wan_upnp")
        )
        .is_ok());
        assert!(matches!(
            SettingsModel::validate("nope", "key", &Value::from(1)),
            Err(SettingsError::UnknownField { .. })
        ));
    }

    #[test]
    fn settings_model_set_and_reset_dispatch_commands() {
        let backend = crate::bridge::InMemoryBackend::fixture();
        SettingsModel::set(&backend, "gui", "theme", Value::from("dark")).expect("valid set");
        SettingsModel::set(
            &backend,
            "reconnect",
            "MaxReconnectRetryNum",
            Value::from(9),
        )
        .expect("valid set");
        assert_eq!(
            backend.sent_commands(),
            vec![
                UiCommand::SetConfig {
                    namespace: "gui".into(),
                    key: "theme".into(),
                    value: Value::from("dark"),
                },
                UiCommand::SetConfig {
                    namespace: "reconnect".into(),
                    key: "MaxReconnectRetryNum".into(),
                    value: Value::from(9),
                },
            ]
        );
        assert!(SettingsModel::set(&backend, "api", "RemoteAPIPort", Value::from(70000)).is_err());
        assert_eq!(backend.sent_commands().len(), 2, "invalid value not sent");
        SettingsModel::reset(&backend, "gui", "theme").expect("reset");
        assert_eq!(
            backend.sent_commands().last(),
            Some(&UiCommand::ResetConfig {
                namespace: "gui".into(),
                key: "theme".into(),
            })
        );
        assert!(matches!(
            SettingsModel::reset(&backend, "gui", "nope"),
            Err(SettingsError::UnknownField { .. })
        ));
        assert_eq!(
            SettingsModel::default_value("gui", "title_pattern"),
            Some(Value::from("RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|"))
        );
        assert_eq!(
            SettingsModel::default_value("packagizer", "RuleList"),
            Some(Value::from(Vec::<Value>::new()))
        );
    }
}
