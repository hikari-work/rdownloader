//! Static configuration key registry: types, defaults, validators, and
//! metadata for the advanced-settings API.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ValidationError;

/// Type tag exposed in advanced settings metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeTag {
    Bool,
    /// 32-bit integer.
    Int,
    /// 64-bit integer.
    Long,
    /// Free-form string.
    String,
    /// Legacy enum constant name.
    Enum,
    /// Hex color string.
    Color,
    /// List of strings.
    StringList,
    /// List of rule objects.
    RuleList,
    /// Arbitrary JSON object.
    Object,
    /// Secret stored outside the JSON file.
    Secret,
}

impl TypeTag {}

/// Inclusive numeric bounds for spinner clamping and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bounds {
    pub min: Option<i64>,
    pub max: Option<i64>,
}

impl Bounds {
    /// Inclusive range.
    #[must_use]
    pub const fn range(min: i64, max: i64) -> Self {
        Self {
            min: Some(min),
            max: Some(max),
        }
    }

    /// Lower bound only.
    #[must_use]
    pub const fn minimum(min: i64) -> Self {
        Self {
            min: Some(min),
            max: None,
        }
    }
}

/// Marker trait mapping Rust types to registry metadata.
pub trait ConfigValueType: Serialize + DeserializeOwned + 'static {
    /// Type tag reported in advanced settings.
    const TYPE_TAG: TypeTag;

    /// Human-readable type label used in validation errors.
    fn type_label() -> &'static str;
}

impl ConfigValueType for bool {
    const TYPE_TAG: TypeTag = TypeTag::Bool;

    fn type_label() -> &'static str {
        "bool"
    }
}

impl ConfigValueType for i64 {
    const TYPE_TAG: TypeTag = TypeTag::Int;

    fn type_label() -> &'static str {
        "integer"
    }
}

impl ConfigValueType for String {
    const TYPE_TAG: TypeTag = TypeTag::String;

    fn type_label() -> &'static str {
        "string"
    }
}

impl ConfigValueType for rd_core::IfFileExistsAction {
    const TYPE_TAG: TypeTag = TypeTag::Enum;

    fn type_label() -> &'static str {
        "enum value (OVERWRITE_FILE, SKIP_FILE, AUTO_RENAME, ASK_FOR_EACH_FILE)"
    }
}

impl ConfigValueType for Vec<String> {
    const TYPE_TAG: TypeTag = TypeTag::StringList;

    fn type_label() -> &'static str {
        "string list"
    }
}

impl ConfigValueType for Value {
    const TYPE_TAG: TypeTag = TypeTag::Object;

    fn type_label() -> &'static str {
        "object"
    }
}

impl ConfigValueType for Vec<Value> {
    const TYPE_TAG: TypeTag = TypeTag::RuleList;

    fn type_label() -> &'static str {
        "array of objects"
    }
}

/// Typed static definition of one configuration key.
pub struct ConfigKey<T> {
    /// Namespace (matches `<home>/cfg/<namespace>.json`).
    pub namespace: &'static str,
    /// Key name inside the namespace.
    pub key: &'static str,
    /// Default value factory.
    pub default: fn() -> T,
    /// Validator applied to every write.
    pub validate: fn(&T) -> Result<(), ValidationError>,
    /// English description (UI may localize).
    pub description: &'static str,
    /// Search keywords for advanced settings.
    pub search_keywords: &'static [&'static str],
    /// True when changing the value needs a restart.
    pub requires_restart: bool,
    /// Visible in advanced settings.
    pub advanced: bool,
    /// Stored outside the JSON file, masked in UI.
    pub secret: bool,
    /// Legacy display keys / `Class:key` aliases.
    pub legacy: &'static [&'static str],
    /// Numeric bounds, when the validator enforces a range.
    pub bounds: Option<Bounds>,
}

impl<T> ConfigKey<T> {
    /// `Namespace.Key` identifier.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{}.{}", self.namespace, self.key)
    }
}

impl<T: ConfigValueType> ConfigKey<T> {
    #[must_use]
    pub fn default_value(&self) -> T {
        (self.default)()
    }

    /// Serializes the default value as JSON.
    #[must_use]
    pub fn default_json(&self) -> Value {
        serde_json::to_value((self.default)()).expect("config default serializes")
    }

    /// Deserializes and validates a raw JSON value.
    pub fn decode_and_validate(&self, value: &Value) -> Result<T, ValidationError> {
        let typed: T = serde_json::from_value(value.clone())
            .map_err(|e| ValidationError::new(format!("expected {}: {e}", T::type_label())))?;
        (self.validate)(&typed)?;
        Ok(typed)
    }

    /// Validates a raw JSON value and returns it unchanged.
    pub fn validate_raw(&self, value: &Value) -> Result<Value, ValidationError> {
        self.decode_and_validate(value)?;
        Ok(value.clone())
    }
}

/// Type-erased view of a registry entry used by the store and advanced API.
pub trait ConfigKeyDef: Sync {
    fn namespace(&self) -> &'static str;
    fn key(&self) -> &'static str;
    fn type_tag(&self) -> TypeTag;
    fn default_json(&self) -> Value;
    fn validate_json(&self, value: &Value) -> Result<Value, ValidationError>;
    fn description(&self) -> &'static str;
    fn search_keywords(&self) -> &'static [&'static str];
    fn requires_restart(&self) -> bool;
    fn advanced(&self) -> bool;
    fn secret(&self) -> bool;
    fn legacy(&self) -> &'static [&'static str];
    fn bounds(&self) -> Option<Bounds>;
    fn id(&self) -> String {
        format!("{}.{}", self.namespace(), self.key())
    }
    /// Legacy-style display key (`SimpleInterfaceName.Key`).
    fn display_key(&self) -> String {
        let simple = interface_simple_name(self.namespace()).unwrap_or(self.namespace());
        format!("{simple}.{}", self.key())
    }
}

impl<T: ConfigValueType> ConfigKeyDef for ConfigKey<T> {
    fn namespace(&self) -> &'static str {
        self.namespace
    }

    fn key(&self) -> &'static str {
        self.key
    }

    fn type_tag(&self) -> TypeTag {
        T::TYPE_TAG
    }

    fn default_json(&self) -> Value {
        ConfigKey::default_json(self)
    }

    fn validate_json(&self, value: &Value) -> Result<Value, ValidationError> {
        self.validate_raw(value)
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn search_keywords(&self) -> &'static [&'static str] {
        self.search_keywords
    }

    fn requires_restart(&self) -> bool {
        self.requires_restart
    }

    fn advanced(&self) -> bool {
        self.advanced
    }

    fn secret(&self) -> bool {
        self.secret
    }

    fn legacy(&self) -> &'static [&'static str] {
        self.legacy
    }

    fn bounds(&self) -> Option<Bounds> {
        self.bounds
    }
}

fn range(v: i64, min: i64, max: i64) -> Result<(), ValidationError> {
    if v < min || v > max {
        Err(ValidationError::bounds(min, max))
    } else {
        Ok(())
    }
}

fn at_least(v: i64, min: i64) -> Result<(), ValidationError> {
    if v < min {
        Err(ValidationError::minimum(min))
    } else {
        Ok(())
    }
}

macro_rules! int_key {
    ($name:ident, $validate:ident, $ns:expr, $key:expr, $default:expr, $min:expr, $max:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        fn $validate(v: &i64) -> Result<(), ValidationError> {
            range(*v, $min, $max)
        }

        pub static $name: ConfigKey<i64> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: $validate,
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: Some(Bounds::range($min, $max)),
        };
    };
}

macro_rules! int_min_key {
    ($name:ident, $validate:ident, $ns:expr, $key:expr, $default:expr, $min:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        fn $validate(v: &i64) -> Result<(), ValidationError> {
            at_least(*v, $min)
        }

        pub static $name: ConfigKey<i64> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: $validate,
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: Some(Bounds::minimum($min)),
        };
    };
}

macro_rules! simple_key {
    ($name:ident, $ty:ty, $ns:expr, $key:expr, $default:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        pub static $name: ConfigKey<$ty> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: |_| Ok(()),
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: None,
        };
    };
}

/// `general` namespace (`GeneralSettings`).
pub mod general {
    use super::*;

    int_key!(
        MAX_SIMULTANE_DOWNLOADS,
        validate_max_simultane_downloads,
        "general",
        "MaxSimultaneDownloads",
        3,
        1,
        20,
        "number of simultaneous downloads",
        &["downloads", "parallel", "concurrent", "slots"],
        false,
        &[
            "GeneralSettings.MaxSimultaneDownloads",
            "org.jdownloader.settings.GeneralSettings.MaxSimultaneDownloads",
        ]
    );

    int_key!(
        MAX_FORCED_DOWNLOADS,
        validate_max_forced_downloads,
        "general",
        "MaxForcedDownloads",
        5,
        1,
        40,
        "number of forced download slots",
        &["forced", "slots", "downloads"],
        false,
        &["GeneralSettings.MaxForcedDownloads"]
    );

    int_key!(
        MAX_SIMULTANE_DOWNLOADS_PER_HOST,
        validate_max_simultane_downloads_per_host,
        "general",
        "MaxSimultaneDownloadsPerHost",
        1,
        1,
        40,
        "simultaneous downloads per host",
        &["host", "parallel", "downloads"],
        false,
        &["GeneralSettings.MaxSimultaneDownloadsPerHost"]
    );

    int_key!(
        MAX_CHUNKS_PER_FILE,
        validate_max_chunks_per_file,
        "general",
        "MaxChunksPerFile",
        1,
        1,
        20,
        "maximum chunks per file",
        &["chunks", "segments", "file"],
        false,
        &["GeneralSettings.MaxChunksPerFile"]
    );

    int_key!(
        MAX_PLUGIN_RETRIES,
        validate_max_plugin_retries,
        "general",
        "MaxPluginRetries",
        3,
        0,
        20,
        "retries before a link fails permanently",
        &["retries", "plugin", "attempts"],
        true,
        &["GeneralSettings.MaxPluginRetries"]
    );

    int_min_key!(
        FORCED_FREE_SPACE_ON_DISK,
        validate_forced_free_space_on_disk,
        "general",
        "ForcedFreeSpaceOnDisk",
        128,
        0,
        "forced free space on disk in MiB",
        &["disk", "space", "reserve", "free space"],
        false,
        &["GeneralSettings.ForcedFreeSpaceOnDisk"]
    );

    int_min_key!(
        DOWNLOAD_SPEED_LIMIT,
        validate_download_speed_limit,
        "general",
        "DownloadSpeedLimit",
        51200,
        1,
        "global download speed limit in bytes per second",
        &["speed", "limit", "bandwidth", "throttle"],
        false,
        &["GeneralSettings.DownloadSpeedLimit"]
    );

    simple_key!(
        DOWNLOAD_SPEED_LIMIT_ENABLED,
        bool,
        "general",
        "DownloadSpeedLimitEnabled",
        false,
        "enable the global download speed limiter",
        &["speed", "limit", "bandwidth", "throttle", "enabled"],
        false,
        &["GeneralSettings.DownloadSpeedLimitEnabled"]
    );

    int_min_key!(
        PAUSE_SPEED,
        validate_pause_speed,
        "general",
        "PauseSpeed",
        10240,
        0,
        "speed below which the speed limiter pauses in bytes per second",
        &["speed", "pause", "slow"],
        false,
        &["GeneralSettings.PauseSpeed"]
    );

    int_key!(
        LINK_CHECK_THREADS,
        validate_link_check_threads,
        "general",
        "LinkCheckThreads",
        4,
        1,
        64,
        "number of link checker worker threads",
        &["linkcheck", "threads", "workers"],
        true,
        &["LinkCheckerConfig.MaxThreads"]
    );

    int_key!(
        CRAWLER_THREADS,
        validate_crawler_threads,
        "general",
        "CrawlerThreads",
        12,
        1,
        64,
        "number of crawler worker threads",
        &["crawler", "threads", "workers"],
        true,
        &["LinkCrawlerConfig.MaxCrawlerThreads"]
    );

    simple_key!(
        IF_FILE_EXISTS_ACTION,
        rd_core::IfFileExistsAction,
        "general",
        "IfFileExistsAction",
        rd_core::IfFileExistsAction::AskForEachFile,
        "collision handling for existing files",
        &["exists", "overwrite", "rename", "skip", "file"],
        false,
        &[
            "GeneralSettings.IfFileExistsAction",
            "org.jdownloader.settings.GeneralSettings.IfFileExistsAction",
        ]
    );

    simple_key!(
        DEFAULT_DOWNLOAD_FOLDER,
        String,
        "general",
        "DefaultDownloadFolder",
        String::new(),
        "default download folder; empty uses the system downloads directory",
        &["download", "folder", "directory", "path"],
        false,
        &["GeneralSettings.DefaultDownloadFolder"]
    );
}

/// Minimal `laf` namespace entries (color/theme settings).
pub mod laf {
    use super::*;

    simple_key!(
        COLOR_ACCENT,
        String,
        "laf",
        "ColorAccent",
        "#4f8cff".to_owned(),
        "accent colour used by the interface",
        &["color", "colour", "accent", "theme"],
        false,
        &["LAFSettings.ColorAccent"]
    );
}

/// `gui` namespace entries (`GraphicalUserInterfaceSettings`).
pub mod gui {
    use super::*;

    simple_key!(
        THEME,
        String,
        "gui",
        "theme",
        "light".to_owned(),
        "interface color theme (light or dark)",
        &["theme", "dark", "light", "appearance"],
        false,
        &["GraphicalUserInterfaceSettings.Theme"]
    );

    simple_key!(
        ICON_SET,
        String,
        "gui",
        "icon_set",
        "standard".to_owned(),
        "icon set (standard, flat or simple)",
        &["icon", "icons", "theme", "set"],
        false,
        &["GraphicalUserInterfaceSettings.IconSet"]
    );

    simple_key!(
        SILENT_MODE,
        bool,
        "gui",
        "silent_mode",
        false,
        "suppress notifications and dialogs",
        &["silent", "mode", "notifications"],
        false,
        &["GraphicalUserInterfaceSettings.SilentMode"]
    );

    simple_key!(
        ALWAYS_ON_TOP,
        bool,
        "gui",
        "always_on_top",
        false,
        "keep the main window above other windows",
        &["always", "top", "window", "level"],
        false,
        &["GraphicalUserInterfaceSettings.AlwaysOnTop"]
    );

    simple_key!(
        TITLE_PATTERN,
        String,
        "gui",
        "title_pattern",
        "RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|".to_owned(),
        "main window title pattern with speed and download tokens",
        &["title", "window", "pattern", "speed"],
        false,
        &["GraphicalUserInterfaceSettings.TitlePattern"]
    );

    simple_key!(
        WINDOW_GEOMETRY,
        Value,
        "gui",
        "window_geometry",
        serde_json::json!({"x": 0, "y": 0, "width": 800, "height": 600, "maximized": false}),
        "persisted main window position and size",
        &["window", "geometry", "position", "size", "bounds"],
        false,
        &["GraphicalUserInterfaceSettings.WindowGeometry"]
    );

    simple_key!(
        LINKGRABBER_SIDEBAR_VISIBLE,
        bool,
        "gui",
        "linkgrabber_sidebar_visible",
        true,
        "show the linkgrabber quick-filter sidebar",
        &["linkgrabber", "sidebar", "quick", "filter"],
        false,
        &["GraphicalUserInterfaceSettings.LinkgrabberSidebarVisible"]
    );

    simple_key!(
        DOWNLOADS_OVERVIEW_VISIBLE,
        bool,
        "gui",
        "downloads_overview_visible",
        true,
        "show the downloads overview panel",
        &["downloads", "overview", "panel"],
        false,
        &["GraphicalUserInterfaceSettings.DownloadTabOverviewVisible"]
    );

    simple_key!(
        PROPERTIES_VISIBLE,
        bool,
        "gui",
        "properties_visible",
        false,
        "show the properties panel",
        &["properties", "panel", "details"],
        false,
        &["GraphicalUserInterfaceSettings.PropertiesVisible"]
    );

    simple_key!(
        DOWNLOADS_TABLE_STATE,
        Value,
        "gui",
        "downloads_table_state",
        serde_json::json!({}),
        "persisted downloads table column and scroll state",
        &["downloads", "table", "columns", "state"],
        false,
        &["GraphicalUserInterfaceSettings.DownloadsTableState"]
    );

    simple_key!(
        LINKGRABBER_TABLE_STATE,
        Value,
        "gui",
        "linkgrabber_table_state",
        serde_json::json!({}),
        "persisted linkgrabber table column and scroll state",
        &["linkgrabber", "table", "columns", "state"],
        false,
        &["GraphicalUserInterfaceSettings.LinkgrabberTableState"]
    );

    simple_key!(
        SETTINGS_SECTION,
        String,
        "gui",
        "settings_section",
        "general".to_owned(),
        "last selected settings section",
        &["settings", "section", "sidebar"],
        false,
        &["GraphicalUserInterfaceSettings.SettingsSection"]
    );

    simple_key!(
        DIALOG_STATE,
        Value,
        "gui",
        "dialog_state",
        serde_json::json!({}),
        "persisted per-dialog remember flags and field state",
        &["dialog", "state", "remember"],
        false,
        &["GraphicalUserInterfaceSettings.DialogState"]
    );

    simple_key!(
        DONT_SHOW_AGAIN,
        Value,
        "gui",
        "dont_show_again",
        serde_json::json!({}),
        "dialogs the user chose not to show again",
        &["dialog", "dont", "show", "again", "remember"],
        false,
        &["GraphicalUserInterfaceSettings.DontShowAgain"]
    );

    simple_key!(
        DIALOG_SIZES,
        Value,
        "gui",
        "dialog_sizes",
        serde_json::json!({}),
        "remembered dialog sizes and positions keyed by dialog id",
        &["dialog", "size", "geometry", "position"],
        false,
        &["GraphicalUserInterfaceSettings.DialogSizes"]
    );

    simple_key!(
        PASSWORD_PROTECTION_ENABLED,
        bool,
        "gui",
        "password_protection_enabled",
        false,
        "require the password before showing the main window",
        &["password", "protection", "lock", "security"],
        false,
        &["GraphicalUserInterfaceSettings.PasswordProtectionEnabled"]
    );

    pub static PASSWORD_PROTECTION_HASH: ConfigKey<String> = ConfigKey {
        namespace: "gui",
        key: "password_protection_hash",
        default: String::new,
        validate: |_| Ok(()),
        description: "hash of the main window password; empty disables password checks",
        search_keywords: &["password", "protection", "hash", "security"],
        requires_restart: false,
        advanced: true,
        secret: true,
        legacy: &["GraphicalUserInterfaceSettings.PasswordProtectionHash"],
        bounds: None,
    };

    simple_key!(
        ON_CLOSE_ACTION,
        String,
        "gui",
        "on_close_action",
        "ASK".to_owned(),
        "action when closing the main window (ASK, EXIT, TO_TRAY, TO_TASKBAR)",
        &["close", "window", "tray", "exit"],
        false,
        &["GraphicalUserInterfaceSettings.OnCloseAction"]
    );

    simple_key!(
        ON_MINIMIZE_ACTION,
        String,
        "gui",
        "on_minimize_action",
        "TO_TASKBAR".to_owned(),
        "action when minimizing the main window (TO_TASKBAR, TO_TRAY)",
        &["minimize", "window", "tray", "taskbar"],
        false,
        &["GraphicalUserInterfaceSettings.OnMinimizeAction"]
    );

    simple_key!(
        BUBBLE_NOTIFY,
        Value,
        "gui",
        "bubble_notify",
        serde_json::json!({}),
        "bubble notification flags, timeout and anchor settings",
        &["bubble", "notification", "notify", "toast"],
        false,
        &["GraphicalUserInterfaceSettings.BubbleNotifyConfig"]
    );

    simple_key!(
        NEW_LINKS_ACTION,
        String,
        "gui",
        "new_links_action",
        "NOTHING".to_owned(),
        "attention action for newly added links (NOTHING, SWITCH, TO_FRONT, FOCUS)",
        &["linkgrabber", "new", "links", "focus", "front"],
        false,
        &["GraphicalUserInterfaceSettings.NewLinksActionV2"]
    );

    simple_key!(
        FLASH_TASKBAR,
        bool,
        "gui",
        "flash_taskbar",
        false,
        "flash the taskbar when new links arrive",
        &["taskbar", "flash", "window", "new", "links"],
        false,
        &["GraphicalUserInterfaceSettings.FlashTaskbar"]
    );

    simple_key!(
        SEARCH_HISTORY,
        Vec<String>,
        "gui",
        "search_history",
        Vec::new(),
        "remembered downloads and linkgrabber search terms",
        &["search", "history", "remember"],
        false,
        &["GraphicalUserInterfaceSettings.SearchHistory"]
    );

    simple_key!(
        ADVANCED_SETTINGS_SEARCH_HISTORY,
        Vec<String>,
        "gui",
        "advanced_settings_search_history",
        Vec::new(),
        "remembered advanced settings search terms",
        &["advanced", "settings", "search", "history"],
        false,
        &["GraphicalUserInterfaceSettings.AdvancedSettingsSearchHistory"]
    );

    simple_key!(
        BOTTOM_BAR_POSITION,
        String,
        "gui",
        "bottom_bar_position",
        "bottom".to_owned(),
        "docked position of the view action bars (top or bottom)",
        &["bottom", "bar", "position", "toolbar"],
        false,
        &["GraphicalUserInterfaceSettings.BottomBarPosition"]
    );

    simple_key!(
        DOWNLOADS_BOTTOM_BAR,
        Value,
        "gui",
        "downloads_bottom_bar",
        serde_json::json!({}),
        "customized downloads bottom action bar structure",
        &["downloads", "bottom", "bar", "menu", "structure"],
        false,
        &["GraphicalUserInterfaceSettings.DownloadsBottomBar"]
    );

    simple_key!(
        LINKGRABBER_BOTTOM_BAR,
        Value,
        "gui",
        "linkgrabber_bottom_bar",
        serde_json::json!({}),
        "customized linkgrabber bottom action bar structure",
        &["linkgrabber", "bottom", "bar", "menu", "structure"],
        false,
        &["GraphicalUserInterfaceSettings.LinkgrabberBottomBar"]
    );

    simple_key!(
        MENU_STRUCTURES,
        Value,
        "gui",
        "menu_structures",
        serde_json::json!({}),
        "customized menu, toolbar and tray structures",
        &["menu", "structure", "customize", "toolbar", "tray"],
        false,
        &["GraphicalUserInterfaceSettings.MenuStructures"]
    );

    int_key!(
        SEARCH_HISTORY_MAX_LENGTH,
        validate_search_history_max_length,
        "gui",
        "search_history_max_length",
        25,
        0,
        250,
        "maximum stored search history entries (0 disables history)",
        &["search", "history", "max", "length"],
        false,
        &["GraphicalUserInterfaceSettings.SearchHistoryMaxLength"]
    );

    simple_key!(
        CLIPBOARD_MONITORED,
        bool,
        "gui",
        "ClipboardMonitored",
        true,
        "monitor the clipboard for links",
        &["clipboard", "links", "monitor"],
        false,
        &["GraphicalUserInterfaceSettings.ClipboardMonitored"]
    );

    simple_key!(
        TRAY_GREY_ICON,
        bool,
        "gui",
        "tray_grey_icon",
        false,
        "dim the tray icon when downloads are idle",
        &["tray", "icon", "grey", "idle"],
        false,
        &["TrayConfig.greyIcon"]
    );

    simple_key!(
        TRAY_TOOLTIP_ENABLED,
        bool,
        "gui",
        "tray_tooltip_enabled",
        true,
        "show the tray icon tooltip",
        &["tray", "tooltip"],
        false,
        &["TrayConfig.tooltipEnabled"]
    );

    simple_key!(
        TRAY_SINGLE_CLICK_TOGGLE,
        bool,
        "gui",
        "tray_single_click_toggle",
        false,
        "single click on the tray icon toggles the main window",
        &["tray", "click", "window"],
        false,
        &["TrayConfig.singleClickToggleWindow"]
    );

    simple_key!(
        TRAY_CLIPBOARD_INDICATOR,
        bool,
        "gui",
        "tray_clipboard_indicator",
        false,
        "show the clipboard monitor indicator on the tray icon",
        &["tray", "clipboard", "indicator"],
        false,
        &["TrayConfig.clipboardIndicator"]
    );

    simple_key!(
        START_MINIMIZED,
        bool,
        "gui",
        "start_minimized",
        false,
        "start the main window minimized",
        &["start", "minimized", "window", "tray"],
        false,
        &["TrayConfig.startMinimized"]
    );

    simple_key!(
        TRAY_ONLY_IF_WINDOW_HIDDEN,
        bool,
        "gui",
        "tray_only_if_window_hidden",
        false,
        "show the tray icon only while the main window is hidden",
        &["tray", "window", "hidden", "minimized"],
        false,
        &["TrayConfig.trayOnlyIfWindowHidden"]
    );
}

/// `linkgrabber` namespace entries (`LinkgrabberSettings`).
pub mod linkgrabber {
    use super::*;

    simple_key!(
        AUTO_CONFIRM_ENABLED,
        bool,
        "linkgrabber",
        "auto_confirm_enabled",
        false,
        "automatically confirm crawled links into the download list",
        &["linkgrabber", "auto", "confirm"],
        false,
        &["LinkgrabberSettings.AutoConfirmEnabled"]
    );

    simple_key!(
        AUTO_START_ENABLED,
        bool,
        "linkgrabber",
        "auto_start_enabled",
        false,
        "automatically start downloads after auto-confirm",
        &["linkgrabber", "auto", "start"],
        false,
        &["LinkgrabberSettings.AutoStartEnabled"]
    );

    simple_key!(
        ADD_AT_TOP,
        bool,
        "linkgrabber",
        "add_at_top",
        false,
        "add newly crawled links at the top of the list",
        &["linkgrabber", "add", "top", "order"],
        false,
        &["LinkgrabberSettings.AddAtTop"]
    );

    int_key!(
        AUTO_CONFIRM_DELAY_SECONDS,
        validate_auto_confirm_delay_seconds,
        "linkgrabber",
        "auto_confirm_delay_seconds",
        5,
        1,
        3600,
        "delay before automatic link confirmation in seconds",
        &["linkgrabber", "auto", "confirm", "delay", "seconds"],
        false,
        &["LinkgrabberSettings.AutoConfirmDelaySeconds"]
    );

    simple_key!(
        QUICK_FILTER_SELECTION_ENABLED,
        bool,
        "linkgrabber",
        "quick_filter_selection_enabled",
        true,
        "select matching links when toggling quick filters",
        &["linkgrabber", "quick", "filter", "selection"],
        false,
        &["LinkgrabberSettings.QuickFilterSelectionEnabled"]
    );
}

/// `accounts` namespace entries (`AccountSettings`).
pub mod accounts {
    use super::*;

    simple_key!(
        USE_AVAILABLE_ACCOUNTS,
        bool,
        "accounts",
        "use_available_accounts",
        true,
        "use available premium accounts for downloads",
        &["accounts", "premium", "available", "use"],
        false,
        &[
            "GeneralSettings.UseAvailableAccounts",
            "AccountSettings.UseAvailableAccounts",
        ]
    );
}

/// `captcha` namespace entries (`CaptchaSettings`).
pub mod captcha {
    use super::*;

    simple_key!(
        CAPTCHA_MODE,
        String,
        "captcha",
        "CaptchaMode",
        "NORMAL".to_owned(),
        "captcha solver mode",
        &["captcha", "solver", "mode"],
        false,
        &["CaptchaSettings.CaptchaMode"]
    );

    int_min_key!(
        DEFAULT_CHALLENGE_TIMEOUT,
        validate_default_challenge_timeout,
        "captcha",
        "DefaultChallengeTimeout",
        600_000,
        1,
        "default captcha challenge timeout in milliseconds",
        &["captcha", "timeout", "challenge", "ttl"],
        false,
        &["CaptchaSettings.DefaultChallengeTimeout"]
    );

    int_key!(
        AUTO_CAPTCHA_PRIORITY_THRESHOLD,
        validate_auto_captcha_priority_threshold,
        "captcha",
        "AutoCaptchaPriorityThreshold",
        95,
        0,
        100,
        "priority threshold for automatic captcha solvers",
        &["captcha", "priority", "threshold", "auto", "solver"],
        false,
        &["CaptchaSettings.AutoCaptchaPriorityThreshold"]
    );

    simple_key!(
        AVOID_AUTO_SOLVER_FOR_LOGIN_CAPTCHAS,
        bool,
        "captcha",
        "AvoidAutoSolverForLoginCaptchas",
        false,
        "avoid automatic solvers for login captchas",
        &["captcha", "login", "auto", "solver"],
        false,
        &["CaptchaSettings.AvoidAutoSolverForLoginCaptchas"]
    );

    simple_key!(
        ON_HOSTER_CAPTCHA_TIMEOUT_ACTION,
        String,
        "captcha",
        "OnHosterCaptchaTimeoutAction",
        "SKIP".to_owned(),
        "action when a hoster captcha times out",
        &["captcha", "hoster", "timeout", "action"],
        false,
        &["CaptchaSettings.OnHosterCaptchaTimeoutAction"]
    );

    simple_key!(
        HOSTER_CAPTCHA_DIALOG_DEFAULT_ACTION,
        String,
        "captcha",
        "HosterCaptchaDialogDefaultAction",
        "SKIP_SINGLE".to_owned(),
        "default button in the hoster captcha dialog",
        &["captcha", "hoster", "dialog", "default", "action"],
        false,
        &["CaptchaSettings.HosterCaptchaDialogDefaultAction"]
    );

    simple_key!(
        SHOW_FILE_NAME_IN_CAPTCHA_DIALOG_ENABLED,
        bool,
        "captcha",
        "ShowFileNameInCaptchaDialogEnabled",
        true,
        "show the file name in the captcha dialog",
        &["captcha", "dialog", "filename", "show"],
        false,
        &["CaptchaSettings.ShowFileNameInCaptchaDialogEnabled"]
    );

    simple_key!(
        CLOUDFLARE_SOLVER_ENABLED,
        bool,
        "captcha",
        "CloudflareSolverEnabled",
        true,
        "solve cloudflare challenges with the external cf-solve helper (env RD_CF_SOLVER_ENABLED)",
        &["cloudflare", "challenge", "solver", "enabled", "cf-solve"],
        false,
        &[]
    );

    simple_key!(
        CLOUDFLARE_SOLVER_PATH,
        String,
        "captcha",
        "CloudflareSolverPath",
        "cf-solve".to_owned(),
        "path to the cf-solve helper binary (env RD_CF_SOLVER_PATH)",
        &[
            "cloudflare",
            "challenge",
            "solver",
            "path",
            "binary",
            "cf-solve"
        ],
        false,
        &[]
    );

    int_key!(
        CLOUDFLARE_SOLVER_TIMEOUT_SECONDS,
        validate_cloudflare_solver_timeout_seconds,
        "captcha",
        "CloudflareSolverTimeoutSeconds",
        30,
        5,
        120,
        "cf-solve timeout in seconds (env RD_CF_SOLVER_TIMEOUT_SECS)",
        &["cloudflare", "challenge", "solver", "timeout", "cf-solve"],
        false,
        &[]
    );
}

/// Minimal `linkcrawler` namespace entries.
pub mod linkcrawler {
    use super::*;

    int_key!(
        MAX_CRAWLER_THREADS,
        validate_max_crawler_threads,
        "linkcrawler",
        "MaxCrawlerThreads",
        12,
        1,
        64,
        "number of crawler worker threads (restart)",
        &["crawler", "threads", "workers"],
        true,
        &["LinkCrawlerConfig.MaxCrawlerThreads"]
    );
}

/// Minimal `linkchecker` namespace entries.
pub mod linkchecker {
    use super::*;

    int_key!(
        MAX_THREADS,
        validate_max_threads,
        "linkchecker",
        "MaxThreads",
        4,
        1,
        64,
        "number of link checker worker threads (restart)",
        &["linkchecker", "threads", "workers"],
        true,
        &["LinkCheckerConfig.MaxThreads"]
    );
}

/// `myjdownloader` namespace entries.
pub mod myjdownloader {
    use super::*;

    simple_key!(
        SERVER_HOST,
        String,
        "myjdownloader",
        "ServerHost",
        "api.jdownloader.org".to_owned(),
        "MyJDownloader server host",
        &["myjd", "myjdownloader", "server", "host"],
        true,
        &["MyJDownloaderSettings.ServerHost"]
    );

    simple_key!(
        AUTO_CONNECT,
        bool,
        "myjdownloader",
        "AutoConnect",
        true,
        "connect to MyJDownloader automatically on startup",
        &["myjd", "myjdownloader", "auto", "connect"],
        false,
        &["MyJDownloaderSettings.AutoConnectEnabledV2"]
    );

    simple_key!(
        DEVICE_NAME,
        String,
        "myjdownloader",
        "DeviceName",
        String::new(),
        "MyJDownloader device name; empty derives the host default",
        &["myjd", "myjdownloader", "device", "name"],
        false,
        &["MyJDownloaderSettings.DeviceName"]
    );

    simple_key!(
        DIRECT_CONNECT_MODE,
        String,
        "myjdownloader",
        "DirectConnectMode",
        "LAN".to_owned(),
        "direct connection mode (NONE, LAN, LAN_WAN_MANUAL, LAN_WAN_UPNP)",
        &["myjd", "myjdownloader", "direct", "connect", "mode"],
        true,
        &["MyJDownloaderSettings.DirectConnectMode"]
    );
}

/// `packagizer` namespace entries.
pub mod packagizer {
    use super::*;

    simple_key!(
        PACKAGIZER_ENABLED,
        bool,
        "packagizer",
        "PackagizerEnabled",
        true,
        "enable the packagizer rules engine",
        &["packagizer", "rules", "enabled"],
        false,
        &["PackagizerSettings.PackagizerEnabled"]
    );

    simple_key!(
        RULE_LIST,
        Vec<Value>,
        "packagizer",
        "RuleList",
        Vec::new(),
        "packagizer rule objects",
        &["packagizer", "rules", "list"],
        false,
        &["PackagizerSettings.RuleList"]
    );
}

/// `linkfilter` namespace entries.
pub mod linkfilter {
    use super::*;

    simple_key!(
        LINK_FILTER_ENABLED,
        bool,
        "linkfilter",
        "LinkFilterEnabled",
        true,
        "enable the link filter rules engine",
        &["linkfilter", "filter", "rules", "enabled"],
        false,
        &["LinkFilterSettings.LinkFilterEnabled"]
    );

    simple_key!(
        FILTER_LIST,
        Vec<Value>,
        "linkfilter",
        "FilterList",
        Vec::new(),
        "link filter rule objects",
        &["linkfilter", "filter", "rules", "list"],
        false,
        &["LinkFilterSettings.FilterList"]
    );
}

/// `api` namespace entries.
pub mod api {
    use super::*;

    simple_key!(
        REMOTE_API_ENABLED,
        bool,
        "api",
        "RemoteAPIEnabled",
        false,
        "enable the local RemoteAPI server",
        &["api", "remote", "server", "enabled"],
        true,
        &["RemoteAPIConfig.RemoteAPIEnabled"]
    );

    int_key!(
        REMOTE_API_PORT,
        validate_remote_api_port,
        "api",
        "RemoteAPIPort",
        3128,
        1,
        65535,
        "local RemoteAPI server port",
        &["api", "remote", "port"],
        true,
        &["RemoteAPIConfig.RemoteAPIPort"]
    );

    pub static REMOTE_API_TOKEN: ConfigKey<String> = ConfigKey {
        namespace: "api",
        key: "RemoteAPIToken",
        default: String::new,
        validate: |_| Ok(()),
        description: "static token for the local RemoteAPI; empty rejects every request",
        search_keywords: &["api", "remote", "token", "auth", "secret"],
        requires_restart: true,
        advanced: true,
        secret: true,
        legacy: &["RemoteAPIConfig.RemoteAPIToken"],
        bounds: None,
    };

    simple_key!(
        CNL2_ENABLED,
        bool,
        "api",
        "CNL2Enabled",
        true,
        "enable the CNL2/FlashGot interface on localhost",
        &["api", "cnl2", "flashgot", "extern", "enabled"],
        false,
        &["RemoteAPIConfig.ExternInterfaceEnabled"]
    );

    int_key!(
        CNL2_PORT,
        validate_cnl2_port,
        "api",
        "CNL2Port",
        9666,
        1,
        65535,
        "CNL2/FlashGot local port",
        &["api", "cnl2", "flashgot", "port"],
        true,
        &["RemoteAPIConfig.CNL2Port"]
    );

    simple_key!(
        CNL2_WHITELIST,
        Vec<String>,
        "api",
        "CNL2Whitelist",
        Vec::new(),
        "origins allowed to add links through CNL2 without confirmation",
        &["api", "cnl2", "flashgot", "whitelist", "allowed"],
        false,
        &["RemoteAPIConfig.ExternInterfaceAuth"]
    );
}

/// `reconnect` namespace entries.
pub mod reconnect {
    use super::*;

    simple_key!(
        AUTO_RECONNECT_ENABLED,
        bool,
        "reconnect",
        "AutoReconnectEnabled",
        true,
        "reconnect when the IP is blocked",
        &["reconnect", "ip", "enabled"],
        false,
        &["ReconnectConfig.AutoReconnectEnabled"]
    );

    simple_key!(
        ACTIVE_PLUGIN_ID,
        String,
        "reconnect",
        "ActivePluginID",
        String::new(),
        "selected reconnect plugin id",
        &["reconnect", "plugin", "active", "router"],
        false,
        &["ReconnectConfig.ActivePluginID"]
    );

    simple_key!(
        GLOBAL_IP_CHECK_URL,
        String,
        "reconnect",
        "GlobalIPCheckUrl",
        "http://ipcheck0.jdownloader.org".to_owned(),
        "custom external IP check URL",
        &["reconnect", "ip", "check", "url"],
        false,
        &["ReconnectConfig.GlobalIPCheckUrl"]
    );

    simple_key!(
        GLOBAL_IP_CHECK_PATTERN,
        String,
        "reconnect",
        "GlobalIPCheckPattern",
        r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})".to_owned(),
        "regular expression extracted from the IP check response",
        &["reconnect", "ip", "check", "pattern", "regex"],
        false,
        &["ReconnectConfig.GlobalIPCheckPattern"]
    );

    int_min_key!(
        SECONDS_TO_WAIT_FOR_IP_CHANGE,
        validate_seconds_to_wait_for_ip_change,
        "reconnect",
        "SecondsToWaitForIPChange",
        300,
        0,
        "seconds to wait for the IP to change after reconnect",
        &["reconnect", "ip", "wait", "timeout"],
        false,
        &["ReconnectConfig.SecondsToWaitForIPChange"]
    );

    int_key!(
        MAX_RECONNECT_RETRY_NUM,
        validate_max_reconnect_retry_num,
        "reconnect",
        "MaxReconnectRetryNum",
        5,
        -1,
        100,
        "maximum reconnect retries per invocation (-1 unbounded)",
        &["reconnect", "retries", "attempts", "max"],
        false,
        &["ReconnectConfig.MaxReconnectRetryNum"]
    );

    int_min_key!(
        SECONDS_BEFORE_FIRST_IP_CHECK,
        validate_seconds_before_first_ip_check,
        "reconnect",
        "SecondsBeforeFirstIPCheck",
        5,
        0,
        "seconds to wait before the first IP check after reconnect",
        &["reconnect", "ip", "check", "delay"],
        false,
        &["ReconnectConfig.SecondsBeforeFirstIPCheck"]
    );
}

/// `extraction` namespace entries (`ExtractionConfig`).
pub mod extraction {
    use super::*;

    simple_key!(
        EXTRACTION_PATH,
        String,
        "extraction",
        "ExtractionPath",
        String::new(),
        "custom extraction target folder; empty extracts next to the archive",
        &["extraction", "folder", "path", "target"],
        false,
        &[
            "ExtractionConfig.CustomExtractionPath",
            "ExtractionConfig.ExtractionPath",
        ]
    );

    simple_key!(
        SUBFOLDER_BY_PACKAGE,
        bool,
        "extraction",
        "SubfolderByPackage",
        false,
        "extract archives into a per-package subfolder",
        &["extraction", "subfolder", "package"],
        false,
        &["ExtractionConfig.SubpathEnabled"]
    );

    simple_key!(
        DELETE_ARCHIVE_AFTER_EXTRACTION,
        bool,
        "extraction",
        "DeleteArchiveAfterExtraction",
        false,
        "delete archive files after successful extraction",
        &["extraction", "delete", "archive", "cleanup"],
        false,
        &["ExtractionConfig.DeleteArchiveFilesAfterExtractionAction"]
    );

    simple_key!(
        IF_FILE_EXISTS_ACTION,
        rd_core::IfFileExistsAction,
        "extraction",
        "IfFileExistsAction",
        rd_core::IfFileExistsAction::AskForEachFile,
        "collision handling for extracted files",
        &["extraction", "exists", "overwrite", "rename", "skip"],
        false,
        &["ExtractionConfig.IfFileExistsAction"]
    );

    simple_key!(
        ORPHANED_ARCHIVES_ACTION,
        String,
        "extraction",
        "OrphanedArchivesAction",
        "KEEP".to_owned(),
        "handling for archives whose download links were removed (KEEP, DELETE, ASK)",
        &["extraction", "orphaned", "archives", "cleanup"],
        false,
        &["ExtractionConfig.OrphanedArchivesAction"]
    );

    simple_key!(
        DELETE_INFO_FILES,
        bool,
        "extraction",
        "DeleteInfoFiles",
        false,
        "delete sibling info files after extraction",
        &["extraction", "delete", "info", "files"],
        false,
        &["ExtractionConfig.DeleteInfoFilesAfterExtraction"]
    );

    simple_key!(
        KEEP_ORIGINAL_DATE,
        bool,
        "extraction",
        "KeepOriginalDate",
        true,
        "restore original file dates from archives",
        &["extraction", "original", "date", "timestamp"],
        false,
        &["ExtractionConfig.UseOriginalFileDate"]
    );
}

/// `proxy` namespace entries (`ProxyConfig`).
pub mod proxy {
    use super::*;

    int_min_key!(
        PROXY_HOST_BAN_TIMEOUT,
        validate_proxy_host_ban_timeout,
        "proxy",
        "ProxyHostBanTimeout",
        900_000,
        0,
        "proxy host ban timeout in milliseconds",
        &["proxy", "ban", "timeout", "host"],
        false,
        &["GeneralSettings.ProxyHostBanTimeout"]
    );

    simple_key!(
        PROXY_LIST,
        Vec<Value>,
        "proxy",
        "ProxyList",
        Vec::new(),
        "configured proxy records",
        &["proxy", "list", "servers"],
        false,
        &["ProxyConfig.ProxyList"]
    );
}

/// Every registered key.
pub static ALL_KEYS: &[&dyn ConfigKeyDef] = &[
    &general::MAX_SIMULTANE_DOWNLOADS,
    &general::MAX_FORCED_DOWNLOADS,
    &general::MAX_SIMULTANE_DOWNLOADS_PER_HOST,
    &general::MAX_CHUNKS_PER_FILE,
    &general::MAX_PLUGIN_RETRIES,
    &general::FORCED_FREE_SPACE_ON_DISK,
    &general::DOWNLOAD_SPEED_LIMIT,
    &general::DOWNLOAD_SPEED_LIMIT_ENABLED,
    &general::PAUSE_SPEED,
    &general::LINK_CHECK_THREADS,
    &general::CRAWLER_THREADS,
    &general::IF_FILE_EXISTS_ACTION,
    &general::DEFAULT_DOWNLOAD_FOLDER,
    &laf::COLOR_ACCENT,
    &gui::THEME,
    &gui::ICON_SET,
    &gui::SILENT_MODE,
    &gui::ALWAYS_ON_TOP,
    &gui::TITLE_PATTERN,
    &gui::WINDOW_GEOMETRY,
    &gui::LINKGRABBER_SIDEBAR_VISIBLE,
    &gui::DOWNLOADS_OVERVIEW_VISIBLE,
    &gui::PROPERTIES_VISIBLE,
    &gui::DOWNLOADS_TABLE_STATE,
    &gui::LINKGRABBER_TABLE_STATE,
    &gui::SETTINGS_SECTION,
    &gui::DIALOG_STATE,
    &gui::DONT_SHOW_AGAIN,
    &gui::DIALOG_SIZES,
    &gui::PASSWORD_PROTECTION_ENABLED,
    &gui::PASSWORD_PROTECTION_HASH,
    &gui::ON_CLOSE_ACTION,
    &gui::ON_MINIMIZE_ACTION,
    &gui::BUBBLE_NOTIFY,
    &gui::NEW_LINKS_ACTION,
    &gui::FLASH_TASKBAR,
    &gui::SEARCH_HISTORY,
    &gui::ADVANCED_SETTINGS_SEARCH_HISTORY,
    &gui::BOTTOM_BAR_POSITION,
    &gui::DOWNLOADS_BOTTOM_BAR,
    &gui::LINKGRABBER_BOTTOM_BAR,
    &gui::MENU_STRUCTURES,
    &gui::SEARCH_HISTORY_MAX_LENGTH,
    &gui::CLIPBOARD_MONITORED,
    &gui::TRAY_GREY_ICON,
    &gui::TRAY_TOOLTIP_ENABLED,
    &gui::TRAY_SINGLE_CLICK_TOGGLE,
    &gui::TRAY_CLIPBOARD_INDICATOR,
    &gui::START_MINIMIZED,
    &gui::TRAY_ONLY_IF_WINDOW_HIDDEN,
    &linkgrabber::AUTO_CONFIRM_ENABLED,
    &linkgrabber::AUTO_START_ENABLED,
    &linkgrabber::ADD_AT_TOP,
    &linkgrabber::AUTO_CONFIRM_DELAY_SECONDS,
    &linkgrabber::QUICK_FILTER_SELECTION_ENABLED,
    &accounts::USE_AVAILABLE_ACCOUNTS,
    &captcha::CAPTCHA_MODE,
    &captcha::DEFAULT_CHALLENGE_TIMEOUT,
    &captcha::AUTO_CAPTCHA_PRIORITY_THRESHOLD,
    &captcha::AVOID_AUTO_SOLVER_FOR_LOGIN_CAPTCHAS,
    &captcha::ON_HOSTER_CAPTCHA_TIMEOUT_ACTION,
    &captcha::HOSTER_CAPTCHA_DIALOG_DEFAULT_ACTION,
    &captcha::SHOW_FILE_NAME_IN_CAPTCHA_DIALOG_ENABLED,
    &captcha::CLOUDFLARE_SOLVER_ENABLED,
    &captcha::CLOUDFLARE_SOLVER_PATH,
    &captcha::CLOUDFLARE_SOLVER_TIMEOUT_SECONDS,
    &linkcrawler::MAX_CRAWLER_THREADS,
    &linkchecker::MAX_THREADS,
    &myjdownloader::SERVER_HOST,
    &myjdownloader::AUTO_CONNECT,
    &myjdownloader::DEVICE_NAME,
    &myjdownloader::DIRECT_CONNECT_MODE,
    &packagizer::PACKAGIZER_ENABLED,
    &packagizer::RULE_LIST,
    &linkfilter::LINK_FILTER_ENABLED,
    &linkfilter::FILTER_LIST,
    &api::REMOTE_API_ENABLED,
    &api::REMOTE_API_PORT,
    &api::REMOTE_API_TOKEN,
    &api::CNL2_ENABLED,
    &api::CNL2_PORT,
    &api::CNL2_WHITELIST,
    &reconnect::AUTO_RECONNECT_ENABLED,
    &reconnect::ACTIVE_PLUGIN_ID,
    &reconnect::GLOBAL_IP_CHECK_URL,
    &reconnect::GLOBAL_IP_CHECK_PATTERN,
    &reconnect::SECONDS_TO_WAIT_FOR_IP_CHANGE,
    &reconnect::MAX_RECONNECT_RETRY_NUM,
    &reconnect::SECONDS_BEFORE_FIRST_IP_CHECK,
    &extraction::EXTRACTION_PATH,
    &extraction::SUBFOLDER_BY_PACKAGE,
    &extraction::DELETE_ARCHIVE_AFTER_EXTRACTION,
    &extraction::IF_FILE_EXISTS_ACTION,
    &extraction::ORPHANED_ARCHIVES_ACTION,
    &extraction::DELETE_INFO_FILES,
    &extraction::KEEP_ORIGINAL_DATE,
    &proxy::PROXY_HOST_BAN_TIMEOUT,
    &proxy::PROXY_LIST,
];

/// Looks up a registered key by exact namespace and key.
#[must_use]
pub fn lookup(namespace: &str, key: &str) -> Option<&'static dyn ConfigKeyDef> {
    ALL_KEYS
        .iter()
        .copied()
        .find(|def| def.namespace() == namespace && def.key() == key)
}

/// True when the namespace has at least one registered key.
#[must_use]
pub fn is_namespace(namespace: &str) -> bool {
    ALL_KEYS.iter().any(|def| def.namespace() == namespace)
}

/// Sorted unique registered namespace names.
#[must_use]
pub fn namespaces() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = ALL_KEYS.iter().map(|def| def.namespace()).collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// All registered keys in a namespace.
pub fn keys_for_namespace(namespace: &str) -> impl Iterator<Item = &'static dyn ConfigKeyDef> {
    let namespace = namespace.to_owned();
    ALL_KEYS
        .iter()
        .copied()
        .filter(move |def| def.namespace() == namespace)
}

/// Simple legacy interface name for a namespace.
#[must_use]
pub fn interface_simple_name(namespace: &str) -> Option<&'static str> {
    let name = match namespace {
        "general" => "GeneralSettings",
        "gui" => "GraphicalUserInterfaceSettings",
        "laf" => "LAFSettings",
        "linkgrabber" => "LinkgrabberSettings",
        "accounts" => "AccountSettings",
        "captcha" => "CaptchaSettings",
        "extraction" => "ExtractionConfig",
        "proxy" => "ProxyConfig",
        "myjdownloader" => "MyJDownloaderSettings",
        "linkcrawler" => "LinkCrawlerConfig",
        "linkchecker" => "LinkCheckerConfig",
        "packagizer" => "PackagizerSettings",
        "linkfilter" => "LinkFilterSettings",
        "api" => "RemoteAPIConfig",
        "reconnect" => "ReconnectConfig",
        _ => return None,
    };
    Some(name)
}

/// Resolves a namespace name, simple interface name, or FQCN alias to the
/// canonical namespace.
#[must_use]
pub fn resolve_namespace_alias(input: &str) -> Option<&'static str> {
    if let Some(def) = ALL_KEYS.iter().find(|def| def.namespace() == input) {
        return Some(def.namespace());
    }
    let last_segment = input.rsplit('.').next().unwrap_or(input);
    let json_stem = input
        .len()
        .checked_sub(5)
        .and_then(|i| input.get(i..).map(|suffix| (i, suffix)))
        .filter(|(_, suffix)| suffix.eq_ignore_ascii_case(".json"))
        .map(|(i, _)| &input[..i]);
    for def in ALL_KEYS {
        let ns = def.namespace();
        let simple = interface_simple_name(ns).unwrap_or(ns);
        if input.eq_ignore_ascii_case(ns)
            || input.eq_ignore_ascii_case(simple)
            || last_segment.eq_ignore_ascii_case(simple)
            || json_stem.is_some_and(|stem| stem.eq_ignore_ascii_case(simple))
        {
            return Some(ns);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_is_unique_and_complete() {
        let mut seen = HashSet::new();
        for def in ALL_KEYS {
            assert!(
                seen.insert((def.namespace(), def.key())),
                "duplicate key {}.{}",
                def.namespace(),
                def.key()
            );
            assert!(
                !def.description().is_empty(),
                "missing description for {}",
                def.id()
            );
            def.validate_json(&def.default_json())
                .unwrap_or_else(|e| panic!("default for {} invalid: {e}", def.id()));
        }
    }

    #[test]
    fn general_defaults_match_contract() {
        assert_eq!(general::MAX_SIMULTANE_DOWNLOADS.default_value(), 3);
        assert_eq!(general::MAX_FORCED_DOWNLOADS.default_value(), 5);
        assert_eq!(general::MAX_SIMULTANE_DOWNLOADS_PER_HOST.default_value(), 1);
        assert_eq!(general::MAX_CHUNKS_PER_FILE.default_value(), 1);
        assert_eq!(general::MAX_PLUGIN_RETRIES.default_value(), 3);
        assert_eq!(general::FORCED_FREE_SPACE_ON_DISK.default_value(), 128);
        assert_eq!(general::DOWNLOAD_SPEED_LIMIT.default_value(), 51200);
        assert_eq!(general::PAUSE_SPEED.default_value(), 10240);
        assert_eq!(general::LINK_CHECK_THREADS.default_value(), 4);
        assert_eq!(general::CRAWLER_THREADS.default_value(), 12);
        assert_eq!(
            general::IF_FILE_EXISTS_ACTION.default_value(),
            rd_core::IfFileExistsAction::AskForEachFile
        );
        assert_eq!(general::DEFAULT_DOWNLOAD_FOLDER.default_value(), "");
    }

    const SHARED_KEYS: &[(&str, &str)] = &[
        ("gui", "theme"),
        ("gui", "icon_set"),
        ("gui", "silent_mode"),
        ("gui", "always_on_top"),
        ("gui", "title_pattern"),
        ("gui", "window_geometry"),
        ("gui", "linkgrabber_sidebar_visible"),
        ("gui", "downloads_overview_visible"),
        ("gui", "properties_visible"),
        ("gui", "downloads_table_state"),
        ("gui", "linkgrabber_table_state"),
        ("gui", "settings_section"),
        ("gui", "dialog_state"),
        ("gui", "dont_show_again"),
        ("gui", "dialog_sizes"),
        ("gui", "password_protection_enabled"),
        ("gui", "password_protection_hash"),
        ("gui", "on_close_action"),
        ("gui", "on_minimize_action"),
        ("gui", "bubble_notify"),
        ("gui", "new_links_action"),
        ("gui", "flash_taskbar"),
        ("gui", "search_history"),
        ("gui", "advanced_settings_search_history"),
        ("gui", "bottom_bar_position"),
        ("gui", "downloads_bottom_bar"),
        ("gui", "linkgrabber_bottom_bar"),
        ("gui", "menu_structures"),
        ("gui", "search_history_max_length"),
        ("gui", "ClipboardMonitored"),
        ("gui", "start_minimized"),
        ("gui", "tray_only_if_window_hidden"),
        ("linkgrabber", "auto_confirm_enabled"),
        ("linkgrabber", "auto_start_enabled"),
        ("linkgrabber", "add_at_top"),
        ("linkgrabber", "auto_confirm_delay_seconds"),
        ("linkgrabber", "quick_filter_selection_enabled"),
        ("accounts", "use_available_accounts"),
        ("captcha", "CaptchaMode"),
        ("captcha", "DefaultChallengeTimeout"),
        ("captcha", "AutoCaptchaPriorityThreshold"),
        ("captcha", "AvoidAutoSolverForLoginCaptchas"),
        ("captcha", "OnHosterCaptchaTimeoutAction"),
        ("captcha", "HosterCaptchaDialogDefaultAction"),
        ("captcha", "ShowFileNameInCaptchaDialogEnabled"),
        ("reconnect", "AutoReconnectEnabled"),
        ("reconnect", "ActivePluginID"),
        ("reconnect", "GlobalIPCheckUrl"),
        ("reconnect", "GlobalIPCheckPattern"),
        ("reconnect", "SecondsToWaitForIPChange"),
        ("reconnect", "MaxReconnectRetryNum"),
        ("reconnect", "SecondsBeforeFirstIPCheck"),
        ("extraction", "ExtractionPath"),
        ("extraction", "SubfolderByPackage"),
        ("extraction", "DeleteArchiveAfterExtraction"),
        ("extraction", "IfFileExistsAction"),
        ("extraction", "OrphanedArchivesAction"),
        ("extraction", "DeleteInfoFiles"),
        ("extraction", "KeepOriginalDate"),
        ("proxy", "ProxyHostBanTimeout"),
        ("proxy", "ProxyList"),
        ("api", "RemoteAPIEnabled"),
        ("api", "RemoteAPIPort"),
        ("api", "RemoteAPIToken"),
        ("api", "CNL2Enabled"),
        ("api", "CNL2Port"),
        ("api", "CNL2Whitelist"),
        ("packagizer", "PackagizerEnabled"),
        ("packagizer", "RuleList"),
        ("linkfilter", "LinkFilterEnabled"),
        ("linkfilter", "FilterList"),
        ("myjdownloader", "ServerHost"),
        ("myjdownloader", "AutoConnect"),
        ("myjdownloader", "DeviceName"),
        ("myjdownloader", "DirectConnectMode"),
    ];

    #[test]
    fn every_shared_key_is_registered_with_valid_default() {
        for (namespace, key) in SHARED_KEYS {
            let def = lookup(namespace, key)
                .unwrap_or_else(|| panic!("missing shared key {namespace}.{key}"));
            def.validate_json(&def.default_json())
                .unwrap_or_else(|e| panic!("default for {namespace}.{key} invalid: {e}"));
        }
    }

    #[test]
    fn cloudflare_solver_keys_defaults_and_bounds() {
        assert!(captcha::CLOUDFLARE_SOLVER_ENABLED.default_value());
        assert_eq!(captcha::CLOUDFLARE_SOLVER_PATH.default_value(), "cf-solve");
        assert_eq!(
            captcha::CLOUDFLARE_SOLVER_TIMEOUT_SECONDS.default_value(),
            30
        );
        for key in [
            "CloudflareSolverEnabled",
            "CloudflareSolverPath",
            "CloudflareSolverTimeoutSeconds",
        ] {
            assert!(lookup("captcha", key).is_some(), "missing captcha.{key}");
        }
        let timeout =
            lookup("captcha", "CloudflareSolverTimeoutSeconds").expect("timeout key registered");
        for bad in [0, 121] {
            assert!(
                timeout.validate_json(&serde_json::json!(bad)).is_err(),
                "timeout {bad} must be rejected"
            );
        }
        for good in [5, 120] {
            assert!(
                timeout.validate_json(&serde_json::json!(good)).is_ok(),
                "timeout {good} must be accepted"
            );
        }
    }

    #[test]
    fn new_namespaces_map_to_legacy_simple_names() {
        assert_eq!(
            interface_simple_name("linkgrabber"),
            Some("LinkgrabberSettings")
        );
        assert_eq!(interface_simple_name("accounts"), Some("AccountSettings"));
        assert_eq!(
            interface_simple_name("extraction"),
            Some("ExtractionConfig")
        );
        assert_eq!(interface_simple_name("proxy"), Some("ProxyConfig"));
        assert_eq!(
            resolve_namespace_alias("LinkgrabberSettings"),
            Some("linkgrabber")
        );
        assert_eq!(
            resolve_namespace_alias("org.jdownloader.settings.AccountSettings"),
            Some("accounts")
        );
        assert_eq!(
            resolve_namespace_alias("ExtractionConfig.json"),
            Some("extraction")
        );
        assert_eq!(resolve_namespace_alias("ProxyConfig"), Some("proxy"));
        assert!(lookup("extraction", "IfFileExistsAction").is_some());
        assert!(lookup("proxy", "ProxyList").is_some());
        assert!(resolve_namespace_alias("UnknownNamespace").is_none());
    }

    #[test]
    fn shared_defaults_are_exact_and_secret_is_marked() {
        assert_eq!(
            gui::TITLE_PATTERN.default_value(),
            "RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|"
        );
        assert_eq!(gui::ON_CLOSE_ACTION.default_value(), "ASK");
        assert_eq!(gui::ON_MINIMIZE_ACTION.default_value(), "TO_TASKBAR");
        assert_eq!(gui::SEARCH_HISTORY_MAX_LENGTH.default_value(), 25);
        assert!(lookup("gui", "password_protection_hash")
            .expect("hash key")
            .secret());
        assert!(!linkgrabber::AUTO_CONFIRM_ENABLED.default_value());
        assert!(!linkgrabber::AUTO_START_ENABLED.default_value());
        assert!(linkgrabber::QUICK_FILTER_SELECTION_ENABLED.default_value());
        assert!(accounts::USE_AVAILABLE_ACCOUNTS.default_value());
        assert_eq!(captcha::DEFAULT_CHALLENGE_TIMEOUT.default_value(), 600_000);
        assert_eq!(captcha::AUTO_CAPTCHA_PRIORITY_THRESHOLD.default_value(), 95);
        assert_eq!(
            reconnect::SECONDS_TO_WAIT_FOR_IP_CHANGE.default_value(),
            300
        );
        assert_eq!(reconnect::MAX_RECONNECT_RETRY_NUM.default_value(), 5);
        assert_eq!(reconnect::SECONDS_BEFORE_FIRST_IP_CHECK.default_value(), 5);
        assert_eq!(
            extraction::IF_FILE_EXISTS_ACTION.default_value(),
            rd_core::IfFileExistsAction::AskForEachFile
        );
        assert!(!extraction::DELETE_INFO_FILES.default_value());
        assert!(extraction::KEEP_ORIGINAL_DATE.default_value());
        assert_eq!(proxy::PROXY_HOST_BAN_TIMEOUT.default_value(), 900_000);
        assert!(api::CNL2_ENABLED.default_value());
        assert_eq!(api::REMOTE_API_TOKEN.default_value(), "");
        assert!(api::REMOTE_API_TOKEN.secret);
        assert_eq!(api::CNL2_PORT.default_value(), 9666);
        assert!(myjdownloader::AUTO_CONNECT.default_value());
        assert_eq!(myjdownloader::DIRECT_CONNECT_MODE.default_value(), "LAN");
        assert_eq!(
            gui::WINDOW_GEOMETRY.default_value()["width"],
            serde_json::json!(800)
        );
    }
}
