//! Downloads view-models: columns, persistence state, toolbar/bottom bar
//! availability, status bar aggregation and cell formatting.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;

use rd_core::units::{format_bytes, format_duration, format_eta, format_speed, percent_loaded};
use rd_core::{Availability, FinalLinkState, LinkId, LinkStatus, PackageId, Priority, SkipReason};
use rd_i18n::I18n;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::shortcuts::Platform;
use crate::state::{AppState, AutoConfirmStatus, EngineState, STATUS_BAR_HEIGHT};
use crate::table::{
    Column, NodeId, QuickFilter, SelectionSnapshot, SortState, StatusPreset, TableProjection,
};

/// Column metadata shared by column chooser, sizing and header sort.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColumnDef {
    /// Column id.
    pub column: crate::table::Column,
    /// Sortable header.
    pub sortable: bool,
    /// Value changes from live row deltas.
    pub live: bool,
    /// Shown by default.
    pub default_visible: bool,
    /// Default width in logical pixels.
    pub width: f32,
    /// Minimum width in logical pixels.
    pub min_width: f32,
    /// Maximum width in logical pixels.
    pub max_width: f32,
}

const fn col(
    column: crate::table::Column,
    sortable: bool,
    live: bool,
    default_visible: bool,
    width: f32,
    min_width: f32,
    max_width: f32,
) -> ColumnDef {
    ColumnDef {
        column,
        sortable,
        live,
        default_visible,
        width,
        min_width,
        max_width,
    }
}

/// All Downloads table columns with legacy sortability and live flags (doc 16 §3.1).
pub const DOWNLOAD_COLUMNS: &[ColumnDef] = &[
    col(Column::File, true, false, true, 350.0, 100.0, 600.0),
    col(Column::Size, true, true, true, 90.0, 60.0, 160.0),
    col(Column::Hoster, true, false, true, 83.0, 60.0, 240.0),
    col(Column::Speed, true, true, true, 130.0, 70.0, 160.0),
    col(Column::Eta, true, true, true, 100.0, 60.0, 140.0),
    col(Column::Progress, true, true, true, 100.0, 80.0, 220.0),
    col(Column::Loaded, true, true, true, 90.0, 70.0, 160.0),
    col(Column::AddedDate, true, false, true, 95.0, 80.0, 180.0),
    col(Column::Priority, true, false, true, 100.0, 64.0, 120.0),
    col(Column::Availability, true, false, true, 100.0, 70.0, 140.0),
    col(Column::Part, true, false, false, 100.0, 40.0, 160.0),
    col(Column::Url, true, false, false, 100.0, 80.0, 600.0),
    col(Column::Connection, true, true, false, 100.0, 70.0, 200.0),
    col(
        Column::CandidateGateway,
        true,
        true,
        false,
        100.0,
        70.0,
        240.0,
    ),
    col(
        Column::CandidateAccount,
        true,
        true,
        false,
        100.0,
        70.0,
        240.0,
    ),
    col(Column::Task, true, true, false, 100.0, 70.0, 300.0),
    col(Column::Remaining, true, true, false, 100.0, 60.0, 160.0),
    col(
        Column::EnabledDisabled,
        true,
        false,
        false,
        22.0,
        22.0,
        90.0,
    ),
    col(Column::ModifiedDate, true, false, false, 100.0, 80.0, 180.0),
    col(Column::FinishedDate, true, false, false, 100.0, 80.0, 180.0),
    col(Column::Duration, true, true, false, 100.0, 70.0, 160.0),
    col(
        Column::DownloadFolder,
        true,
        false,
        false,
        100.0,
        90.0,
        500.0,
    ),
    col(Column::ExtractTo, true, false, false, 100.0, 90.0, 500.0),
    col(Column::Comment, true, false, false, 100.0, 80.0, 400.0),
    col(Column::LinkId, true, false, false, 100.0, 60.0, 160.0),
    col(
        Column::DownloadPassword,
        true,
        false,
        false,
        100.0,
        80.0,
        240.0,
    ),
    col(Column::Checksum, true, false, false, 100.0, 80.0, 320.0),
    col(Column::FileType, true, false, false, 100.0, 60.0, 140.0),
    col(Column::HasCaptcha, true, false, false, 100.0, 56.0, 140.0),
    col(
        Column::CaptchaAttempts,
        true,
        true,
        false,
        100.0,
        64.0,
        140.0,
    ),
    col(Column::CaptchaType, true, false, false, 100.0, 70.0, 200.0),
    col(
        Column::ExpectedCaptchaType,
        true,
        false,
        false,
        100.0,
        80.0,
        220.0,
    ),
    col(Column::FileSize, true, true, false, 100.0, 60.0, 160.0),
    col(Column::FileCount, true, false, false, 100.0, 56.0, 140.0),
    col(
        Column::EnabledFileCount,
        true,
        false,
        false,
        100.0,
        60.0,
        140.0,
    ),
    col(Column::StopSign, true, true, false, 100.0, 48.0, 140.0),
    col(Column::Index, true, false, false, 100.0, 48.0, 140.0),
];

/// One row in the column chooser popover.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColumnChooserRow {
    /// Column id.
    pub column: Column,
    /// `rd-i18n` header label key.
    pub label_key: &'static str,
    /// Current visibility.
    pub visible: bool,
    /// False for pinned columns (File) that cannot be hidden.
    pub can_hide: bool,
    /// Current width in logical pixels.
    pub width_px: f32,
    /// Definition default width in logical pixels.
    pub default_width_px: f32,
}

/// Persisted column visibility, order and widths.
///
/// Deserialization drops unknown column ids instead of failing, matching the
/// menu-structure rule that removed entries never crash the UI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColumnState {
    /// All columns in display order.
    #[serde(deserialize_with = "deserialize_columns")]
    pub order: Vec<Column>,
    /// Hidden columns.
    #[serde(deserialize_with = "deserialize_columns")]
    pub hidden: Vec<Column>,
    /// Per-column widths in logical pixels.
    #[serde(deserialize_with = "deserialize_widths")]
    pub widths: BTreeMap<Column, f32>,
}

fn deserialize_columns<'de, D>(deserializer: D) -> Result<Vec<Column>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .filter_map(|value| serde_json::from_value::<Column>(value).ok())
        .collect())
}

fn deserialize_widths<'de, D>(deserializer: D) -> Result<BTreeMap<Column, f32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, f32>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .filter_map(|(key, width)| {
            serde_json::from_value::<Column>(serde_json::Value::String(key))
                .ok()
                .map(|column| (column, width))
        })
        .collect())
}

impl ColumnState {
    /// Default state from column definitions.
    pub fn default_for(defs: &[ColumnDef]) -> Self {
        let order = defs.iter().map(|d| d.column).collect();
        let hidden = defs
            .iter()
            .filter(|d| !d.default_visible)
            .map(|d| d.column)
            .collect();
        let widths = defs.iter().map(|d| (d.column, d.width)).collect();
        Self {
            order,
            hidden,
            widths,
        }
    }

    /// Visible columns in current order.
    pub fn visible_columns(&self) -> Vec<Column> {
        self.order
            .iter()
            .copied()
            .filter(|c| !self.hidden.contains(c))
            .collect()
    }

    /// True when the column is visible.
    pub fn is_visible(&self, column: Column) -> bool {
        !self.hidden.contains(&column) && self.order.contains(&column)
    }

    /// Shows or hides a column. File cannot be hidden.
    pub fn toggle_visible(&mut self, column: Column) {
        if column == Column::File {
            return;
        }
        if let Some(pos) = self.hidden.iter().position(|c| *c == column) {
            self.hidden.remove(pos);
        } else {
            self.hidden.push(column);
        }
    }

    /// Moves a column by `delta` positions in the order; bounds keep it in range.
    pub fn move_column(&mut self, column: Column, delta: isize) {
        let Some(idx) = self.order.iter().position(|c| *c == column) else {
            return;
        };
        let target = (idx as isize + delta).clamp(0, self.order.len() as isize - 1) as usize;
        if target != idx {
            let moved = self.order.remove(idx);
            self.order.insert(target, moved);
        }
    }

    /// Sets a column width clamped to its definition bounds.
    pub fn set_width(&mut self, column: Column, width: f32, defs: &[ColumnDef]) -> f32 {
        let clamped = match defs.iter().find(|d| d.column == column) {
            Some(def) => width.clamp(def.min_width, def.max_width),
            None => width,
        };
        self.widths.insert(column, clamped);
        clamped
    }

    /// Resizes a column by `delta_px` from its current width, clamped to its
    /// definition bounds. Returns the resulting width.
    pub fn resize_width(&mut self, column: Column, delta_px: f32, defs: &[ColumnDef]) -> f32 {
        let current = self.width(column, defs);
        self.set_width(column, current + delta_px, defs)
    }

    /// Column chooser rows in display order.
    pub fn chooser_rows(&self, defs: &[ColumnDef]) -> Vec<ColumnChooserRow> {
        self.order
            .iter()
            .filter_map(|column| {
                let def = defs.iter().find(|d| d.column == *column)?;
                Some(ColumnChooserRow {
                    column: *column,
                    label_key: column.label_key(),
                    visible: !self.hidden.contains(column),
                    can_hide: *column != Column::File,
                    width_px: self.width(*column, defs),
                    default_width_px: def.width,
                })
            })
            .collect()
    }

    /// Width for a column, falling back to its definition default.
    pub fn width(&self, column: Column, defs: &[ColumnDef]) -> f32 {
        self.widths
            .get(&column)
            .copied()
            .or_else(|| defs.iter().find(|d| d.column == column).map(|d| d.width))
            .unwrap_or(100.0)
    }

    /// Drops unknown columns, repairs duplicates and missing columns, and
    /// clamps widths. Unknown/removed ids never crash the UI.
    pub fn normalize(self, defs: &[ColumnDef]) -> Self {
        let mut order = Vec::with_capacity(defs.len());
        for column in self.order {
            if defs.iter().any(|d| d.column == column) && !order.contains(&column) {
                order.push(column);
            }
        }
        for def in defs {
            if !order.contains(&def.column) {
                order.push(def.column);
            }
        }
        let hidden: Vec<Column> = self
            .hidden
            .into_iter()
            .filter(|c| *c != Column::File && order.contains(c))
            .collect();
        let mut widths = BTreeMap::new();
        for def in defs {
            let width = self
                .widths
                .get(&def.column)
                .copied()
                .unwrap_or(def.width)
                .clamp(def.min_width, def.max_width);
            widths.insert(def.column, width);
        }
        Self {
            order,
            hidden,
            widths,
        }
    }

    /// Persists the state as JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }

    /// Restores persisted JSON, falling back to defaults when invalid.
    pub fn from_json(json: &str, defs: &[ColumnDef]) -> Self {
        match serde_json::from_str::<Self>(json) {
            Ok(state) => state.normalize(defs),
            Err(_) => Self::default_for(defs),
        }
    }
}

/// Stable table id persisted with the Downloads column layout (doc 16 §2.5).
pub const DOWNLOADS_TABLE_ID: &str = "downloadstable3";
/// `cfg/gui.json` namespace for table state.
pub const GUI_NAMESPACE: &str = "gui";
/// `cfg/gui.json` key holding persisted Downloads table state.
pub const DOWNLOADS_TABLE_STATE_KEY: &str = "downloads_table_state";

/// Per-table persisted state (column layout, sort, scroll anchor, selection).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PersistedTableState {
    /// Column layout.
    pub columns: ColumnState,
    /// Sort state.
    pub sort: SortState,
    /// Scroll anchor node.
    pub scroll_anchor: Option<NodeId>,
    /// Pixel offset into the anchor row.
    pub scroll_offset_px: f32,
    /// Selection snapshot.
    pub selection: SelectionSnapshot,
}

impl PersistedTableState {
    /// Default table state for `defs`.
    pub fn default_for(defs: &[ColumnDef]) -> Self {
        Self {
            columns: ColumnState::default_for(defs),
            sort: SortState::default(),
            scroll_anchor: None,
            scroll_offset_px: 0.0,
            selection: SelectionSnapshot::default(),
        }
    }

    /// Serializes to JSON for `cfg/gui.json` keyed by table id.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }

    /// Restores persisted state, normalizing unknown columns.
    pub fn from_json(json: &str, defs: &[ColumnDef]) -> Self {
        match serde_json::from_str::<Self>(json) {
            Ok(mut state) => {
                state.columns = state.columns.normalize(defs);
                state
            }
            Err(_) => Self::default_for(defs),
        }
    }

    /// Persisted state as the JSON value stored under `gui.downloads_table_state`.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Restores persisted state from a config `Value`, normalizing columns.
    pub fn from_value(value: &Value, defs: &[ColumnDef]) -> Self {
        match serde_json::from_value::<Self>(value.clone()) {
            Ok(mut state) => {
                state.columns = state.columns.normalize(defs);
                state
            }
            Err(_) => Self::default_for(defs),
        }
    }
}

/// Loads persisted Downloads table state from `gui.downloads_table_state`.
pub fn load_downloads_table_state(state: &AppState) -> PersistedTableState {
    state
        .config_value(GUI_NAMESPACE, DOWNLOADS_TABLE_STATE_KEY)
        .map(|value| PersistedTableState::from_value(value, DOWNLOAD_COLUMNS))
        .unwrap_or_else(|| PersistedTableState::default_for(DOWNLOAD_COLUMNS))
}

/// Enabled state with a reason key when disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionState {
    /// Whether the action can run.
    pub enabled: bool,
    /// `rd-i18n` key explaining why it is disabled.
    pub reason_key: Option<&'static str>,
}

impl ActionState {
    /// Enabled with no reason.
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            reason_key: None,
        }
    }

    /// Disabled with a tooltip reason key.
    pub fn disabled(reason_key: &'static str) -> Self {
        Self {
            enabled: false,
            reason_key: Some(reason_key),
        }
    }
}

/// Toggle state for toolbar switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToggleState {
    /// Active/pressed state.
    pub active: bool,
    /// Whether the toggle can be clicked.
    pub enabled: bool,
}

/// Main toolbar actions in legacy order (doc 16 §2.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ToolbarAction {
    /// Start downloads.
    Start,
    /// Pause downloads.
    Pause,
    /// Stop downloads.
    Stop,
    /// Stop after current download (stop mark).
    StopMark,
    /// Speed limiter toggle.
    SpeedLimiter,
    /// Clipboard monitoring toggle.
    ClipboardMonitor,
    /// Reconnect.
    Reconnect,
    /// Auto-reconnect toggle.
    AutoReconnect,
    /// Update check (hidden when unavailable).
    UpdateCheck,
    /// Open download folder.
    OpenDownloadFolder,
    /// Silent mode toggle.
    SilentMode,
    /// Global premium toggle.
    GlobalPremium,
    /// Always-on-top toggle.
    AlwaysOnTop,
    /// Open settings.
    Settings,
}

impl ToolbarAction {
    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Start => "toolbar.start",
            Self::Pause => "toolbar.pause",
            Self::Stop => "toolbar.stop",
            Self::StopMark => "toolbar.stop_mark",
            Self::SpeedLimiter => "toolbar.speed_limiter",
            Self::ClipboardMonitor => "toolbar.clipboard_monitor",
            Self::Reconnect => "toolbar.reconnect",
            Self::AutoReconnect => "toolbar.auto_reconnect",
            Self::UpdateCheck => "toolbar.update_check",
            Self::OpenDownloadFolder => "toolbar.open_download_folder",
            Self::SilentMode => "toolbar.silent_mode",
            Self::GlobalPremium => "toolbar.global_premium",
            Self::AlwaysOnTop => "toolbar.always_on_top",
            Self::Settings => "toolbar.settings",
        }
    }
}

/// Derived toolbar state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolbarModel {
    /// Running download count used for availability.
    pub running_count: usize,
    /// Start action.
    pub start: ActionState,
    /// Pause action.
    pub pause: ActionState,
    /// Stop action.
    pub stop: ActionState,
    /// Stop-mark action.
    pub stop_mark: ActionState,
    /// Speed limiter toggle.
    pub speed_limiter: ToggleState,
    /// Clipboard monitoring toggle.
    pub clipboard_monitor: ToggleState,
    /// Reconnect action.
    pub reconnect: ActionState,
    /// Auto-reconnect toggle.
    pub auto_reconnect: ToggleState,
    /// Update check action when available.
    pub update_check: Option<ActionState>,
    /// Open download folder action.
    pub open_download_folder: ActionState,
    /// Silent mode toggle.
    pub silent_mode: ToggleState,
    /// Global premium toggle.
    pub global_premium: ToggleState,
    /// Always-on-top toggle.
    pub always_on_top: ToggleState,
    /// Settings action.
    pub settings: ActionState,
}

impl ToolbarModel {
    /// Derives availability from the host snapshot.
    pub fn derive(state: &AppState) -> Self {
        let running = state.running_count();
        let active = state.active_link_count();
        let engine = state.status.engine;
        let start = if engine == EngineState::Running {
            ActionState {
                enabled: active > 0,
                reason_key: (active == 0).then_some("disabled.no_downloads_to_start"),
            }
        } else if active > 0 {
            ActionState::enabled()
        } else {
            ActionState::disabled("disabled.no_downloads_to_start")
        };
        let pause = if running > 0 {
            ActionState::enabled()
        } else {
            ActionState::disabled("disabled.no_running_downloads")
        };
        let stop = if running > 0 || engine == EngineState::Paused || active > 0 {
            ActionState::enabled()
        } else {
            ActionState::disabled("disabled.no_active_downloads")
        };
        let stop_mark = if running > 0 {
            ActionState::enabled()
        } else {
            ActionState::disabled("disabled.no_running_downloads")
        };
        let auto_reconnect = config_bool(state, "reconnect", "AutoReconnectEnabled", false);
        Self {
            running_count: running,
            start,
            pause,
            stop,
            stop_mark,
            speed_limiter: ToggleState {
                active: config_bool(
                    state,
                    "general",
                    "DownloadSpeedLimitEnabled",
                    state.status.speed_limiter_active,
                ),
                enabled: true,
            },
            clipboard_monitor: ToggleState {
                active: config_bool(
                    state,
                    "gui",
                    "ClipboardMonitored",
                    state.status.clipboard_monitor,
                ),
                enabled: true,
            },
            reconnect: if state.status.reconnect_active {
                ActionState::disabled("disabled.no_active_downloads")
            } else {
                ActionState::enabled()
            },
            auto_reconnect: ToggleState {
                active: auto_reconnect,
                enabled: true,
            },
            update_check: state.status.update_available.then(ActionState::enabled),
            open_download_folder: ActionState::enabled(),
            silent_mode: ToggleState {
                active: config_bool(state, "gui", "silent_mode", state.status.silent_mode),
                enabled: true,
            },
            global_premium: ToggleState {
                active: config_bool(
                    state,
                    "accounts",
                    "use_available_accounts",
                    state.status.global_premium,
                ),
                enabled: true,
            },
            always_on_top: ToggleState {
                active: config_bool(state, "gui", "always_on_top", state.status.always_on_top),
                enabled: true,
            },
            settings: ActionState::enabled(),
        }
    }

    /// Action state for a toolbar action.
    pub fn action_state(&self, action: ToolbarAction) -> ActionState {
        match action {
            ToolbarAction::Start => self.start,
            ToolbarAction::Pause => self.pause,
            ToolbarAction::Stop => self.stop,
            ToolbarAction::StopMark => self.stop_mark,
            ToolbarAction::SpeedLimiter => ToggleState {
                active: self.speed_limiter.active,
                enabled: self.speed_limiter.enabled,
            }
            .into_action(),
            ToolbarAction::ClipboardMonitor => self.clipboard_monitor.into_action(),
            ToolbarAction::Reconnect => self.reconnect,
            ToolbarAction::AutoReconnect => self.auto_reconnect.into_action(),
            ToolbarAction::UpdateCheck => self
                .update_check
                .unwrap_or_else(|| ActionState::disabled("disabled.no_active_downloads")),
            ToolbarAction::OpenDownloadFolder => self.open_download_folder,
            ToolbarAction::SilentMode => self.silent_mode.into_action(),
            ToolbarAction::GlobalPremium => self.global_premium.into_action(),
            ToolbarAction::AlwaysOnTop => self.always_on_top.into_action(),
            ToolbarAction::Settings => self.settings,
        }
    }

    /// Ordered toolbar items, omitting update check when unavailable.
    pub fn items(&self) -> Vec<ToolbarItem> {
        let mut items = vec![
            ToolbarItem::from_action(ToolbarAction::Start, self.start),
            ToolbarItem::from_action(ToolbarAction::Pause, self.pause),
            ToolbarItem::from_action(ToolbarAction::Stop, self.stop),
            ToolbarItem::from_action(ToolbarAction::StopMark, self.stop_mark),
            ToolbarItem::from_toggle(ToolbarAction::SpeedLimiter, self.speed_limiter),
            ToolbarItem::from_toggle(ToolbarAction::ClipboardMonitor, self.clipboard_monitor),
            ToolbarItem::from_action(ToolbarAction::Reconnect, self.reconnect),
            ToolbarItem::from_toggle(ToolbarAction::AutoReconnect, self.auto_reconnect),
        ];
        if let Some(update) = self.update_check {
            items.push(ToolbarItem::from_action(ToolbarAction::UpdateCheck, update));
        }
        items.push(ToolbarItem::from_action(
            ToolbarAction::OpenDownloadFolder,
            self.open_download_folder,
        ));
        items.push(ToolbarItem::from_toggle(
            ToolbarAction::SilentMode,
            self.silent_mode,
        ));
        items.push(ToolbarItem::from_toggle(
            ToolbarAction::GlobalPremium,
            self.global_premium,
        ));
        items.push(ToolbarItem::from_toggle(
            ToolbarAction::AlwaysOnTop,
            self.always_on_top,
        ));
        items.push(ToolbarItem::from_action(
            ToolbarAction::Settings,
            self.settings,
        ));
        items
    }
}

impl ToggleState {
    fn into_action(self) -> ActionState {
        ActionState {
            enabled: self.enabled,
            reason_key: None,
        }
    }
}

/// Rendered toolbar item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolbarItem {
    /// Action identifier.
    pub action: ToolbarAction,
    /// Label i18n key.
    pub label_key: &'static str,
    /// Enabled state and disabled reason.
    pub state: ActionState,
    /// Toggle active state when the item is a toggle.
    pub active: Option<bool>,
}

impl ToolbarItem {
    fn from_action(action: ToolbarAction, state: ActionState) -> Self {
        Self {
            action,
            label_key: action.label_key(),
            state,
            active: None,
        }
    }

    fn from_toggle(action: ToolbarAction, toggle: ToggleState) -> Self {
        Self {
            action,
            label_key: action.label_key(),
            state: ActionState {
                enabled: toggle.enabled,
                reason_key: None,
            },
            active: Some(toggle.active),
        }
    }
}

fn config_bool(state: &AppState, namespace: &str, key: &str, default: bool) -> bool {
    state
        .config_value(namespace, key)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

/// Downloads bottom action bar entries (doc 16 §3.8).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BottomAction {
    /// Add Links.
    AddLinks,
    /// Delete selected rows.
    Delete,
    /// Quick Settings popover.
    QuickSettings,
    /// Focus search.
    Search,
    /// Toggle overview panel.
    Overview,
    /// Quick filter menu.
    QuickFilter,
}

impl BottomAction {
    /// `rd-i18n` key for the label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::AddLinks => "action.add_links",
            Self::Delete => "action.delete",
            Self::QuickSettings => "action.quick_settings",
            Self::Search => "action.search",
            Self::Overview => "action.overview",
            Self::QuickFilter => "action.quick_filter",
        }
    }
}

/// Bottom bar item with derived availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BottomBarItem {
    /// Action identifier.
    pub action: BottomAction,
    /// Label key.
    pub label_key: &'static str,
    /// Enabled state and disabled reason.
    pub state: ActionState,
}

/// Derives Downloads bottom action bar items.
pub fn downloads_bottom_bar(selection: &crate::table::Selection) -> Vec<BottomBarItem> {
    let has_selection = !selection.is_empty();
    let item = |action: BottomAction, state: ActionState| BottomBarItem {
        action,
        label_key: action.label_key(),
        state,
    };
    vec![
        item(BottomAction::AddLinks, ActionState::enabled()),
        item(
            BottomAction::Delete,
            if has_selection {
                ActionState::enabled()
            } else {
                ActionState::disabled("disabled.nothing_selected")
            },
        ),
        item(BottomAction::QuickSettings, ActionState::enabled()),
        item(BottomAction::Search, ActionState::enabled()),
        item(BottomAction::Overview, ActionState::enabled()),
        item(BottomAction::QuickFilter, ActionState::enabled()),
    ]
}

/// Quick filter status presets in menu order.
pub fn quick_filter_presets() -> [(StatusPreset, &'static str); 6] {
    [
        (StatusPreset::All, "quick_filter.all"),
        (StatusPreset::Running, "quick_filter.running"),
        (StatusPreset::Finished, "quick_filter.finished"),
        (StatusPreset::Failed, "quick_filter.failed"),
        (StatusPreset::Skipped, "quick_filter.skipped"),
        (StatusPreset::Captcha, "quick_filter.captcha"),
    ]
}

/// Quick filter matching a status preset.
pub fn status_preset_filter(preset: StatusPreset) -> QuickFilter {
    QuickFilter {
        status: preset,
        ..QuickFilter::default()
    }
}

/// One status bar indicator entry.
#[derive(Clone, Debug, PartialEq)]
pub struct StatusIndicator {
    /// Stable identifier.
    pub id: &'static str,
    /// Formatted text.
    pub text: String,
    /// Approximate width required at the current font metrics.
    pub estimated_width_px: f32,
}

/// Aggregated status bar state with 1 Hz speed sampling (doc 16 §2.3).
#[derive(Clone, Debug, PartialEq)]
pub struct StatusBarModel {
    /// Recent speed samples, oldest first.
    pub speed_meter: VecDeque<i64>,
    /// Maximum samples retained in the meter graph.
    pub speed_meter_capacity: usize,
    /// Timestamp of the last recorded speed sample.
    pub last_speed_sample_ms: Option<i64>,
    /// Current total download speed.
    pub speed_bps: i64,
    /// Running downloads.
    pub running_count: usize,
    /// Engine state.
    pub engine: EngineState,
    /// Crawler jobs currently running.
    pub crawler_jobs: usize,
    /// Crawler indicator visible.
    pub crawler_active: bool,
    /// Linkchecker checks currently running.
    pub linkcheck_checks: usize,
    /// Linkchecker indicator visible.
    pub linkcheck_active: bool,
    /// Pending captcha challenges.
    pub captcha_pending: usize,
    /// Links skipped / waiting.
    pub skipped_links: usize,
    /// Reconnect handshake active.
    pub reconnect_active: bool,
    /// Auto-confirm countdown when active.
    pub auto_confirm: Option<AutoConfirmStatus>,
    /// Active premium hosters for the premium panel.
    pub premium_hosts: Vec<String>,
    /// Initial snapshot still loading.
    pub loading: bool,
    /// Backend error text.
    pub error: Option<String>,
}

impl StatusBarModel {
    /// Fixed status bar height in logical pixels (doc 16 §2.3).
    pub const HEIGHT_PX: f32 = STATUS_BAR_HEIGHT;
    /// Sampling interval for the speed meter.
    pub const SPEED_SAMPLE_INTERVAL_MS: i64 = 1000;

    /// Derives counts and indicators from the host snapshot.
    pub fn derive(state: &AppState) -> Self {
        Self {
            speed_meter: VecDeque::with_capacity(60),
            speed_meter_capacity: 60,
            last_speed_sample_ms: None,
            speed_bps: state.status.speed_bps,
            running_count: state.running_count(),
            engine: state.status.engine,
            crawler_jobs: state.linkgrabber.active_jobs,
            crawler_active: state.status.crawler_active || state.linkgrabber.active_jobs > 0,
            linkcheck_checks: state.status.linkcheck_checks,
            linkcheck_active: state.status.linkcheck_active || state.status.linkcheck_checks > 0,
            captcha_pending: state.captcha.len(),
            skipped_links: state.status.skipped_links,
            reconnect_active: state.status.reconnect_active,
            auto_confirm: state.status.auto_confirm.clone(),
            premium_hosts: premium_hosts(state),
            loading: state.loading,
            error: state.error.clone(),
        }
    }

    /// Refreshes counts from `state` and records a speed sample at most once
    /// per second. Returns true when the meter changed.
    pub fn tick(&mut self, state: &AppState, now_ms: i64) -> bool {
        self.speed_bps = state.status.speed_bps;
        self.running_count = state.running_count();
        self.engine = state.status.engine;
        self.crawler_jobs = state.linkgrabber.active_jobs;
        self.crawler_active = state.status.crawler_active || state.linkgrabber.active_jobs > 0;
        self.linkcheck_checks = state.status.linkcheck_checks;
        self.linkcheck_active = state.status.linkcheck_active || state.status.linkcheck_checks > 0;
        self.captcha_pending = state.captcha.len();
        self.skipped_links = state.status.skipped_links;
        self.reconnect_active = state.status.reconnect_active;
        self.auto_confirm = state.status.auto_confirm.clone();
        self.premium_hosts = premium_hosts(state);
        self.loading = state.loading;
        self.error = state.error.clone();
        let due = self
            .last_speed_sample_ms
            .is_none_or(|last| now_ms - last >= Self::SPEED_SAMPLE_INTERVAL_MS);
        if due {
            self.last_speed_sample_ms = Some(now_ms);
            if self.speed_meter.len() >= self.speed_meter_capacity {
                self.speed_meter.pop_front();
            }
            self.speed_meter.push_back(self.speed_bps);
            true
        } else {
            false
        }
    }

    /// `rd-i18n` key for the engine status label.
    pub fn status_label_key(&self) -> &'static str {
        if self.loading {
            return "status.connecting";
        }
        if self.error.is_some() {
            return "status.error";
        }
        match self.engine {
            EngineState::Running => "status.running",
            EngineState::Paused => "status.paused",
            EngineState::Stopped => "status.stopped",
        }
    }

    /// Idle text used by the Linkgrabber view while no crawler job runs.
    pub fn idle_or_checking_key(&self) -> &'static str {
        if self.crawler_active {
            "status.checking"
        } else {
            "status.idle"
        }
    }

    /// Formatted current total speed.
    pub fn speed_text(&self) -> String {
        format_speed(self.speed_bps)
    }

    /// All visible indicators in legacy order, formatted with `i18n`.
    pub fn indicators(&self, i18n: &I18n) -> Vec<StatusIndicator> {
        let mut out = Vec::new();
        if !self.premium_hosts.is_empty() {
            let text = i18n.format("statusbar.premium", &[&self.premium_hosts.join(", ")]);
            out.push(StatusIndicator {
                id: "premium",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        let status_text = i18n.t(self.status_label_key()).to_owned();
        out.push(StatusIndicator {
            id: "status",
            estimated_width_px: estimate_width(&status_text),
            text: status_text,
        });
        if self.reconnect_active {
            let text = i18n.t("statusbar.reconnect").to_owned();
            out.push(StatusIndicator {
                id: "reconnect",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        if self.crawler_active {
            let text = i18n.format("statusbar.crawler", &[&self.crawler_jobs.to_string()]);
            out.push(StatusIndicator {
                id: "crawler",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        if self.linkcheck_active {
            let text = i18n.format("statusbar.linkcheck", &[&self.linkcheck_checks.to_string()]);
            out.push(StatusIndicator {
                id: "linkcheck",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        if self.captcha_pending > 0 {
            let text = i18n.format("statusbar.captcha", &[&self.captcha_pending.to_string()]);
            out.push(StatusIndicator {
                id: "captcha",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        if self.skipped_links > 0 {
            let text = i18n.format("statusbar.skipped", &[&self.skipped_links.to_string()]);
            out.push(StatusIndicator {
                id: "skipped",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        if let Some(auto) = &self.auto_confirm {
            let secs = (auto.remaining_ms.max(0) as u64).div_ceil(1000);
            let text = i18n.format("statusbar.auto_confirm", &[&format_duration(secs)]);
            out.push(StatusIndicator {
                id: "auto_confirm",
                estimated_width_px: estimate_width(&text),
                text,
            });
        }
        let speed = self.speed_text();
        out.push(StatusIndicator {
            id: "speed",
            estimated_width_px: estimate_width(&speed) + 64.0,
            text: speed,
        });
        out
    }

    /// Splits indicators into the ones fitting `max_width_px` and an overflow
    /// count for the rest (doc 16 §2.3 overflow popover).
    pub fn layout_indicators(
        &self,
        i18n: &I18n,
        max_width_px: f32,
    ) -> (Vec<StatusIndicator>, usize) {
        let all = self.indicators(i18n);
        let mut used = 0.0f32;
        let mut visible = Vec::new();
        let mut overflow = 0usize;
        for indicator in all {
            let padded = indicator.estimated_width_px + 8.0;
            if overflow == 0 && used + padded <= max_width_px {
                used += padded;
                visible.push(indicator);
            } else {
                overflow += 1;
            }
        }
        (visible, overflow)
    }
}

fn premium_hosts(state: &AppState) -> Vec<String> {
    let mut hosts: Vec<String> = state
        .accounts
        .iter()
        .filter(|a| a.valid)
        .map(|a| a.hoster.clone())
        .filter(|h| !h.is_empty())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

fn estimate_width(text: &str) -> f32 {
    text.chars().count() as f32 * 7.0 + 16.0
}

pub fn priority_label_key(priority: Priority) -> &'static str {
    match priority {
        Priority::Lowest => "priority.lowest",
        Priority::Low => "priority.low",
        Priority::Lower => "priority.lower",
        Priority::Normal => "priority.normal",
        Priority::Higher => "priority.higher",
        Priority::High => "priority.high",
        Priority::Highest => "priority.highest",
    }
}

pub(crate) fn availability_label_key(availability: Availability) -> &'static str {
    match availability {
        Availability::Online => "availability.online",
        Availability::Offline => "availability.offline",
        Availability::Unchecked => "availability.unchecked",
        Availability::Uncheckable => "availability.uncheckable",
    }
}

fn format_timestamp(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    match chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}

/// Formats one table cell from the projection, including live patches and
/// package aggregates. Unknown values render as `?` or `-`, never as fake data.
pub fn format_cell(proj: &TableProjection, node: NodeId, column: Column, i18n: &I18n) -> String {
    match node {
        NodeId::Package(pkg_id) => format_package_cell(proj, pkg_id, column, i18n),
        NodeId::Link(link_id) => format_link_cell(proj, link_id, column, i18n),
    }
}

fn format_package_cell(
    proj: &TableProjection,
    pkg_id: rd_core::PackageId,
    column: Column,
    i18n: &I18n,
) -> String {
    let Some(pkg) = proj.snapshot().package(pkg_id) else {
        return String::new();
    };
    let agg = proj.aggregate(pkg_id);
    match column {
        Column::File => pkg.name.to_string(),
        Column::Size | Column::FileSize => {
            agg.size.map(format_bytes).unwrap_or_else(|| "?".to_owned())
        }
        Column::Hoster => pkg
            .links
            .first()
            .and_then(|id| proj.snapshot().links.get(id))
            .map(|l| l.hoster.to_string())
            .unwrap_or_default(),
        Column::Progress => {
            if agg.all_finished {
                "100%".to_owned()
            } else {
                match agg.progress {
                    Some(ratio) => format!("{:.0}%", ratio * 100.0),
                    None => "?".to_owned(),
                }
            }
        }
        Column::Speed => format_speed(agg.speed_bps),
        Column::Eta => {
            let remaining = agg.size.unwrap_or(0) - agg.loaded;
            format_eta(remaining, agg.speed_bps).unwrap_or_else(|| "-".to_owned())
        }
        Column::Loaded => format_bytes(agg.loaded),
        Column::Remaining => match agg.size {
            Some(total) => format_bytes((total - agg.loaded).max(0)),
            None => "?".to_owned(),
        },
        Column::Duration => format_duration(agg.duration_secs.max(0) as u64),
        Column::Priority => i18n.t(priority_label_key(pkg.priority)).to_owned(),
        Column::Availability => i18n.t(availability_label_key(agg.availability)).to_owned(),
        Column::AddedDate => format_timestamp(pkg.created),
        Column::ModifiedDate => format_timestamp(pkg.modified),
        Column::FinishedDate => agg.finished_at.map(format_timestamp).unwrap_or_default(),
        Column::DownloadFolder => pkg.download_folder.to_string(),
        Column::Comment => pkg.comment.as_deref().unwrap_or("").to_owned(),
        Column::FileCount => agg.link_count.to_string(),
        Column::EnabledFileCount => agg.enabled_count.to_string(),
        Column::EnabledDisabled => {
            if pkg.enabled {
                "✓".to_owned()
            } else {
                "✗".to_owned()
            }
        }
        _ => String::new(),
    }
}

fn format_link_cell(
    proj: &TableProjection,
    link_id: rd_core::LinkId,
    column: Column,
    i18n: &I18n,
) -> String {
    let Some(link) = proj.snapshot().links.get(&link_id) else {
        return String::new();
    };
    let size = proj.effective_size(link_id);
    let loaded = proj.effective_loaded(link_id);
    let speed = proj.effective_speed(link_id);
    let eta = proj.effective_eta(link_id);
    match column {
        Column::File => link.name.to_string(),
        Column::Part => link.part.map(|p| p.to_string()).unwrap_or_default(),
        Column::Size | Column::FileSize => size.map(format_bytes).unwrap_or_else(|| "?".to_owned()),
        Column::Hoster => link.hoster.to_string(),
        Column::Url => link.url.to_string(),
        Column::Task => proj.effective_status_text(link_id).unwrap_or("").to_owned(),
        Column::Remaining => match size {
            Some(total) => format_bytes((total - loaded).max(0)),
            None => "?".to_owned(),
        },
        Column::EnabledDisabled => {
            if link.enabled {
                "✓".to_owned()
            } else {
                "✗".to_owned()
            }
        }
        Column::AddedDate => format_timestamp(link.added),
        Column::ModifiedDate => format_timestamp(link.modified),
        Column::FinishedDate => link.finished_at.map(format_timestamp).unwrap_or_default(),
        Column::Duration => format_duration(proj.effective_duration(link_id).max(0) as u64),
        Column::Speed => format_speed(speed),
        Column::Eta => eta
            .map(|e| format_duration(u64::from(e)))
            .or_else(|| size.and_then(|s| format_eta(s - loaded, speed)))
            .unwrap_or_else(|| "-".to_owned()),
        Column::Loaded => format_bytes(loaded),
        Column::Progress => {
            let finished = proj
                .effective_final_state(link_id)
                .is_some_and(FinalLinkState::is_finished)
                || proj
                    .effective_status(link_id)
                    .contains(LinkStatus::FINISHED);
            if finished {
                "100%".to_owned()
            } else {
                match percent_loaded(loaded, size.unwrap_or(-1)) {
                    Some(pct) => format!("{pct:.0}%"),
                    None => "?".to_owned(),
                }
            }
        }
        Column::Priority => i18n.t(priority_label_key(link.priority)).to_owned(),
        Column::Availability => i18n.t(availability_label_key(link.availability)).to_owned(),
        Column::DownloadFolder => link.download_folder.to_string(),
        Column::ExtractTo => link.extract_to.as_deref().unwrap_or("").to_owned(),
        Column::Comment => link.comment.as_deref().unwrap_or("").to_owned(),
        Column::LinkId => link_id.to_string(),
        Column::DownloadPassword => {
            if link.password.is_some() {
                "********".to_owned()
            } else {
                String::new()
            }
        }
        Column::Checksum => link.checksum.as_deref().unwrap_or("").to_owned(),
        Column::FileType => link.file_type.to_string(),
        Column::HasCaptcha => {
            let pending = link.has_captcha
                || proj
                    .effective_status(link_id)
                    .intersects(LinkStatus::ERROR_CAPTCHA);
            if pending {
                "✓".to_owned()
            } else {
                String::new()
            }
        }
        Column::CaptchaAttempts => {
            if link.captcha_attempts > 0 {
                link.captcha_attempts.to_string()
            } else {
                String::new()
            }
        }
        Column::CaptchaType => link.captcha_type.as_deref().unwrap_or("").to_owned(),
        Column::ExpectedCaptchaType => link
            .expected_captcha_type
            .as_deref()
            .unwrap_or("")
            .to_owned(),
        Column::StopSign => {
            if link.stop_mark {
                "■".to_owned()
            } else {
                String::new()
            }
        }
        Column::Index => link.index.to_string(),
        Column::Variant
        | Column::Connection
        | Column::CandidateGateway
        | Column::CandidateAccount
        | Column::FileCount
        | Column::EnabledFileCount => String::new(),
    }
}

/// Message shown when the Downloads table has no rows to render.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadsEmptyState {
    /// Initial snapshot still loading.
    Loading,
    /// Host reported an error.
    Error,
    /// Filter hides every row while links exist.
    NoMatches,
    /// No links exist yet.
    Empty,
    /// Rows are present.
    Populated,
}

/// Selects the empty/loading/error state for the Downloads table.
pub fn downloads_empty_state(state: &AppState, visible_len: usize) -> DownloadsEmptyState {
    if state.loading {
        DownloadsEmptyState::Loading
    } else if state.error.is_some() {
        DownloadsEmptyState::Error
    } else if visible_len > 0 {
        DownloadsEmptyState::Populated
    } else if state.links.is_empty() {
        DownloadsEmptyState::Empty
    } else {
        DownloadsEmptyState::NoMatches
    }
}

/// Serializes table state when the Downloads tab hides.
pub fn persist_downloads_state(
    projection: &TableProjection,
    columns: &ColumnState,
) -> PersistedTableState {
    let viewport = projection.viewport();
    PersistedTableState {
        columns: columns.clone(),
        sort: projection.sort(),
        scroll_anchor: projection.node_at(viewport.first_row),
        scroll_offset_px: viewport.offset_px,
        selection: projection.selection().snapshot(),
    }
}

/// Builds a Downloads projection for `state`.
pub fn downloads_projection(state: &AppState) -> TableProjection {
    TableProjection::build(Arc::new(crate::table::TableSnapshot::from_downloads(state)))
}

/// Progress cell rendered by the Progress column (doc 16 §3.3, §7.4).
#[derive(Clone, Debug, PartialEq)]
pub struct ProgressCell {
    /// Completion ratio 0..=1 when known.
    pub fraction: Option<f32>,
    /// Bar animates because size is unknown while the row is active.
    pub indeterminate: bool,
    /// Percentage text (`40%`, `100%`) or `?` when unknown.
    pub label: String,
    /// Size is unknown and the bar has no fraction.
    pub unknown: bool,
}

/// Builds the progress cell for a package or link row.
pub fn progress_cell(proj: &TableProjection, node: NodeId) -> ProgressCell {
    match node {
        NodeId::Package(pkg_id) => {
            let Some(pkg) = proj.snapshot().package(pkg_id) else {
                return ProgressCell {
                    fraction: None,
                    indeterminate: false,
                    label: "?".to_owned(),
                    unknown: true,
                };
            };
            let agg = proj.aggregate(pkg_id);
            let running = pkg
                .links
                .iter()
                .any(|id| proj.effective_running(*id) || proj.effective_speed(*id) > 0);
            let fraction = if agg.all_finished {
                Some(1.0)
            } else {
                agg.progress
            };
            known_progress_cell(fraction, running && !agg.all_finished)
        }
        NodeId::Link(id) => {
            if !proj.snapshot().links.contains_key(&id) {
                return ProgressCell {
                    fraction: None,
                    indeterminate: false,
                    label: "?".to_owned(),
                    unknown: true,
                };
            }
            let finished = proj
                .effective_final_state(id)
                .is_some_and(FinalLinkState::is_finished)
                || proj.effective_status(id).contains(LinkStatus::FINISHED);
            let size = proj.effective_size(id);
            let loaded = proj.effective_loaded(id);
            let running = proj.effective_running(id) || proj.effective_speed(id) > 0;
            let fraction = if finished {
                Some(1.0)
            } else {
                match size {
                    Some(total) if total > 0 => {
                        Some((loaded.clamp(0, total) as f32 / total as f32).clamp(0.0, 1.0))
                    }
                    _ => None,
                }
            };
            known_progress_cell(fraction, running && !finished)
        }
    }
}

fn known_progress_cell(fraction: Option<f32>, running: bool) -> ProgressCell {
    match fraction {
        Some(frac) => ProgressCell {
            fraction: Some(frac.clamp(0.0, 1.0)),
            indeterminate: false,
            label: format!("{:.0}%", frac.clamp(0.0, 1.0) * 100.0),
            unknown: false,
        },
        None => ProgressCell {
            fraction: None,
            indeterminate: running,
            label: "?".to_owned(),
            unknown: true,
        },
    }
}

/// Semantic status icon kind derived from link status bits, final state,
/// availability and skip reason (doc 16 §3.3, §7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusIconKind {
    /// Finished or mirror finished.
    Finished,
    /// Finished with a verified checksum.
    FinishedChecksum,
    /// Generic failure.
    Failed,
    /// Hash mismatch.
    FailedChecksum,
    /// Target file already exists.
    FailedExists,
    /// Fatal failure.
    FailedFatal,
    /// Availability offline.
    Offline,
    /// Waiting for captcha input.
    Captcha,
    /// IP blocked.
    IpBlocked,
    /// Waiting before retry.
    Retry,
    /// Plugin defect.
    PluginDefect,
    /// Skipped with a skip reason.
    Skipped,
    /// Download running.
    Running,
    /// Enabled and waiting.
    Waiting,
    /// Disabled by the user.
    Disabled,
    /// Availability not checked yet.
    Unchecked,
    /// Unknown or missing row.
    Unknown,
}

impl StatusIconKind {
    /// Icon asset key for the status indicator.
    pub fn icon_key(self) -> &'static str {
        match self {
            Self::Finished | Self::FinishedChecksum => "status_finished",
            Self::Failed | Self::FailedChecksum | Self::FailedExists | Self::FailedFatal => {
                "status_failed"
            }
            Self::Offline => "status_offline",
            Self::Captcha => "status_captcha",
            Self::IpBlocked => "status_ip_blocked",
            Self::Retry => "status_retry",
            Self::PluginDefect => "status_plugin_defect",
            Self::Skipped => "status_skipped",
            Self::Running => "status_running",
            Self::Waiting => "status_waiting",
            Self::Disabled => "status_disabled",
            Self::Unchecked => "status_unchecked",
            Self::Unknown => "status_unknown",
        }
    }

    /// Default `rd-i18n` tooltip/status key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Finished => "status.finished",
            Self::FinishedChecksum => "status.finished_checksum",
            Self::Failed => "status.failed",
            Self::FailedChecksum => "status.failed_checksum",
            Self::FailedExists => "status.failed_exists",
            Self::FailedFatal => "status.failed_fatal",
            Self::Offline => "status.offline",
            Self::Captcha => "status.captcha",
            Self::IpBlocked => "status.ip_blocked",
            Self::Retry => "status.retry",
            Self::PluginDefect => "status.plugin_defect",
            Self::Skipped => "status.skipped",
            Self::Running => "status.running",
            Self::Waiting => "status.waiting",
            Self::Disabled => "status.disabled",
            Self::Unchecked => "status.unchecked",
            Self::Unknown => "status.unknown",
        }
    }
}

/// Status icon key with tooltip and status text keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusIconModel {
    /// Semantic kind.
    pub kind: StatusIconKind,
    /// Icon asset key.
    pub icon_key: &'static str,
    /// `rd-i18n` tooltip key (explains skip/wait reasons).
    pub tooltip_key: &'static str,
    /// `rd-i18n` short status key.
    pub status_key: &'static str,
}

impl StatusIconModel {
    fn from_kind(kind: StatusIconKind) -> Self {
        Self {
            kind,
            icon_key: kind.icon_key(),
            tooltip_key: kind.label_key(),
            status_key: kind.label_key(),
        }
    }
}

fn skip_reason_tooltip_key(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::ConnectionUnavailable => "status.skip.connection_unavailable",
        SkipReason::TooManyRetries => "status.skip.too_many_retries",
        SkipReason::Captcha => "status.skip.captcha",
        SkipReason::Manual => "status.skip.manual",
        SkipReason::DiskFull => "status.skip.disk_full",
        SkipReason::NoAccount => "status.skip.no_account",
        SkipReason::InvalidDestination => "status.skip.invalid_destination",
        SkipReason::InvalidDestinationPermissionIssue => {
            "status.skip.invalid_destination_permission_issue"
        }
        SkipReason::InvalidDestinationTooLongFilename => {
            "status.skip.invalid_destination_too_long_filename"
        }
        SkipReason::InvalidDestinationTooLongPath => {
            "status.skip.invalid_destination_too_long_path"
        }
        SkipReason::FileExists => "status.skip.file_exists",
        SkipReason::UpdateRestartRequired => "status.skip.update_restart_required",
        SkipReason::FfmpegMissing => "status.skip.ffmpeg_missing",
        SkipReason::FfprobeMissing => "status.skip.ffprobe_missing",
        SkipReason::PhantomJsMissing => "status.skip.phantom_js_missing",
        SkipReason::PluginDefect => "status.skip.plugin_defect",
        SkipReason::MirrorLoading => "status.skip.mirror_loading",
    }
}

fn classify_link_status(
    proj: &TableProjection,
    id: LinkId,
) -> (StatusIconKind, Option<SkipReason>) {
    let Some(link) = proj.snapshot().links.get(&id) else {
        return (StatusIconKind::Unknown, None);
    };
    let status = proj.effective_status(id);
    let final_state = proj.effective_final_state(id);
    if let Some(state) = final_state {
        match state {
            FinalLinkState::Finished | FinalLinkState::FinishedMirror => {
                return (StatusIconKind::Finished, None);
            }
            FinalLinkState::FinishedChecksum(_) => {
                return (StatusIconKind::FinishedChecksum, None);
            }
            _ => {}
        }
    }
    if status.contains(LinkStatus::FINISHED) {
        return (StatusIconKind::Finished, None);
    }
    if let Some(reason) = link.skip_reason {
        return (StatusIconKind::Skipped, Some(reason));
    }
    if let Some(state) = final_state {
        let kind = match state {
            FinalLinkState::FailedChecksum(_) => StatusIconKind::FailedChecksum,
            FinalLinkState::FailedExists => StatusIconKind::FailedExists,
            FinalLinkState::FailedFatal => StatusIconKind::FailedFatal,
            FinalLinkState::Offline => StatusIconKind::Offline,
            FinalLinkState::PluginDefect => StatusIconKind::PluginDefect,
            FinalLinkState::Finished
            | FinalLinkState::FinishedMirror
            | FinalLinkState::FinishedChecksum(_) => StatusIconKind::Finished,
            FinalLinkState::Failed => StatusIconKind::Failed,
        };
        return (kind, None);
    }
    if status.contains(LinkStatus::ERROR_CAPTCHA) {
        return (StatusIconKind::Captcha, None);
    }
    if status.contains(LinkStatus::ERROR_IP_BLOCKED) {
        return (StatusIconKind::IpBlocked, None);
    }
    if status.contains(LinkStatus::ERROR_RETRY) {
        return (StatusIconKind::Retry, None);
    }
    if status.contains(LinkStatus::ERROR_PLUGIN_DEFECT) {
        return (StatusIconKind::PluginDefect, None);
    }
    if status.is_error() {
        return (StatusIconKind::Failed, None);
    }
    if !link.enabled {
        return (StatusIconKind::Disabled, None);
    }
    if proj.effective_running(id) || proj.effective_speed(id) > 0 {
        return (StatusIconKind::Running, None);
    }
    match link.availability {
        Availability::Offline => (StatusIconKind::Offline, None),
        Availability::Unchecked => (StatusIconKind::Unchecked, None),
        Availability::Online | Availability::Uncheckable => (StatusIconKind::Waiting, None),
    }
}

/// Status icon model for a link row.
pub fn link_status_icon(proj: &TableProjection, id: LinkId) -> StatusIconModel {
    let (kind, skip) = classify_link_status(proj, id);
    match (kind, skip) {
        (StatusIconKind::Skipped, Some(reason)) => StatusIconModel {
            tooltip_key: skip_reason_tooltip_key(reason),
            ..StatusIconModel::from_kind(kind)
        },
        _ => StatusIconModel::from_kind(kind),
    }
}

/// Status icon model for a package row, aggregated from its children.
pub fn package_status_icon(proj: &TableProjection, pkg_id: PackageId) -> StatusIconModel {
    let Some(pkg) = proj.snapshot().package(pkg_id) else {
        return StatusIconModel::from_kind(StatusIconKind::Unknown);
    };
    if pkg.links.is_empty() {
        return StatusIconModel::from_kind(StatusIconKind::Unknown);
    }
    let mut any_failed = false;
    let mut any_plugin = false;
    let mut any_captcha = false;
    let mut any_running = false;
    let mut all_finished = true;
    let mut all_offline = true;
    let mut all_skipped = true;
    let mut first_skip: Option<SkipReason> = None;
    for id in &pkg.links {
        let (kind, _) = classify_link_status(proj, *id);
        if kind != StatusIconKind::Finished && kind != StatusIconKind::FinishedChecksum {
            all_finished = false;
        }
        match kind {
            StatusIconKind::Failed
            | StatusIconKind::FailedChecksum
            | StatusIconKind::FailedExists
            | StatusIconKind::FailedFatal
            | StatusIconKind::IpBlocked
            | StatusIconKind::Retry => any_failed = true,
            StatusIconKind::PluginDefect => any_plugin = true,
            StatusIconKind::Captcha => any_captcha = true,
            StatusIconKind::Running => any_running = true,
            _ => {}
        }
        if let Some(link) = proj.snapshot().links.get(id) {
            if link.availability != Availability::Offline {
                all_offline = false;
            }
            if let Some(reason) = link.skip_reason {
                first_skip.get_or_insert(reason);
            } else {
                all_skipped = false;
            }
        } else {
            all_offline = false;
            all_skipped = false;
        }
    }
    if all_finished {
        return StatusIconModel::from_kind(StatusIconKind::Finished);
    }
    if any_captcha {
        return StatusIconModel::from_kind(StatusIconKind::Captcha);
    }
    if any_plugin {
        return StatusIconModel::from_kind(StatusIconKind::PluginDefect);
    }
    if any_failed {
        return StatusIconModel::from_kind(StatusIconKind::Failed);
    }
    if any_running || proj.aggregate(pkg_id).speed_bps > 0 {
        return StatusIconModel::from_kind(StatusIconKind::Running);
    }
    if all_offline {
        return StatusIconModel::from_kind(StatusIconKind::Offline);
    }
    if all_skipped {
        return match first_skip {
            Some(reason) => StatusIconModel {
                tooltip_key: skip_reason_tooltip_key(reason),
                ..StatusIconModel::from_kind(StatusIconKind::Skipped)
            },
            None => StatusIconModel::from_kind(StatusIconKind::Skipped),
        };
    }
    StatusIconModel::from_kind(StatusIconKind::Waiting)
}

/// Row presentation metadata for zebra, package highlight and markers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowVisual {
    /// Package row (bold, highlighted, expand chevron).
    pub is_package: bool,
    /// Bold text (package rows).
    pub bold: bool,
    /// Package highlighter background.
    pub highlighted: bool,
    /// Alternate zebra row.
    pub alternate: bool,
    /// File cell shows an expand/collapse chevron.
    pub expandable: bool,
    /// Expanded state for package rows.
    pub expanded: Option<bool>,
    /// Link row indented under its package.
    pub indented: bool,
    /// Row is in the current selection.
    pub selected: bool,
    /// Stop sign marker shown.
    pub stop_sign: bool,
    /// Valid drop target highlight shown.
    pub drop_target: bool,
    /// Theme background token name.
    pub background_token: &'static str,
}

/// Theme token name for a normal row background.
pub const ROW_BG_SURFACE: &str = "surface";
/// Theme token name for alternate zebra rows.
pub const ROW_BG_ALTERNATE: &str = "row_alternate";
/// Theme token name for package highlighter rows.
pub const ROW_BG_HIGHLIGHT: &str = "row_highlight";
/// Theme token name for valid drop target rows.
pub const ROW_BG_DROP: &str = "drop_highlight";

/// Derives row metadata from the projection and optional drop target.
pub fn row_visual(
    proj: &TableProjection,
    node: NodeId,
    row_index: usize,
    drop_target: Option<DropTarget>,
) -> RowVisual {
    let drop = drop_target.is_some_and(|target| target.node == node);
    let selected = proj.selection().contains(node);
    match node {
        NodeId::Package(pkg_id) => {
            let stop_sign = proj
                .snapshot()
                .package(pkg_id)
                .map(|pkg| {
                    pkg.links
                        .iter()
                        .filter_map(|id| proj.snapshot().links.get(id))
                        .any(|link| link.stop_mark)
                })
                .unwrap_or(false);
            RowVisual {
                is_package: true,
                bold: true,
                highlighted: true,
                alternate: false,
                expandable: true,
                expanded: Some(proj.is_expanded(pkg_id)),
                indented: false,
                selected,
                stop_sign,
                drop_target: drop,
                background_token: if drop { ROW_BG_DROP } else { ROW_BG_HIGHLIGHT },
            }
        }
        NodeId::Link(id) => {
            let alternate = row_index % 2 == 1;
            let stop_sign = proj
                .snapshot()
                .links
                .get(&id)
                .is_some_and(|link| link.stop_mark);
            RowVisual {
                is_package: false,
                bold: false,
                highlighted: false,
                alternate,
                expandable: false,
                expanded: None,
                indented: true,
                selected,
                stop_sign,
                drop_target: drop,
                background_token: if drop {
                    ROW_BG_DROP
                } else if alternate {
                    ROW_BG_ALTERNATE
                } else {
                    ROW_BG_SURFACE
                },
            }
        }
    }
}

/// Drag/drop mode for a highlighted row (doc 16 §3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropMode {
    /// Drop onto a package row, moving links into that package.
    OnRow,
    /// Insert relative to the target row (reorder).
    Insert,
}

/// Computed drop target row and mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DropTarget {
    /// Row that receives the drop highlight.
    pub node: NodeId,
    /// Highlight mode.
    pub mode: DropMode,
}

/// Computes the drop target for `dragged` over `target`, or `None` when the
/// drop is invalid. Links drop into packages (`OnRow`) or reorder before/after
/// rows (`Insert`); packages only reorder onto other package rows.
pub fn drop_target(
    proj: &TableProjection,
    dragged: &[NodeId],
    target: NodeId,
) -> Option<DropTarget> {
    if dragged.is_empty() || proj.index_of(target).is_none() {
        return None;
    }
    if dragged.contains(&target) {
        return None;
    }
    let snapshot = proj.snapshot();
    let mut all_links = true;
    let mut all_packages = true;
    for node in dragged {
        match node {
            NodeId::Link(id) if snapshot.links.contains_key(id) => all_packages = false,
            NodeId::Package(id) if snapshot.packages.iter().any(|p| p.id == *id) => {
                all_links = false
            }
            _ => return None,
        }
    }
    match (target, all_links, all_packages) {
        (NodeId::Package(_), true, _) => Some(DropTarget {
            node: target,
            mode: DropMode::OnRow,
        }),
        (NodeId::Link(_), true, _) | (NodeId::Package(_), _, true) => Some(DropTarget {
            node: target,
            mode: DropMode::Insert,
        }),
        _ => None,
    }
}

/// Rename target kind for inline edit validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RenameTarget {
    /// Link file name.
    Link,
    /// Package name.
    Package,
}

/// Reasons inline rename rejects a value (doc 16 §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RenameError {
    /// Name is empty after trimming.
    Empty,
    /// Link file name contains a path separator or NUL.
    PathSeparator,
}

impl RenameError {
    /// `rd-i18n` validation message key.
    pub fn message_key(self) -> &'static str {
        match self {
            Self::Empty => "rename.error.empty",
            Self::PathSeparator => "rename.error.path_separator",
        }
    }
}

/// Validates and trims an inline rename value.
pub fn validate_rename(name: &str, target: RenameTarget) -> Result<String, RenameError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(RenameError::Empty);
    }
    if target == RenameTarget::Link && trimmed.chars().any(|c| matches!(c, '/' | '\\' | '\0')) {
        return Err(RenameError::PathSeparator);
    }
    Ok(trimmed.to_owned())
}

/// Context menu group order for the Downloads table (doc 16 §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DownloadsMenuGroup {
    /// Add Links / Add Container.
    Top,
    /// Check status, rename, link/package properties, priority, chunks.
    Settings,
    /// Plugin-provided links.
    PluginLinks,
    /// Open file / folder.
    Open,
    /// Move rows top/bottom.
    Sort,
    /// Enabled, skip/unskip.
    Toggle,
    /// Force download and stop mark.
    Force,
    /// Resume, reset, merge, split, checksum, DLC.
    More,
    /// Delete and filtered delete variants.
    Delete,
    /// Open properties panel.
    Properties,
    /// Collapse/expand, copy, mark finished, menu editor.
    Optional,
}

impl DownloadsMenuGroup {
    /// All groups in menu order.
    pub const ALL: [DownloadsMenuGroup; 11] = [
        Self::Top,
        Self::Settings,
        Self::PluginLinks,
        Self::Open,
        Self::Sort,
        Self::Toggle,
        Self::Force,
        Self::More,
        Self::Delete,
        Self::Properties,
        Self::Optional,
    ];

    /// `rd-i18n` group label key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Top => "menu.group.top",
            Self::Settings => "menu.group.settings",
            Self::PluginLinks => "menu.group.plugin_links",
            Self::Open => "menu.group.open",
            Self::Sort => "menu.group.sort",
            Self::Toggle => "menu.group.toggle",
            Self::Force => "menu.group.force",
            Self::More => "menu.group.more",
            Self::Delete => "menu.group.delete",
            Self::Properties => "menu.group.properties",
            Self::Optional => "menu.group.optional",
        }
    }

    /// Icon asset key for the submenu parent.
    pub fn icon_key(self) -> &'static str {
        match self {
            Self::Top => "add_links",
            Self::Settings => "settings",
            Self::PluginLinks => "links",
            Self::Open => "open",
            Self::Sort => "sort",
            Self::Toggle => "toggle",
            Self::Force => "force",
            Self::More => "more",
            Self::Delete => "delete",
            Self::Properties => "properties",
            Self::Optional => "optional",
        }
    }
}

/// Skip reason variants exposed in the Unskip submenu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkipVariant {
    /// Connection unavailable.
    ConnectionUnavailable,
    /// Too many retries.
    TooManyRetries,
    /// Captcha required.
    Captcha,
    /// Manually skipped.
    Manual,
}

impl SkipVariant {
    /// Semantic skip reason.
    pub fn reason(self) -> SkipReason {
        match self {
            Self::ConnectionUnavailable => SkipReason::ConnectionUnavailable,
            Self::TooManyRetries => SkipReason::TooManyRetries,
            Self::Captcha => SkipReason::Captcha,
            Self::Manual => SkipReason::Manual,
        }
    }

    /// `rd-i18n` label key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::ConnectionUnavailable => "action.unskip.connection_unavailable",
            Self::TooManyRetries => "action.unskip.too_many_retries",
            Self::Captcha => "action.unskip.captcha",
            Self::Manual => "action.unskip.manual",
        }
    }
}

/// Filtered delete variants in the Delete submenu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeleteFilter {
    /// Disabled links.
    Disabled,
    /// Failed links.
    Failed,
    /// Finished links.
    Finished,
    /// Offline links.
    Offline,
    /// Links with missing files.
    Missing,
}

impl DeleteFilter {
    /// All filters in submenu order.
    pub const ALL: [DeleteFilter; 5] = [
        Self::Disabled,
        Self::Failed,
        Self::Finished,
        Self::Offline,
        Self::Missing,
    ];

    /// `rd-i18n` label key for delete.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Disabled => "menu.delete.disabled",
            Self::Failed => "menu.delete.failed",
            Self::Finished => "menu.delete.finished",
            Self::Offline => "menu.delete.offline",
            Self::Missing => "menu.delete.missing",
        }
    }

    /// `rd-i18n` label key for delete-and-recycle.
    pub fn recycle_label_key(self) -> &'static str {
        match self {
            Self::Disabled => "menu.delete.recycle_disabled",
            Self::Failed => "menu.delete.recycle_failed",
            Self::Finished => "menu.delete.recycle_finished",
            Self::Offline => "menu.delete.recycle_offline",
            Self::Missing => "menu.delete.recycle_missing",
        }
    }
}

/// Typed action for a Downloads context menu entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DownloadsMenuAction {
    /// Open Add Links.
    AddLinks,
    /// Open Add Container.
    AddContainer,
    /// Check link status.
    CheckStatus,
    /// Inline rename (F2).
    Rename,
    /// Open source URL in browser.
    OpenInBrowser,
    /// Open URL editor popover.
    UrlEditor,
    /// Edit package name.
    PackageName,
    /// Set download folder.
    SetDownloadFolder,
    /// Set download password.
    SetDownloadPassword,
    /// Set comment.
    SetComment,
    /// Set link/package priority (-3..=3).
    SetPriority(Priority),
    /// Set chunks (0..=20).
    SetChunks(u8),
    /// Run plugin-provided link action by index.
    PluginLink(usize),
    /// Open downloaded file.
    OpenFile,
    /// Open download directory.
    OpenDirectory,
    /// Move rows up.
    MoveUp,
    /// Move rows down.
    MoveDown,
    /// Move rows to top.
    MoveTop,
    /// Move rows to bottom.
    MoveBottom,
    /// Toggle enabled checkbox.
    ToggleEnabled,
    /// Skip selected links.
    Skip,
    /// Unskip links skipped for one reason.
    Unskip(SkipVariant),
    /// Force download.
    ForceDownload,
    /// Set stop mark.
    SetStopMark,
    /// Clear stop mark.
    ClearStopMark,
    /// Resume selected links.
    Resume,
    /// Reset selected links.
    Reset,
    /// Merge selection to one package.
    MergeToPackage,
    /// Split packages by host.
    SplitPackagesByHost,
    /// Merge same-named packages.
    MergeSameNamedPackages,
    /// Run checksum.
    RunChecksum,
    /// Confirm hash values.
    ConfirmHashValues,
    /// Create DLC container.
    CreateDlc,
    /// Delete selected nodes.
    DeleteSelected,
    /// Delete selected nodes and recycle files.
    DeleteRecycle,
    /// Delete nodes matching a filter, optionally recycling files.
    DeleteFiltered {
        /// Filter applied to selected nodes.
        filter: DeleteFilter,
        /// Recycle files instead of only removing nodes.
        recycle: bool,
    },
    /// Open properties panel.
    OpenProperties,
    /// Collapse selected packages.
    Collapse,
    /// Expand selected packages.
    Expand,
    /// Copy selected links.
    Copy,
    /// Mark selected links finished.
    MarkFinished,
    /// Mark links whose file already exists on disk finished.
    MarkExistingAsFinished,
    /// Open menu editor.
    MenuEditor,
}

impl DownloadsMenuAction {
    /// `rd-i18n` label key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::AddLinks => "action.add_links",
            Self::AddContainer => "action.add_container",
            Self::CheckStatus => "action.check_status",
            Self::Rename => "action.rename",
            Self::OpenInBrowser => "action.open_in_browser",
            Self::UrlEditor => "action.url_editor",
            Self::PackageName => "action.package_name",
            Self::SetDownloadFolder => "action.set_download_folder",
            Self::SetDownloadPassword => "action.set_download_password",
            Self::SetComment => "action.set_comment",
            Self::SetPriority(priority) => priority_label_key(priority),
            Self::SetChunks(_) => "action.chunks",
            Self::PluginLink(_) => "action.plugin_links",
            Self::OpenFile => "action.open_file",
            Self::OpenDirectory => "action.open_directory",
            Self::MoveUp => "action.move_up",
            Self::MoveDown => "action.move_down",
            Self::MoveTop => "action.move_top",
            Self::MoveBottom => "action.move_bottom",
            Self::ToggleEnabled => "action.toggle_enabled",
            Self::Skip => "action.skip",
            Self::Unskip(variant) => variant.label_key(),
            Self::ForceDownload => "action.force_download",
            Self::SetStopMark => "action.set_stop_mark",
            Self::ClearStopMark => "action.clear_stop_mark",
            Self::Resume => "action.resume",
            Self::Reset => "action.reset",
            Self::MergeToPackage => "action.merge_to_package",
            Self::SplitPackagesByHost => "action.split_by_host",
            Self::MergeSameNamedPackages => "action.merge_same_named_packages",
            Self::RunChecksum => "action.run_checksum",
            Self::ConfirmHashValues => "action.confirm_hash_values",
            Self::CreateDlc => "action.create_dlc",
            Self::DeleteSelected => "action.delete",
            Self::DeleteRecycle => "action.delete_and_recycle",
            Self::DeleteFiltered { filter, recycle } => {
                if recycle {
                    filter.recycle_label_key()
                } else {
                    filter.label_key()
                }
            }
            Self::OpenProperties => "action.open_properties",
            Self::Collapse => "action.collapse",
            Self::Expand => "action.expand",
            Self::Copy => "action.copy",
            Self::MarkFinished => "action.mark_finished",
            Self::MarkExistingAsFinished => "action.mark_existing_finished",
            Self::MenuEditor => "action.menu_editor",
        }
    }

    /// Icon asset key.
    pub fn icon_key(self) -> &'static str {
        match self {
            Self::AddLinks => "add_links",
            Self::AddContainer => "container",
            Self::CheckStatus => "refresh",
            Self::Rename => "rename",
            Self::OpenInBrowser => "browser",
            Self::UrlEditor => "edit",
            Self::PackageName => "package",
            Self::SetDownloadFolder => "folder",
            Self::SetDownloadPassword => "password",
            Self::SetComment => "comment",
            Self::SetPriority(_) => "priority",
            Self::SetChunks(_) => "chunks",
            Self::PluginLink(_) => "links",
            Self::OpenFile => "open_file",
            Self::OpenDirectory => "folder",
            Self::MoveUp => "move_up",
            Self::MoveDown => "move_down",
            Self::MoveTop => "move_top",
            Self::MoveBottom => "move_bottom",
            Self::ToggleEnabled => "toggle",
            Self::Skip => "skip",
            Self::Unskip(_) => "resume",
            Self::ForceDownload => "force",
            Self::SetStopMark | Self::ClearStopMark => "stopmark",
            Self::Resume => "resume",
            Self::Reset => "reset",
            Self::MergeToPackage => "merge",
            Self::SplitPackagesByHost => "split",
            Self::MergeSameNamedPackages => "merge",
            Self::RunChecksum | Self::ConfirmHashValues => "checksum",
            Self::CreateDlc => "dlc",
            Self::DeleteSelected | Self::DeleteRecycle | Self::DeleteFiltered { .. } => "delete",
            Self::OpenProperties => "properties",
            Self::Collapse => "collapse",
            Self::Expand => "expand",
            Self::Copy => "copy",
            Self::MarkFinished | Self::MarkExistingAsFinished => "ok",
            Self::MenuEditor => "menu",
        }
    }

    /// Accelerator text shown right-aligned in the menu.
    pub fn accelerator(self, platform: Platform) -> Option<&'static str> {
        match self {
            Self::Rename => Some("F2"),
            Self::DeleteSelected => Some(if platform == Platform::MacOs {
                "Meta+Backspace"
            } else {
                "Del"
            }),
            Self::MoveUp => Some("Alt+Up"),
            Self::MoveDown => Some("Alt+Down"),
            Self::MoveTop => Some("Alt+Home"),
            Self::MoveBottom => Some("Alt+End"),
            Self::Copy => Some("Ctrl+C"),
            _ => None,
        }
    }
}

/// One context menu row; disabled entries stay present with a reason key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuEntry {
    /// Action executed by a leaf entry; `None` for a submenu container.
    pub action: Option<DownloadsMenuAction>,
    /// `rd-i18n` label key.
    pub label_key: &'static str,
    /// Icon asset key.
    pub icon_key: Option<&'static str>,
    /// Right-aligned accelerator text.
    pub accelerator: Option<&'static str>,
    /// Enabled state and disabled reason key.
    pub state: ActionState,
    /// Checkbox/radio state when applicable.
    pub checked: Option<bool>,
    /// Submenu entries.
    pub children: Vec<MenuEntry>,
}

impl MenuEntry {
    /// True when the entry opens a submenu.
    pub fn is_submenu(&self) -> bool {
        !self.children.is_empty()
    }
}

/// One labeled group of context menu entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextMenuSection {
    /// Group identity and order.
    pub group: DownloadsMenuGroup,
    /// Entries in group order; disabled entries are never hidden.
    pub entries: Vec<MenuEntry>,
}

/// Plugin-supplied link entry in the Plugin links submenu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginLinkItem {
    /// `rd-i18n` label key.
    pub label_key: &'static str,
    /// Icon asset key.
    pub icon_key: Option<&'static str>,
}

/// Inputs to the Downloads context menu builder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MenuContext {
    /// Host platform for delete accelerator text.
    pub platform: Platform,
    /// Plugin-provided links available for the current selection.
    pub plugin_links: Vec<PluginLinkItem>,
}

#[derive(Clone, Debug, Default)]
struct MenuSelectionSummary {
    selected: usize,
    link_count: usize,
    package_count: usize,
    all_enabled: bool,
    any_finished: bool,
    any_failed: bool,
    any_offline: bool,
    any_disabled: bool,
    any_skipped: bool,
    any_unskipped: bool,
    any_unfinished: bool,
    any_stop_mark: bool,
    all_stop_mark: bool,
    skipped: HashSet<SkipReason>,
    priorities: Vec<Priority>,
    chunks: Vec<u32>,
    packages_expanded: usize,
    packages_collapsed: usize,
}

fn merge_link_flags(
    proj: &TableProjection,
    summary: &mut MenuSelectionSummary,
    id: LinkId,
    link: &crate::table::TableLink,
) {
    summary.link_count += 1;
    let finished = proj
        .effective_final_state(id)
        .is_some_and(FinalLinkState::is_finished)
        || proj.effective_status(id).contains(LinkStatus::FINISHED);
    let failed = proj
        .effective_final_state(id)
        .is_some_and(|f| f.is_failed())
        || proj.effective_status(id).is_error();
    summary.any_finished |= finished;
    summary.any_failed |= failed;
    summary.any_unfinished |= !finished;
    summary.any_offline |= link.availability == Availability::Offline;
    summary.any_disabled |= !link.enabled;
    summary.any_stop_mark |= link.stop_mark;
    match link.skip_reason {
        Some(reason) => {
            summary.any_skipped = true;
            summary.skipped.insert(reason);
        }
        None => summary.any_unskipped = true,
    }
}

fn summarize_menu_selection(proj: &TableProjection) -> MenuSelectionSummary {
    let snapshot = proj.snapshot();
    let selection = proj.selection();
    let mut summary = MenuSelectionSummary {
        selected: selection.len(),
        all_enabled: !selection.is_empty(),
        ..MenuSelectionSummary::default()
    };
    let mut total_links = 0usize;
    let mut marked_links = 0usize;
    for node in selection.iter() {
        match node {
            NodeId::Link(id) => {
                if let Some(link) = snapshot.links.get(&id) {
                    summary.priorities.push(link.priority);
                    summary.chunks.push(link.chunks);
                    summary.all_enabled &= link.enabled;
                    total_links += 1;
                    if link.stop_mark {
                        marked_links += 1;
                    }
                    merge_link_flags(proj, &mut summary, id, link);
                }
            }
            NodeId::Package(id) => {
                if let Some(pkg) = snapshot.packages.iter().find(|p| p.id == id) {
                    summary.package_count += 1;
                    summary.priorities.push(pkg.priority);
                    summary.all_enabled &= pkg.enabled;
                    summary.any_disabled |= !pkg.enabled;
                    if proj.is_expanded(pkg.id) {
                        summary.packages_expanded += 1;
                    } else {
                        summary.packages_collapsed += 1;
                    }
                    for link_id in &pkg.links {
                        if let Some(link) = snapshot.links.get(link_id) {
                            total_links += 1;
                            if link.stop_mark {
                                marked_links += 1;
                            }
                            merge_link_flags(proj, &mut summary, *link_id, link);
                        }
                    }
                }
            }
        }
    }
    summary.all_stop_mark = total_links > 0 && marked_links == total_links;
    summary
}

impl MenuSelectionSummary {
    fn common_priority(&self) -> Option<Priority> {
        let first = *self.priorities.first()?;
        self.priorities.iter().all(|p| *p == first).then_some(first)
    }

    fn common_chunks(&self) -> Option<u32> {
        let first = *self.chunks.first()?;
        self.chunks.iter().all(|c| *c == first).then_some(first)
    }
}

fn menu_entry(action: DownloadsMenuAction, state: ActionState, platform: Platform) -> MenuEntry {
    MenuEntry {
        action: Some(action),
        label_key: action.label_key(),
        icon_key: Some(action.icon_key()),
        accelerator: action.accelerator(platform),
        state,
        checked: None,
        children: Vec::new(),
    }
}

fn filter_matches(summary: &MenuSelectionSummary, filter: DeleteFilter) -> bool {
    match filter {
        DeleteFilter::Disabled => summary.any_disabled,
        DeleteFilter::Failed => summary.any_failed,
        DeleteFilter::Finished => summary.any_finished,
        DeleteFilter::Offline => summary.any_offline,
        DeleteFilter::Missing => false,
    }
}

fn require(condition: bool, reason: &'static str) -> ActionState {
    if condition {
        ActionState::enabled()
    } else {
        ActionState::disabled(reason)
    }
}

/// Builds the full Downloads context menu model (doc 16 §3.6).
///
/// Every entry is always present; unavailable actions carry a disabled reason
/// key instead of being hidden.
pub fn downloads_context_menu(
    proj: &TableProjection,
    state: &AppState,
    ctx: &MenuContext,
) -> Vec<ContextMenuSection> {
    let summary = summarize_menu_selection(proj);
    let platform = ctx.platform;
    let has_selection = summary.selected > 0;
    let has_links = summary.link_count > 0;
    let has_packages = summary.package_count > 0;
    let selection_state = require(has_selection, "disabled.nothing_selected");
    let link_state = require(has_links, "disabled.no_links_selected");
    let package_state = require(has_packages, "disabled.no_package_selected");

    let top = vec![
        menu_entry(
            DownloadsMenuAction::AddLinks,
            ActionState::enabled(),
            platform,
        ),
        menu_entry(
            DownloadsMenuAction::AddContainer,
            ActionState::enabled(),
            platform,
        ),
    ];

    let mut priority_children = Vec::with_capacity(7);
    for priority in [
        Priority::Lowest,
        Priority::Low,
        Priority::Lower,
        Priority::Normal,
        Priority::Higher,
        Priority::High,
        Priority::Highest,
    ] {
        let mut entry = menu_entry(
            DownloadsMenuAction::SetPriority(priority),
            selection_state,
            platform,
        );
        entry.checked = Some(summary.common_priority() == Some(priority));
        priority_children.push(entry);
    }
    let mut chunks_children = Vec::with_capacity(21);
    for chunks in 0..=20u8 {
        let mut entry = menu_entry(
            DownloadsMenuAction::SetChunks(chunks),
            selection_state,
            platform,
        );
        entry.checked = Some(summary.common_chunks() == Some(u32::from(chunks)));
        chunks_children.push(entry);
    }
    let settings = vec![
        menu_entry(DownloadsMenuAction::CheckStatus, selection_state, platform),
        menu_entry(
            DownloadsMenuAction::Rename,
            rename_state(&summary),
            platform,
        ),
        menu_entry(DownloadsMenuAction::OpenInBrowser, link_state, platform),
        menu_entry(DownloadsMenuAction::UrlEditor, link_state, platform),
        menu_entry(DownloadsMenuAction::PackageName, package_state, platform),
        menu_entry(
            DownloadsMenuAction::SetDownloadFolder,
            selection_state,
            platform,
        ),
        menu_entry(
            DownloadsMenuAction::SetDownloadPassword,
            selection_state,
            platform,
        ),
        menu_entry(DownloadsMenuAction::SetComment, selection_state, platform),
        MenuEntry {
            action: None,
            label_key: "column.priority",
            icon_key: Some("priority"),
            accelerator: None,
            state: selection_state,
            checked: None,
            children: priority_children,
        },
        MenuEntry {
            action: None,
            label_key: "action.chunks",
            icon_key: Some("chunks"),
            accelerator: None,
            state: selection_state,
            checked: None,
            children: chunks_children,
        },
    ];

    let plugin_entries = if ctx.plugin_links.is_empty() {
        vec![MenuEntry {
            action: None,
            label_key: "action.plugin_links",
            icon_key: Some("links"),
            accelerator: None,
            state: ActionState::disabled("disabled.no_plugin_links"),
            checked: None,
            children: Vec::new(),
        }]
    } else {
        let children = ctx
            .plugin_links
            .iter()
            .enumerate()
            .map(|(index, item)| MenuEntry {
                action: Some(DownloadsMenuAction::PluginLink(index)),
                label_key: item.label_key,
                icon_key: item.icon_key.or(Some("links")),
                accelerator: None,
                state: ActionState::enabled(),
                checked: None,
                children: Vec::new(),
            })
            .collect();
        vec![MenuEntry {
            action: None,
            label_key: "action.plugin_links",
            icon_key: Some("links"),
            accelerator: None,
            state: ActionState::enabled(),
            checked: None,
            children,
        }]
    };

    let open = vec![
        menu_entry(DownloadsMenuAction::OpenFile, link_state, platform),
        menu_entry(
            DownloadsMenuAction::OpenDirectory,
            selection_state,
            platform,
        ),
    ];

    let sort = vec![
        menu_entry(DownloadsMenuAction::MoveUp, selection_state, platform),
        menu_entry(DownloadsMenuAction::MoveDown, selection_state, platform),
        menu_entry(DownloadsMenuAction::MoveTop, selection_state, platform),
        menu_entry(DownloadsMenuAction::MoveBottom, selection_state, platform),
    ];

    let mut enabled_entry = menu_entry(
        DownloadsMenuAction::ToggleEnabled,
        selection_state,
        platform,
    );
    enabled_entry.checked = has_selection.then_some(summary.all_enabled);
    let mut skip_entry = menu_entry(DownloadsMenuAction::Skip, skip_state(&summary), platform);
    skip_entry.checked = has_selection.then_some(summary.any_skipped && !summary.any_unskipped);
    let unskip_state = require(
        has_links && !summary.skipped.is_empty(),
        if has_links {
            "disabled.no_matching_links"
        } else {
            "disabled.no_links_selected"
        },
    );
    let unskip_children = [
        SkipVariant::ConnectionUnavailable,
        SkipVariant::TooManyRetries,
        SkipVariant::Captcha,
        SkipVariant::Manual,
    ]
    .into_iter()
    .map(|variant| {
        menu_entry(
            DownloadsMenuAction::Unskip(variant),
            require(
                summary.skipped.contains(&variant.reason()),
                "disabled.no_matching_links",
            ),
            platform,
        )
    })
    .collect();
    let toggle = vec![
        enabled_entry,
        skip_entry,
        MenuEntry {
            action: None,
            label_key: "action.unskip",
            icon_key: Some("resume"),
            accelerator: None,
            state: unskip_state,
            checked: None,
            children: unskip_children,
        },
    ];

    let (stop_action, stop_label) = if summary.all_stop_mark {
        (DownloadsMenuAction::ClearStopMark, "action.clear_stop_mark")
    } else {
        (DownloadsMenuAction::SetStopMark, "action.set_stop_mark")
    };
    let mut stop_entry = menu_entry(stop_action, link_state, platform);
    stop_entry.label_key = stop_label;
    let force = vec![
        menu_entry(DownloadsMenuAction::ForceDownload, link_state, platform),
        stop_entry,
    ];

    let more = vec![
        menu_entry(DownloadsMenuAction::Resume, link_state, platform),
        menu_entry(DownloadsMenuAction::Reset, link_state, platform),
        menu_entry(
            DownloadsMenuAction::MergeToPackage,
            selection_state,
            platform,
        ),
        menu_entry(
            DownloadsMenuAction::SplitPackagesByHost,
            package_state,
            platform,
        ),
        menu_entry(
            DownloadsMenuAction::MergeSameNamedPackages,
            require(
                summary.package_count >= 2,
                "disabled.need_multiple_packages",
            ),
            platform,
        ),
        menu_entry(DownloadsMenuAction::RunChecksum, link_state, platform),
        menu_entry(DownloadsMenuAction::ConfirmHashValues, link_state, platform),
        menu_entry(DownloadsMenuAction::CreateDlc, link_state, platform),
    ];

    let delete_children: Vec<MenuEntry> = DeleteFilter::ALL
        .into_iter()
        .map(|filter| {
            menu_entry(
                DownloadsMenuAction::DeleteFiltered {
                    filter,
                    recycle: false,
                },
                require(
                    filter_matches(&summary, filter),
                    "disabled.no_matching_links",
                ),
                platform,
            )
        })
        .collect();
    let mut delete_entry = menu_entry(
        DownloadsMenuAction::DeleteSelected,
        selection_state,
        platform,
    );
    delete_entry.children = delete_children;

    let recycle_state = if !has_selection {
        ActionState::disabled("disabled.nothing_selected")
    } else if !state.trash_available {
        ActionState::disabled("disabled.trash_unavailable")
    } else {
        ActionState::enabled()
    };
    let recycle_children: Vec<MenuEntry> = DeleteFilter::ALL
        .into_iter()
        .map(|filter| {
            let child_state = if !has_selection {
                ActionState::disabled("disabled.nothing_selected")
            } else if !state.trash_available {
                ActionState::disabled("disabled.trash_unavailable")
            } else {
                require(
                    filter_matches(&summary, filter),
                    "disabled.no_matching_links",
                )
            };
            menu_entry(
                DownloadsMenuAction::DeleteFiltered {
                    filter,
                    recycle: true,
                },
                child_state,
                platform,
            )
        })
        .collect();
    let mut recycle_entry = menu_entry(DownloadsMenuAction::DeleteRecycle, recycle_state, platform);
    recycle_entry.children = recycle_children;
    let delete = vec![delete_entry, recycle_entry];

    let properties = vec![menu_entry(
        DownloadsMenuAction::OpenProperties,
        selection_state,
        platform,
    )];

    let collapse_state = if !has_packages {
        ActionState::disabled("disabled.no_package_selected")
    } else {
        require(
            summary.packages_expanded > 0,
            "disabled.all_packages_collapsed",
        )
    };
    let expand_state = if !has_packages {
        ActionState::disabled("disabled.no_package_selected")
    } else {
        require(
            summary.packages_collapsed > 0,
            "disabled.all_packages_expanded",
        )
    };
    let mark_state = if !has_links {
        ActionState::disabled("disabled.no_links_selected")
    } else {
        require(summary.any_unfinished, "disabled.already_finished")
    };
    let optional = vec![
        menu_entry(DownloadsMenuAction::Collapse, collapse_state, platform),
        menu_entry(DownloadsMenuAction::Expand, expand_state, platform),
        menu_entry(DownloadsMenuAction::Copy, selection_state, platform),
        menu_entry(DownloadsMenuAction::MarkFinished, mark_state, platform),
        menu_entry(
            DownloadsMenuAction::MarkExistingAsFinished,
            mark_state,
            platform,
        ),
        menu_entry(
            DownloadsMenuAction::MenuEditor,
            ActionState::enabled(),
            platform,
        ),
    ];

    vec![
        ContextMenuSection {
            group: DownloadsMenuGroup::Top,
            entries: top,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Settings,
            entries: settings,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::PluginLinks,
            entries: plugin_entries,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Open,
            entries: open,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Sort,
            entries: sort,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Toggle,
            entries: toggle,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Force,
            entries: force,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::More,
            entries: more,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Delete,
            entries: delete,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Properties,
            entries: properties,
        },
        ContextMenuSection {
            group: DownloadsMenuGroup::Optional,
            entries: optional,
        },
    ]
}

fn rename_state(summary: &MenuSelectionSummary) -> ActionState {
    if summary.selected == 1 {
        ActionState::enabled()
    } else if summary.selected == 0 {
        ActionState::disabled("disabled.nothing_selected")
    } else {
        ActionState::disabled("disabled.select_one")
    }
}

fn skip_state(summary: &MenuSelectionSummary) -> ActionState {
    if summary.link_count == 0 {
        ActionState::disabled("disabled.no_links_selected")
    } else if summary.any_unskipped {
        ActionState::enabled()
    } else {
        ActionState::disabled("disabled.already_skipped")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use crate::state::AutoConfirmStatus;
    use crate::table::{SortDirection, TableSnapshot};

    #[test]
    fn default_visible_columns_match_doc() {
        let state = ColumnState::default_for(DOWNLOAD_COLUMNS);
        let visible = state.visible_columns();
        assert_eq!(
            visible,
            vec![
                Column::File,
                Column::Size,
                Column::Hoster,
                Column::Speed,
                Column::Eta,
                Column::Progress,
                Column::Loaded,
                Column::AddedDate,
                Column::Priority,
                Column::Availability,
            ]
        );
        assert_eq!(visible.len(), 10);
        assert_eq!(DOWNLOAD_COLUMNS.len(), 37);
        assert!(DOWNLOAD_COLUMNS.iter().all(|d| d.sortable));
        let speed = DOWNLOAD_COLUMNS
            .iter()
            .find(|d| d.column == Column::Speed)
            .unwrap();
        assert!(speed.live);
        let file = DOWNLOAD_COLUMNS
            .iter()
            .find(|d| d.column == Column::File)
            .unwrap();
        assert!(!file.live);
    }

    #[test]
    fn column_state_persistence_clamps_resize_and_normalizes() {
        let mut state = ColumnState::default_for(DOWNLOAD_COLUMNS);
        let clamped = state.set_width(Column::File, 5.0, DOWNLOAD_COLUMNS);
        assert_eq!(clamped, 100.0);
        let clamped = state.set_width(Column::File, 9999.0, DOWNLOAD_COLUMNS);
        assert_eq!(clamped, 600.0);
        state.toggle_visible(Column::Url);
        assert!(state.is_visible(Column::Url));
        state.toggle_visible(Column::File);
        assert!(state.is_visible(Column::File), "File cannot be hidden");
        state.toggle_visible(Column::Priority);
        assert!(!state.is_visible(Column::Priority));
        state.move_column(Column::Size, -2);
        assert_eq!(state.order[0], Column::Size);
        let json = state.to_json();
        let restored = ColumnState::from_json(&json, DOWNLOAD_COLUMNS);
        assert_eq!(restored, state);

        // Unknown columns in persisted JSON are dropped, missing ones appended.
        let broken =
            r#"{"order":["url","bogus"],"hidden":["file","bogus"],"widths":{"file":99999.0}}"#;
        let fixed = ColumnState::from_json(broken, DOWNLOAD_COLUMNS);
        assert_eq!(fixed.order.len(), DOWNLOAD_COLUMNS.len());
        assert!(fixed.is_visible(Column::File));
        assert_eq!(fixed.width(Column::File, DOWNLOAD_COLUMNS), 600.0);
        let invalid = ColumnState::from_json("not json", DOWNLOAD_COLUMNS);
        assert_eq!(invalid, ColumnState::default_for(DOWNLOAD_COLUMNS));
    }

    #[test]
    fn persisted_table_state_roundtrip() {
        let state = PersistedTableState::default_for(DOWNLOAD_COLUMNS);
        let json = state.to_json();
        let restored = PersistedTableState::from_json(&json, DOWNLOAD_COLUMNS);
        assert_eq!(restored, state);
        let fallback = PersistedTableState::from_json("{", DOWNLOAD_COLUMNS);
        assert_eq!(fallback, PersistedTableState::default_for(DOWNLOAD_COLUMNS));
    }

    #[test]
    fn toolbar_availability_follows_engine_state() {
        let mut state = fixture_state();
        let model = ToolbarModel::derive(&state);
        assert!(model.pause.enabled);
        assert!(model.stop.enabled);
        assert!(model.stop_mark.enabled);
        assert!(model.start.enabled);
        assert!(model.speed_limiter.enabled);

        // Paused: no running downloads -> pause and stop-mark disabled.
        state.status.engine = EngineState::Paused;
        let model = ToolbarModel::derive(&state);
        assert!(!model.pause.enabled);
        assert_eq!(
            model.pause.reason_key,
            Some("disabled.no_running_downloads")
        );
        assert!(!model.stop_mark.enabled);
        assert!(model.start.enabled);
        assert!(model.stop.enabled);

        // Stopped with no active links -> start/stop disabled.
        let mut empty = crate::state::AppState::empty();
        empty.status.engine = EngineState::Stopped;
        let model = ToolbarModel::derive(&empty);
        assert!(!model.start.enabled);
        assert!(!model.pause.enabled);
        assert!(!model.stop.enabled);
        assert_eq!(
            model.pause.reason_key,
            Some("disabled.no_running_downloads")
        );
        assert_eq!(
            model.pause.reason_key,
            Some("disabled.no_running_downloads")
        );
    }

    #[test]
    fn toolbar_items_omit_update_when_unavailable_and_keep_order() {
        let mut state = fixture_state();
        state.status.update_available = false;
        let model = ToolbarModel::derive(&state);
        let actions: Vec<ToolbarAction> = model.items().iter().map(|i| i.action).collect();
        assert!(!actions.contains(&ToolbarAction::UpdateCheck));
        assert_eq!(actions[0], ToolbarAction::Start);
        assert_eq!(actions[1], ToolbarAction::Pause);
        assert_eq!(actions[2], ToolbarAction::Stop);
        state.status.update_available = true;
        let model = ToolbarModel::derive(&state);
        assert!(model
            .items()
            .iter()
            .any(|i| i.action == ToolbarAction::UpdateCheck));
    }

    #[test]
    fn bottom_bar_delete_needs_selection() {
        let empty = crate::table::Selection::default();
        let items = downloads_bottom_bar(&empty);
        let delete = items
            .iter()
            .find(|i| i.action == BottomAction::Delete)
            .unwrap();
        assert!(!delete.state.enabled);
        assert_eq!(delete.state.reason_key, Some("disabled.nothing_selected"));
        let filled = crate::table::Selection::restore(&crate::table::SelectionSnapshot {
            selected: vec![NodeId::Link(rd_core::LinkId(10))],
            anchor: Some(NodeId::Link(rd_core::LinkId(10))),
            lead: Some(NodeId::Link(rd_core::LinkId(10))),
        });
        let items = downloads_bottom_bar(&filled);
        let delete = items
            .iter()
            .find(|i| i.action == BottomAction::Delete)
            .unwrap();
        assert!(delete.state.enabled);
        assert_eq!(
            items.iter().map(|i| i.label_key).collect::<Vec<_>>(),
            vec![
                "action.add_links",
                "action.delete",
                "action.quick_settings",
                "action.search",
                "action.overview",
                "action.quick_filter",
            ]
        );
    }

    #[test]
    fn status_bar_aggregates_counts_and_samples_speed_at_1hz() {
        let i18n = crate::i18n_keys::i18n();
        let state = fixture_state();
        let mut model = StatusBarModel::derive(&state);
        assert_eq!(StatusBarModel::HEIGHT_PX, 22.0);
        assert_eq!(model.running_count, 2);
        assert_eq!(model.captcha_pending, 1);
        assert_eq!(model.skipped_links, 2);
        assert!(!model.crawler_active);
        assert!(model.auto_confirm.is_some());
        assert_eq!(model.premium_hosts, vec!["host-a.example".to_owned()]);
        let indicators = model.indicators(&i18n);
        assert!(indicators.iter().any(|i| i.id == "status"));
        assert!(indicators.iter().any(|i| i.id == "premium"));
        assert!(indicators.iter().any(|i| i.id == "captcha"));
        assert!(indicators.iter().any(|i| i.id == "skipped"));
        assert!(indicators.iter().any(|i| i.id == "auto_confirm"));
        let speed = indicators.iter().find(|i| i.id == "speed").unwrap();
        assert_eq!(speed.text, "2.00 KiB/s");

        let mut state2 = state.clone();
        state2.status.speed_bps = 4096;
        state2.linkgrabber.active_jobs = 3;
        state2.status.linkcheck_checks = 2;
        state2.status.linkcheck_active = true;
        let changed = model.tick(&state2, 10_000);
        assert!(changed);
        assert_eq!(model.speed_meter.back().copied(), Some(4096));
        assert_eq!(model.crawler_jobs, 3);
        assert_eq!(model.linkcheck_checks, 2);
        assert!(model.indicators(&i18n).iter().any(|i| i.id == "crawler"));
        assert!(model.indicators(&i18n).iter().any(|i| i.id == "linkcheck"));
        // Second tick within 1s does not record a new sample.
        let changed = model.tick(&state2, 10_500);
        assert!(!changed);
        let samples = model.speed_meter.len();
        let changed = model.tick(&state2, 11_000);
        assert!(changed);
        assert_eq!(model.speed_meter.len(), samples + 1);

        // Overflow layout collapses excess indicators.
        let (visible, overflow) = model.layout_indicators(&i18n, 250.0);
        assert!(!visible.is_empty());
        assert!(overflow > 0);
        let (all_visible, overflow) = model.layout_indicators(&i18n, 10_000.0);
        assert_eq!(overflow, 0);
        assert_eq!(all_visible.len(), model.indicators(&i18n).len());
    }

    #[test]
    fn status_label_keys_cover_engine_states() {
        let mut state = fixture_state();
        state.status.engine = EngineState::Paused;
        assert_eq!(
            StatusBarModel::derive(&state).status_label_key(),
            "status.paused"
        );
        state.status.engine = EngineState::Stopped;
        assert_eq!(
            StatusBarModel::derive(&state).status_label_key(),
            "status.stopped"
        );
        assert_eq!(
            StatusBarModel::derive(&state).idle_or_checking_key(),
            "status.idle"
        );
        state.linkgrabber.active_jobs = 1;
        assert_eq!(
            StatusBarModel::derive(&state).idle_or_checking_key(),
            "status.checking"
        );
        state.status.engine = EngineState::Running;
        assert_eq!(
            StatusBarModel::derive(&state).status_label_key(),
            "status.running"
        );
        let mut loading = crate::state::AppState::empty();
        loading.loading = true;
        assert_eq!(
            StatusBarModel::derive(&loading).status_label_key(),
            "status.connecting"
        );
    }

    #[test]
    fn cells_format_units_and_unknown_values() {
        let i18n = crate::i18n_keys::i18n();
        let state = fixture_state();
        let snapshot = Arc::new(TableSnapshot::from_downloads(&state));
        let mut proj = TableProjection::build(snapshot);
        proj.apply_row_delta(
            rd_core::LinkId(10),
            crate::table::RowPatch {
                speed_bps: Some(1024),
                eta_secs: Some(Some(3)),
                ..crate::table::RowPatch::default()
            },
        );
        let link = NodeId::Link(rd_core::LinkId(10));
        assert_eq!(format_cell(&proj, link, Column::File, &i18n), "video.mkv");
        assert_eq!(format_cell(&proj, link, Column::Size, &i18n), "1000 B");
        assert_eq!(format_cell(&proj, link, Column::Loaded, &i18n), "400 B");
        assert_eq!(format_cell(&proj, link, Column::Remaining, &i18n), "600 B");
        assert_eq!(format_cell(&proj, link, Column::Speed, &i18n), "1.00 KiB/s");
        assert_eq!(format_cell(&proj, link, Column::Eta, &i18n), "3s");
        assert_eq!(format_cell(&proj, link, Column::Progress, &i18n), "40%");
        assert_eq!(format_cell(&proj, link, Column::Priority, &i18n), "Normal");
        assert_eq!(
            format_cell(&proj, link, Column::Availability, &i18n),
            "Unchecked"
        );
        assert_eq!(
            format_cell(&proj, link, Column::Url, &i18n),
            "https://host-a.example/video.mkv"
        );
        assert_eq!(format_cell(&proj, link, Column::FileType, &i18n), "mkv");
        assert_eq!(format_cell(&proj, link, Column::LinkId, &i18n), "10");
        assert_eq!(
            format_cell(&proj, link, Column::DownloadPassword, &i18n),
            ""
        );
        // Package aggregate cell.
        let pkg = NodeId::Package(rd_core::PackageId(1));
        assert_eq!(format_cell(&proj, pkg, Column::File, &i18n), "Holiday Pack");
        assert_eq!(format_cell(&proj, pkg, Column::Size, &i18n), "3.42 KiB");
        assert_eq!(format_cell(&proj, pkg, Column::FileCount, &i18n), "3");
        // Unknown size renders '?' rather than a fake zero.
        let mut unknown = fixture_state();
        unknown.links.get_mut(&rd_core::LinkId(10)).unwrap().size = None;
        let proj2 = TableProjection::build(Arc::new(TableSnapshot::from_downloads(&unknown)));
        assert_eq!(format_cell(&proj2, link, Column::Size, &i18n), "?");
        // Password masked when present.
        let mut with_pw = fixture_state();
        with_pw
            .links
            .get_mut(&rd_core::LinkId(10))
            .unwrap()
            .download_password = Some("secret".into());
        let proj3 = TableProjection::build(Arc::new(TableSnapshot::from_downloads(&with_pw)));
        assert_eq!(
            format_cell(&proj3, link, Column::DownloadPassword, &i18n),
            "********"
        );
    }

    #[test]
    fn empty_state_selection() {
        let mut state = fixture_state();
        assert_eq!(
            downloads_empty_state(&state, 4),
            DownloadsEmptyState::Populated
        );
        assert_eq!(
            downloads_empty_state(&state, 0),
            DownloadsEmptyState::NoMatches
        );
        state.links.clear();
        state.packages.clear();
        assert_eq!(downloads_empty_state(&state, 0), DownloadsEmptyState::Empty);
        state.loading = true;
        assert_eq!(
            downloads_empty_state(&state, 0),
            DownloadsEmptyState::Loading
        );
        state.loading = false;
        state.error = Some("boom".into());
        assert_eq!(downloads_empty_state(&state, 0), DownloadsEmptyState::Error);
    }

    #[test]
    fn persist_downloads_state_captures_scroll_and_selection() {
        let state = fixture_state();
        let mut proj = downloads_projection(&state);
        proj.set_viewport(1, 6.0, 4);
        proj.select_click(
            NodeId::Link(rd_core::LinkId(10)),
            crate::table::SelectMode::Replace,
        );
        let columns = ColumnState::default_for(DOWNLOAD_COLUMNS);
        let persisted = persist_downloads_state(&proj, &columns);
        assert_eq!(
            persisted.scroll_anchor,
            Some(NodeId::Link(rd_core::LinkId(10)))
        );
        assert_eq!(persisted.scroll_offset_px, 6.0);
        assert!(persisted
            .selection
            .selected
            .contains(&NodeId::Link(rd_core::LinkId(10))));
        let auto = AutoConfirmStatus {
            remaining_ms: 1000,
            label: None,
        };
        assert_eq!(auto.remaining_ms, 1000);
    }

    fn find_entry(
        sections: &[ContextMenuSection],
        action: DownloadsMenuAction,
    ) -> Option<&MenuEntry> {
        fn walk(entries: &[MenuEntry], action: DownloadsMenuAction) -> Option<&MenuEntry> {
            for entry in entries {
                if entry.action == Some(action) {
                    return Some(entry);
                }
                if let Some(found) = walk(&entry.children, action) {
                    return Some(found);
                }
            }
            None
        }
        sections
            .iter()
            .find_map(|section| walk(&section.entries, action))
    }

    #[test]
    fn sort_resize_chooser_and_persisted_table_state_roundtrip() {
        let mut columns = ColumnState::default_for(DOWNLOAD_COLUMNS);
        assert_eq!(
            columns.resize_width(Column::File, 20.0, DOWNLOAD_COLUMNS),
            370.0
        );
        assert_eq!(
            columns.resize_width(Column::File, 10_000.0, DOWNLOAD_COLUMNS),
            600.0
        );
        assert_eq!(
            columns.resize_width(Column::File, -10_000.0, DOWNLOAD_COLUMNS),
            100.0
        );
        columns.toggle_visible(Column::Url);
        columns.move_column(Column::Size, -2);
        let chooser = columns.chooser_rows(DOWNLOAD_COLUMNS);
        assert_eq!(chooser.len(), DOWNLOAD_COLUMNS.len());
        assert_eq!(chooser[0].column, Column::Size);
        assert_eq!(chooser[0].label_key, "column.size");
        let file = chooser.iter().find(|r| r.column == Column::File).unwrap();
        assert!(!file.can_hide);
        assert!(file.visible);
        let url = chooser.iter().find(|r| r.column == Column::Url).unwrap();
        assert!(url.visible);

        let state = fixture_state();
        let mut proj = downloads_projection(&state);
        proj.set_sort(SortState {
            column: Some(crate::table::SortColumn::Size),
            direction: SortDirection::Desc,
        });
        proj.select_click(NodeId::Link(LinkId(10)), crate::table::SelectMode::Replace);
        let persisted = persist_downloads_state(&proj, &columns);
        let mut config_state = state.clone();
        config_state.config.insert(
            format!("{GUI_NAMESPACE}.{DOWNLOADS_TABLE_STATE_KEY}"),
            persisted.to_value(),
        );
        let loaded = load_downloads_table_state(&config_state);
        assert_eq!(loaded, persisted);
        assert_eq!(loaded.sort.direction, SortDirection::Desc);
        // Missing or invalid config falls back to defaults.
        assert_eq!(
            load_downloads_table_state(&crate::state::AppState::empty()),
            PersistedTableState::default_for(DOWNLOAD_COLUMNS)
        );
        let mut broken = crate::state::AppState::empty();
        broken.config.insert(
            format!("{GUI_NAMESPACE}.{DOWNLOADS_TABLE_STATE_KEY}"),
            serde_json::json!("nope"),
        );
        assert_eq!(
            load_downloads_table_state(&broken),
            PersistedTableState::default_for(DOWNLOAD_COLUMNS)
        );
        assert_eq!(DOWNLOADS_TABLE_ID, "downloadstable3");
    }

    #[test]
    fn progress_cell_known_indeterminate_and_unknown() {
        let state = fixture_state();
        let proj = downloads_projection(&state);
        let known = progress_cell(&proj, NodeId::Link(LinkId(10)));
        assert_eq!(known.fraction, Some(0.4));
        assert!(!known.indeterminate);
        assert_eq!(known.label, "40%");
        assert!(!known.unknown);
        let finished = progress_cell(&proj, NodeId::Link(LinkId(12)));
        assert_eq!(finished.fraction, Some(1.0));
        assert_eq!(finished.label, "100%");
        let pkg = progress_cell(&proj, NodeId::Package(PackageId(1)));
        assert!(!pkg.unknown);
        assert_eq!(pkg.label, "11%");

        // Unknown size while running -> indeterminate.
        let mut unknown = fixture_state();
        for id in [10, 11, 12] {
            unknown.links.get_mut(&LinkId(id)).unwrap().size = None;
        }
        let mut proj = downloads_projection(&unknown);
        proj.apply_row_delta(
            LinkId(10),
            crate::table::RowPatch {
                running: Some(true),
                speed_bps: Some(100),
                ..crate::table::RowPatch::default()
            },
        );
        let cell = progress_cell(&proj, NodeId::Link(LinkId(10)));
        assert_eq!(cell.fraction, None);
        assert!(cell.indeterminate);
        assert_eq!(cell.label, "?");
        assert!(cell.unknown);
        // Unknown size and idle -> unknown but not indeterminate.
        let idle = progress_cell(&proj, NodeId::Link(LinkId(11)));
        assert_eq!(idle.fraction, None);
        assert!(!idle.indeterminate);
        assert!(idle.unknown);
        // Unknown package size with a running child -> indeterminate aggregate.
        let pkg = progress_cell(&proj, NodeId::Package(PackageId(1)));
        assert_eq!(pkg.fraction, None);
        assert!(pkg.indeterminate);
        assert!(pkg.unknown);
    }

    #[test]
    fn status_icons_cover_link_and_package_states() {
        let state = fixture_state();
        let proj = downloads_projection(&state);
        assert_eq!(
            link_status_icon(&proj, LinkId(10)).kind,
            StatusIconKind::Running
        );
        assert_eq!(
            package_status_icon(&proj, PackageId(2)).kind,
            StatusIconKind::Running
        );
        let captcha = link_status_icon(&proj, LinkId(11));
        assert_eq!(captcha.kind, StatusIconKind::Captcha);
        assert_eq!(captcha.icon_key, "status_captcha");
        assert_eq!(captcha.tooltip_key, "status.captcha");
        assert_eq!(captcha.status_key, "status.captcha");
        assert_eq!(
            link_status_icon(&proj, LinkId(12)).kind,
            StatusIconKind::Finished
        );
        assert_eq!(
            package_status_icon(&proj, PackageId(1)).kind,
            StatusIconKind::Captcha
        );

        let mut skipped_state = fixture_state();
        skipped_state
            .links
            .get_mut(&LinkId(10))
            .unwrap()
            .skip_reason = Some(SkipReason::Manual);
        let skipped_proj = downloads_projection(&skipped_state);
        let skipped = link_status_icon(&skipped_proj, LinkId(10));
        assert_eq!(skipped.kind, StatusIconKind::Skipped);
        assert_eq!(skipped.tooltip_key, "status.skip.manual");
        assert_eq!(skipped.status_key, "status.skipped");

        let mut failed_state = fixture_state();
        failed_state.links.get_mut(&LinkId(10)).unwrap().final_state =
            Some(FinalLinkState::FailedChecksum(rd_core::HashKind::Md5));
        failed_state.links.get_mut(&LinkId(11)).unwrap().status = LinkStatus::empty();
        let failed_proj = downloads_projection(&failed_state);
        assert_eq!(
            link_status_icon(&failed_proj, LinkId(10)).kind,
            StatusIconKind::FailedChecksum
        );
        assert_eq!(
            package_status_icon(&failed_proj, PackageId(1)).kind,
            StatusIconKind::Failed
        );
        // Missing rows produce a placeholder status instead of panicking.
        assert_eq!(
            link_status_icon(&failed_proj, LinkId(999)).kind,
            StatusIconKind::Unknown
        );
        assert_eq!(
            package_status_icon(&failed_proj, PackageId(999)).kind,
            StatusIconKind::Unknown
        );
    }

    #[test]
    fn row_visuals_and_drop_target_rules() {
        let state = fixture_state();
        let mut proj = downloads_projection(&state);
        let pkg = NodeId::Package(PackageId(1));
        let visual = row_visual(&proj, pkg, 0, None);
        assert!(visual.is_package && visual.bold && visual.highlighted);
        assert!(visual.expandable);
        assert_eq!(visual.expanded, Some(true));
        assert_eq!(visual.background_token, ROW_BG_HIGHLIGHT);
        assert!(!visual.selected && !visual.drop_target);
        let link_visual = row_visual(&proj, NodeId::Link(LinkId(10)), 1, None);
        assert!(!link_visual.is_package && link_visual.indented);
        assert!(link_visual.alternate);
        assert_eq!(link_visual.background_token, ROW_BG_ALTERNATE);
        let second = row_visual(&proj, NodeId::Link(LinkId(11)), 2, None);
        assert!(!second.alternate);
        assert_eq!(second.background_token, ROW_BG_SURFACE);
        proj.select_click(NodeId::Link(LinkId(10)), crate::table::SelectMode::Replace);
        assert!(row_visual(&proj, NodeId::Link(LinkId(10)), 1, None).selected);

        // Link dropped on a package row moves into the package.
        let dragged = [NodeId::Link(LinkId(10))];
        let target = drop_target(&proj, &dragged, pkg).unwrap();
        assert_eq!(target.mode, DropMode::OnRow);
        assert_eq!(target.node, pkg);
        // Link dropped on a link row reorders.
        let link_target = drop_target(&proj, &dragged, NodeId::Link(LinkId(12))).unwrap();
        assert_eq!(link_target.mode, DropMode::Insert);
        let highlighted = row_visual(&proj, link_target.node, 3, Some(link_target));
        assert!(highlighted.drop_target);
        assert_eq!(highlighted.background_token, ROW_BG_DROP);
        // Packages can reorder on package rows but not drop on link rows.
        let pkg_drag = [NodeId::Package(PackageId(1))];
        let reorder = drop_target(&proj, &pkg_drag, NodeId::Package(PackageId(2))).unwrap();
        assert_eq!(reorder.mode, DropMode::Insert);
        assert!(drop_target(&proj, &pkg_drag, NodeId::Link(LinkId(10))).is_none());
        assert!(drop_target(&proj, &[], pkg).is_none());
        assert!(drop_target(&proj, &[pkg], pkg).is_none());
        assert!(drop_target(&proj, &dragged, NodeId::Link(LinkId(999))).is_none());
    }

    #[test]
    fn rename_validation_rules() {
        assert_eq!(
            validate_rename("   ", RenameTarget::Link),
            Err(RenameError::Empty)
        );
        assert_eq!(
            validate_rename("", RenameTarget::Package),
            Err(RenameError::Empty)
        );
        for bad in ["a/b", "a\\b", "/abs", "x\0y"] {
            assert_eq!(
                validate_rename(bad, RenameTarget::Link),
                Err(RenameError::PathSeparator),
                "{bad}"
            );
        }
        assert_eq!(
            validate_rename("  movie.mkv  ", RenameTarget::Link),
            Ok("movie.mkv".to_owned())
        );
        assert_eq!(
            validate_rename("Pack / Name", RenameTarget::Package),
            Ok("Pack / Name".to_owned())
        );
        assert_eq!(RenameError::Empty.message_key(), "rename.error.empty");
        assert_eq!(
            RenameError::PathSeparator.message_key(),
            "rename.error.path_separator"
        );
    }

    #[test]
    fn context_menu_groups_and_disabled_reasons() {
        let mut state = fixture_state();
        let mut proj = downloads_projection(&state);
        let ctx = MenuContext::default();
        let sections = downloads_context_menu(&proj, &state, &ctx);
        assert_eq!(
            sections.iter().map(|s| s.group).collect::<Vec<_>>(),
            DownloadsMenuGroup::ALL.to_vec()
        );
        assert!(sections
            .iter()
            .all(|s| !s.entries.is_empty() && s.group.label_key().starts_with("menu.group.")));

        // Empty selection: actions stay present and disabled with reasons.
        let add = find_entry(&sections, DownloadsMenuAction::AddLinks).unwrap();
        assert!(add.state.enabled);
        let rename = find_entry(&sections, DownloadsMenuAction::Rename).unwrap();
        assert!(!rename.state.enabled);
        assert_eq!(rename.state.reason_key, Some("disabled.nothing_selected"));
        assert_eq!(rename.accelerator, Some("F2"));
        let delete = find_entry(&sections, DownloadsMenuAction::DeleteSelected).unwrap();
        assert!(!delete.state.enabled);
        assert_eq!(delete.children.len(), DeleteFilter::ALL.len());
        assert_eq!(delete.accelerator, Some("Del"));
        let plugin_section = sections
            .iter()
            .find(|s| s.group == DownloadsMenuGroup::PluginLinks)
            .unwrap();
        assert!(!plugin_section.entries[0].state.enabled);
        assert_eq!(
            plugin_section.entries[0].state.reason_key,
            Some("disabled.no_plugin_links")
        );
        let collapse = find_entry(&sections, DownloadsMenuAction::Collapse).unwrap();
        assert_eq!(
            collapse.state.reason_key,
            Some("disabled.no_package_selected")
        );

        // Select one link: rename, delete filters and checkbox states reflect selection.
        proj.select_click(NodeId::Link(LinkId(10)), crate::table::SelectMode::Replace);
        let sections = downloads_context_menu(&proj, &state, &ctx);
        let rename = find_entry(&sections, DownloadsMenuAction::Rename).unwrap();
        assert!(rename.state.enabled);
        assert!(
            find_entry(&sections, DownloadsMenuAction::OpenFile)
                .unwrap()
                .state
                .enabled
        );
        let package_name = find_entry(&sections, DownloadsMenuAction::PackageName).unwrap();
        assert_eq!(
            package_name.state.reason_key,
            Some("disabled.no_package_selected")
        );
        let enabled = find_entry(&sections, DownloadsMenuAction::ToggleEnabled).unwrap();
        assert_eq!(enabled.checked, Some(true));
        let priority = find_entry(
            &sections,
            DownloadsMenuAction::SetPriority(Priority::Normal),
        )
        .unwrap();
        assert_eq!(priority.checked, Some(true));
        let chunks = find_entry(&sections, DownloadsMenuAction::SetChunks(0)).unwrap();
        assert_eq!(chunks.checked, Some(true));
        let delete = find_entry(&sections, DownloadsMenuAction::DeleteSelected).unwrap();
        assert!(delete.state.enabled);
        let finished_delete = find_entry(
            &sections,
            DownloadsMenuAction::DeleteFiltered {
                filter: DeleteFilter::Finished,
                recycle: false,
            },
        )
        .unwrap();
        assert!(!finished_delete.state.enabled);
        let disabled_delete = find_entry(
            &sections,
            DownloadsMenuAction::DeleteFiltered {
                filter: DeleteFilter::Disabled,
                recycle: false,
            },
        )
        .unwrap();
        assert_eq!(
            disabled_delete.state.reason_key,
            Some("disabled.no_matching_links")
        );
        // Link 12 is finished, but not selected -> no finished filter match.
        proj.select_click(NodeId::Link(LinkId(12)), crate::table::SelectMode::Toggle);
        let sections = downloads_context_menu(&proj, &state, &ctx);
        let rename = find_entry(&sections, DownloadsMenuAction::Rename).unwrap();
        assert_eq!(rename.state.reason_key, Some("disabled.select_one"));
        let finished_delete = find_entry(
            &sections,
            DownloadsMenuAction::DeleteFiltered {
                filter: DeleteFilter::Finished,
                recycle: false,
            },
        )
        .unwrap();
        assert!(finished_delete.state.enabled);
        let recycle = find_entry(&sections, DownloadsMenuAction::DeleteRecycle).unwrap();
        assert!(recycle.state.enabled);
        state.trash_available = false;
        let sections = downloads_context_menu(&proj, &state, &ctx);
        let recycle = find_entry(&sections, DownloadsMenuAction::DeleteRecycle).unwrap();
        assert_eq!(recycle.state.reason_key, Some("disabled.trash_unavailable"));

        // Package selection enables package actions and collapse/expand reasons.
        state.trash_available = true;
        proj.clear_selection();
        proj.select_click(pkg_node(), crate::table::SelectMode::Replace);
        let sections = downloads_context_menu(&proj, &state, &ctx);
        assert!(
            find_entry(&sections, DownloadsMenuAction::PackageName)
                .unwrap()
                .state
                .enabled
        );
        assert!(
            find_entry(&sections, DownloadsMenuAction::Collapse)
                .unwrap()
                .state
                .enabled
        );
        let expand = find_entry(&sections, DownloadsMenuAction::Expand).unwrap();
        assert_eq!(
            expand.state.reason_key,
            Some("disabled.all_packages_expanded")
        );
        proj.set_expanded(PackageId(1), false);
        let sections = downloads_context_menu(&proj, &state, &ctx);
        let collapse = find_entry(&sections, DownloadsMenuAction::Collapse).unwrap();
        assert_eq!(
            collapse.state.reason_key,
            Some("disabled.all_packages_collapsed")
        );
        assert!(
            find_entry(&sections, DownloadsMenuAction::Expand)
                .unwrap()
                .state
                .enabled
        );

        // Skip/unskip and stop mark labels follow selected link flags.
        let mut skipped = fixture_state();
        skipped.links.get_mut(&LinkId(10)).unwrap().skip_reason = Some(SkipReason::Manual);
        skipped
            .links
            .get_mut(&LinkId(10))
            .unwrap()
            .properties
            .insert("stopmark".into(), serde_json::json!(true));
        let mut proj = downloads_projection(&skipped);
        proj.select_click(NodeId::Link(LinkId(10)), crate::table::SelectMode::Replace);
        let sections = downloads_context_menu(&proj, &skipped, &ctx);
        let skip = find_entry(&sections, DownloadsMenuAction::Skip).unwrap();
        assert_eq!(skip.state.reason_key, Some("disabled.already_skipped"));
        assert!(
            find_entry(&sections, DownloadsMenuAction::Unskip(SkipVariant::Manual))
                .unwrap()
                .state
                .enabled
        );
        assert!(
            !find_entry(&sections, DownloadsMenuAction::Unskip(SkipVariant::Captcha))
                .unwrap()
                .state
                .enabled
        );
        let clear = find_entry(&sections, DownloadsMenuAction::ClearStopMark).unwrap();
        assert_eq!(clear.label_key, "action.clear_stop_mark");
        assert_eq!(clear.state.reason_key, None);
        assert!(find_entry(&sections, DownloadsMenuAction::SetStopMark).is_none());
        assert_eq!(ctx.platform, Platform::WindowsLinux);

        // Plugin links populate a submenu; macOS uses Cmd+Backspace for delete.
        let plugin_ctx = MenuContext {
            platform: Platform::MacOs,
            plugin_links: vec![PluginLinkItem {
                label_key: "action.plugin_links",
                icon_key: Some("links"),
            }],
        };
        let sections = downloads_context_menu(&proj, &skipped, &plugin_ctx);
        let plugin_section = sections
            .iter()
            .find(|s| s.group == DownloadsMenuGroup::PluginLinks)
            .unwrap();
        assert!(plugin_section.entries[0].state.enabled);
        assert_eq!(
            plugin_section.entries[0].children[0].action,
            Some(DownloadsMenuAction::PluginLink(0))
        );
        let delete = find_entry(&sections, DownloadsMenuAction::DeleteSelected).unwrap();
        assert_eq!(delete.accelerator, Some("Meta+Backspace"));
        assert!(plugin_ctx
            .plugin_links
            .iter()
            .all(|item| item.label_key.starts_with("action.")));
    }

    fn pkg_node() -> NodeId {
        NodeId::Package(PackageId(1))
    }
}
