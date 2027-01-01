//! Downloads view-models: columns, persistence state, toolbar/bottom bar
//! availability, status bar aggregation and cell formatting.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use rd_core::units::{format_bytes, format_duration, format_eta, format_speed, percent_loaded};
use rd_core::{Availability, FinalLinkState, LinkStatus, Priority};
use rd_i18n::I18n;
use serde::{Deserialize, Serialize};

use crate::state::{AppState, AutoConfirmStatus, EngineState, STATUS_BAR_HEIGHT};
use crate::table::StatusPreset;
use crate::table::{NodeId, QuickFilter, SelectionSnapshot, SortState, TableProjection};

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

use crate::table::Column;

/// All Downloads table columns with legacy sortability and live flags (doc 16 §3.1).
pub const DOWNLOAD_COLUMNS: &[ColumnDef] = &[
    col(Column::File, true, false, true, 220.0, 100.0, 600.0),
    col(Column::Part, true, false, false, 50.0, 40.0, 90.0),
    col(Column::Size, true, true, true, 90.0, 60.0, 160.0),
    col(Column::Hoster, true, false, true, 110.0, 60.0, 240.0),
    col(Column::Url, true, false, false, 180.0, 80.0, 600.0),
    col(Column::Connection, true, true, false, 90.0, 70.0, 200.0),
    col(
        Column::CandidateGateway,
        true,
        true,
        false,
        110.0,
        70.0,
        240.0,
    ),
    col(
        Column::CandidateAccount,
        true,
        true,
        false,
        130.0,
        70.0,
        240.0,
    ),
    col(Column::Task, true, true, false, 120.0, 70.0, 300.0),
    col(Column::Remaining, true, true, false, 90.0, 60.0, 160.0),
    col(
        Column::EnabledDisabled,
        true,
        false,
        false,
        70.0,
        56.0,
        90.0,
    ),
    col(Column::AddedDate, true, false, true, 140.0, 120.0, 180.0),
    col(
        Column::ModifiedDate,
        true,
        false,
        false,
        140.0,
        120.0,
        180.0,
    ),
    col(
        Column::FinishedDate,
        true,
        false,
        false,
        140.0,
        120.0,
        180.0,
    ),
    col(Column::Duration, true, true, false, 90.0, 70.0, 160.0),
    col(Column::Speed, true, true, true, 90.0, 70.0, 160.0),
    col(Column::Eta, true, true, true, 80.0, 60.0, 140.0),
    col(Column::Loaded, true, true, true, 90.0, 70.0, 160.0),
    col(Column::Progress, true, true, true, 120.0, 80.0, 220.0),
    col(Column::Priority, true, false, true, 80.0, 64.0, 120.0),
    col(Column::Availability, true, false, true, 90.0, 70.0, 140.0),
    col(
        Column::DownloadFolder,
        true,
        false,
        false,
        180.0,
        90.0,
        500.0,
    ),
    col(Column::ExtractTo, true, false, false, 160.0, 90.0, 500.0),
    col(Column::Comment, true, false, false, 140.0, 80.0, 400.0),
    col(Column::LinkId, true, false, false, 90.0, 60.0, 160.0),
    col(
        Column::DownloadPassword,
        true,
        false,
        false,
        120.0,
        80.0,
        240.0,
    ),
    col(Column::Checksum, true, false, false, 140.0, 80.0, 320.0),
    col(Column::FileType, true, false, false, 80.0, 60.0, 140.0),
    col(Column::HasCaptcha, true, false, false, 70.0, 56.0, 90.0),
    col(
        Column::CaptchaAttempts,
        true,
        true,
        false,
        80.0,
        64.0,
        140.0,
    ),
    col(Column::CaptchaType, true, false, false, 100.0, 70.0, 200.0),
    col(
        Column::ExpectedCaptchaType,
        true,
        false,
        false,
        120.0,
        80.0,
        220.0,
    ),
    col(Column::FileSize, true, true, false, 90.0, 60.0, 160.0),
    col(Column::FileCount, true, false, false, 70.0, 56.0, 120.0),
    col(
        Column::EnabledFileCount,
        true,
        false,
        false,
        80.0,
        60.0,
        140.0,
    ),
    col(Column::StopSign, true, true, false, 56.0, 48.0, 80.0),
    col(Column::Index, true, false, false, 60.0, 48.0, 90.0),
];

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
        let auto_reconnect = config_bool(state, "reconnect", "auto_reconnect", false);
        Self {
            running_count: running,
            start,
            pause,
            stop,
            stop_mark,
            speed_limiter: ToggleState {
                active: state.status.speed_limiter_active,
                enabled: true,
            },
            clipboard_monitor: ToggleState {
                active: state.status.clipboard_monitor,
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
                active: state.status.silent_mode,
                enabled: true,
            },
            global_premium: ToggleState {
                active: state.status.global_premium,
                enabled: true,
            },
            always_on_top: ToggleState {
                active: state.status.always_on_top,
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
        Column::Progress => match agg.progress {
            Some(ratio) => format!("{:.0}%", ratio * 100.0),
            None => "?".to_owned(),
        },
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
        Column::Progress => match percent_loaded(loaded, size.unwrap_or(-1)) {
            Some(pct) => format!("{pct:.0}%"),
            None => {
                let finished = proj
                    .effective_final_state(link_id)
                    .is_some_and(FinalLinkState::is_finished)
                    || proj
                        .effective_status(link_id)
                        .contains(LinkStatus::FINISHED);
                if finished {
                    "100%".to_owned()
                } else {
                    "?".to_owned()
                }
            }
        },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use crate::state::AutoConfirmStatus;
    use crate::table::TableSnapshot;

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
                Column::AddedDate,
                Column::Speed,
                Column::Eta,
                Column::Loaded,
                Column::Progress,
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
}
