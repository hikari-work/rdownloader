//! Linkgrabber view-models: columns, quick filter sidebar counts, bottom bar
//! availability, auto-confirm/auto-start toggles, context menu and empty/crawling
//! states.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rd_core::units::format_duration;
use rd_core::{Availability, Priority};
use rd_i18n::I18n;
use serde::{Deserialize, Serialize};

use crate::bridge::{CleanupMode, UiCommand};
use crate::state::{AppState, Tab};
use crate::table::{
    Column, NodeId, QuickFilter, SelectMode, Selection, TableProjection, TableSnapshot,
};
use crate::views::downloads::{
    ActionState, ColumnDef, ColumnState, PersistedTableState, ToggleState,
};

/// Minimum width of the right quick-filter sidebar in logical pixels (doc 16 §4).
pub const SIDEBAR_MIN_WIDTH: f32 = 250.0;
/// Config key persisting the sidebar visibility (`cfg/gui.json`).
pub const CONFIG_SIDEBAR_VISIBLE: &str = "gui.linkgrabber_sidebar_visible";

/// True when the quick-filter sidebar is expanded.
pub fn sidebar_visible(state: &AppState) -> bool {
    state
        .config_value("gui", "linkgrabber_sidebar_visible")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// All Linkgrabber columns (doc 16 §4).
pub const LINKGRABBER_COLUMNS: &[ColumnDef] = &[
    def(Column::File, true, false, true, 220.0, 100.0, 600.0),
    def(Column::Variant, true, false, true, 90.0, 60.0, 200.0),
    def(Column::Part, true, false, false, 50.0, 40.0, 90.0),
    def(Column::Url, true, false, true, 200.0, 80.0, 600.0),
    def(
        Column::DownloadFolder,
        true,
        false,
        true,
        160.0,
        80.0,
        500.0,
    ),
    def(Column::ExtractTo, true, false, false, 140.0, 80.0, 500.0),
    def(
        Column::DownloadPassword,
        true,
        false,
        false,
        120.0,
        80.0,
        240.0,
    ),
    def(Column::EnabledDisabled, true, false, true, 70.0, 56.0, 90.0),
    def(Column::Size, true, false, true, 90.0, 60.0, 160.0),
    def(Column::Hoster, true, false, true, 110.0, 60.0, 240.0),
    def(Column::Availability, true, false, true, 90.0, 70.0, 140.0),
    def(Column::Priority, true, false, false, 80.0, 64.0, 120.0),
    def(Column::Comment, true, false, false, 140.0, 80.0, 400.0),
    def(Column::LinkId, true, false, false, 90.0, 60.0, 160.0),
    def(Column::AddedDate, true, false, false, 140.0, 120.0, 180.0),
    def(
        Column::ModifiedDate,
        true,
        false,
        false,
        140.0,
        120.0,
        180.0,
    ),
    def(Column::Checksum, true, false, false, 140.0, 80.0, 320.0),
    def(Column::FileType, true, false, false, 80.0, 60.0, 140.0),
    def(Column::HasCaptcha, true, false, false, 70.0, 56.0, 90.0),
    def(
        Column::ExpectedCaptchaType,
        true,
        false,
        false,
        120.0,
        80.0,
        220.0,
    ),
    def(Column::FileSize, true, false, false, 90.0, 60.0, 160.0),
    def(Column::FileCount, true, false, false, 70.0, 56.0, 120.0),
    def(
        Column::EnabledFileCount,
        true,
        false,
        false,
        80.0,
        60.0,
        140.0,
    ),
    def(Column::Index, true, false, false, 60.0, 48.0, 90.0),
];

const fn def(
    column: Column,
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

/// Default Linkgrabber column state.
pub fn default_column_state() -> ColumnState {
    ColumnState::default_for(LINKGRABBER_COLUMNS)
}

/// Default persisted Linkgrabber table state.
pub fn default_persisted_state() -> PersistedTableState {
    PersistedTableState::default_for(LINKGRABBER_COLUMNS)
}

/// One sidebar quick-filter row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFilterItem {
    /// Filter value: extension, hoster or exception rule name.
    pub name: String,
    /// Number of crawled links matching this value.
    pub count: usize,
    /// Checkbox state; enabled rows sort before disabled rows.
    pub enabled: bool,
}

/// Quick filter sidebar groups with live counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFilterCounts {
    /// File type / extension filters.
    pub extensions: Vec<QuickFilterItem>,
    /// Hoster filters.
    pub hosters: Vec<QuickFilterItem>,
    /// Exception rule filters.
    pub exceptions: Vec<QuickFilterItem>,
}

impl QuickFilterCounts {
    /// True when all three groups are empty.
    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty() && self.hosters.is_empty() && self.exceptions.is_empty()
    }
}

/// Sorts quick-filter rows enabled-first, then case-insensitively by name.
pub fn sort_quick_items(mut items: Vec<QuickFilterItem>) -> Vec<QuickFilterItem> {
    items.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
}

/// Derives quick filter counts and enabled state from the crawled links.
pub fn derive_quick_filters(state: &AppState, active: &QuickFilter) -> QuickFilterCounts {
    let mut extensions: BTreeMap<String, usize> = BTreeMap::new();
    let mut hosters: BTreeMap<String, usize> = BTreeMap::new();
    let mut exceptions: BTreeMap<String, usize> = BTreeMap::new();
    for link in state.linkgrabber.links.values() {
        let ext = link
            .name
            .rsplit_once('.')
            .map(|(stem, ext)| {
                if stem.is_empty() {
                    String::new()
                } else {
                    ext.to_ascii_lowercase()
                }
            })
            .unwrap_or_default();
        if !ext.is_empty() {
            *extensions.entry(ext).or_default() += 1;
        }
        let hoster = link.hoster.to_ascii_lowercase();
        if !hoster.is_empty() {
            *hosters.entry(hoster).or_default() += 1;
        }
        if let Some(name) = link.properties.get("exception").and_then(|v| v.as_str()) {
            *exceptions.entry(name.to_owned()).or_default() += 1;
        }
    }
    let to_items =
        |map: BTreeMap<String, usize>, active_value: Option<&str>| -> Vec<QuickFilterItem> {
            sort_quick_items(
                map.into_iter()
                    .map(|(name, count)| QuickFilterItem {
                        enabled: active_value.is_some_and(|v| v.eq_ignore_ascii_case(&name)),
                        name,
                        count,
                    })
                    .collect(),
            )
        };
    QuickFilterCounts {
        extensions: to_items(extensions, active.extension.as_deref()),
        hosters: to_items(hosters, active.hoster.as_deref()),
        exceptions: to_items(exceptions, active.exception.as_deref()),
    }
}

/// Quick filter toggle action requested by a sidebar row.
pub fn toggle_quick_filter_value(
    active: &QuickFilter,
    group: QuickFilterGroup,
    name: &str,
) -> QuickFilter {
    let mut next = active.clone();
    let target = match group {
        QuickFilterGroup::Extensions => &mut next.extension,
        QuickFilterGroup::Hosters => &mut next.hoster,
        QuickFilterGroup::Exceptions => &mut next.exception,
    };
    if target
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case(name))
    {
        *target = None;
    } else {
        *target = Some(name.to_owned());
    }
    next
}

/// Sidebar quick filter group.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum QuickFilterGroup {
    /// Extensions / file types.
    Extensions,
    /// Hosters.
    Hosters,
    /// Exception rules.
    Exceptions,
}

impl QuickFilterGroup {
    /// `rd-i18n` key for the group title.
    pub fn title_key(self) -> &'static str {
        match self {
            Self::Extensions => "linkgrabber.sidebar.extensions",
            Self::Hosters => "linkgrabber.sidebar.hosters",
            Self::Exceptions => "linkgrabber.sidebar.exceptions",
        }
    }
}

/// Minimum debounce for quick-filter recount after link changes (doc 16 §4).
pub const QUICK_FILTER_DEBOUNCE_MIN_MS: i64 = 1000;
/// Maximum debounce for quick-filter recount (doc 16 §4).
pub const QUICK_FILTER_DEBOUNCE_MAX_MS: i64 = 3000;
/// Default quick-filter recount debounce.
pub const QUICK_FILTER_DEBOUNCE_MS: i64 = 1500;

/// Debounced quick-filter counts cache (doc 16 §4: recount after 1-3 s).
#[derive(Clone, Debug)]
pub struct QuickFilterCache {
    counts: QuickFilterCounts,
    interval_ms: i64,
    pending_since: Option<i64>,
}

impl QuickFilterCache {
    /// Empty cache with the default debounce.
    pub fn new() -> Self {
        Self::with_interval(QUICK_FILTER_DEBOUNCE_MS)
    }

    /// Empty cache with `interval_ms` clamped to 1-3 s.
    pub fn with_interval(interval_ms: i64) -> Self {
        Self {
            counts: QuickFilterCounts::default(),
            interval_ms: interval_ms
                .clamp(QUICK_FILTER_DEBOUNCE_MIN_MS, QUICK_FILTER_DEBOUNCE_MAX_MS),
            pending_since: None,
        }
    }

    /// Current cached counts.
    pub fn counts(&self) -> &QuickFilterCounts {
        &self.counts
    }

    /// Effective debounce interval in milliseconds.
    pub fn interval_ms(&self) -> i64 {
        self.interval_ms
    }

    /// Marks counts stale; repeated calls extend the debounce window.
    pub fn invalidate(&mut self, now_ms: i64) {
        self.pending_since = Some(now_ms);
    }

    /// True while a recount is scheduled.
    pub fn is_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    /// Timestamp at which the pending recount becomes due.
    pub fn due_ms(&self) -> Option<i64> {
        self.pending_since
            .map(|since| since.saturating_add(self.interval_ms))
    }

    /// Recomputes immediately and clears any pending recount.
    pub fn refresh(&mut self, state: &AppState, active: &QuickFilter) {
        self.counts = derive_quick_filters(state, active);
        self.pending_since = None;
    }

    /// Recomputes when the debounce elapsed; returns true when it ran.
    pub fn poll(&mut self, state: &AppState, active: &QuickFilter, now_ms: i64) -> bool {
        let Some(since) = self.pending_since else {
            return false;
        };
        if now_ms.saturating_sub(since) < self.interval_ms {
            return false;
        }
        self.refresh(state, active);
        true
    }
}

impl Default for QuickFilterCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Active filter value for `group`, when set.
pub fn active_filter_value(active: &QuickFilter, group: QuickFilterGroup) -> Option<&str> {
    match group {
        QuickFilterGroup::Extensions => active.extension.as_deref(),
        QuickFilterGroup::Hosters => active.hoster.as_deref(),
        QuickFilterGroup::Exceptions => active.exception.as_deref(),
    }
}

/// True when `name` is the active filter in `group`.
pub fn is_quick_filter_active(active: &QuickFilter, group: QuickFilterGroup, name: &str) -> bool {
    active_filter_value(active, group).is_some_and(|v| v.eq_ignore_ascii_case(name))
}

/// Space on the highlighted sidebar row toggles its checkbox (doc 16 §4).
///
/// Returns `None` when no row is highlighted.
pub fn toggle_highlighted_quick_filter(
    active: &QuickFilter,
    group: QuickFilterGroup,
    items: &[QuickFilterItem],
    highlighted: Option<usize>,
) -> Option<QuickFilter> {
    highlighted
        .and_then(|ix| items.get(ix))
        .map(|item| toggle_quick_filter_value(active, group, &item.name))
}

/// Config key enabling selection of links matching an active quick filter.
pub const CONFIG_QUICK_VIEW_SELECTION_ENABLED: &str = "linkgrabber.quick_filter_selection_enabled";

/// True when `QUICK_VIEW_SELECTION_ENABLED` is set (default on).
pub fn quick_view_selection_enabled(state: &AppState) -> bool {
    state
        .config_value("linkgrabber", "quick_filter_selection_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// Link rows matching the projection's active quick filter, in row order.
pub fn quick_view_matches(proj: &TableProjection) -> Vec<NodeId> {
    if proj.quick_filter().is_empty() {
        return Vec::new();
    }
    proj.visible()
        .iter()
        .copied()
        .filter(|node| matches!(node, NodeId::Link(_)))
        .collect()
}

/// Auto-selects links matching the active quick filter when enabled.
///
/// Returns true when a selection was applied.
pub fn apply_quick_view_selection(proj: &mut TableProjection, state: &AppState) -> bool {
    if !quick_view_selection_enabled(state) {
        return false;
    }
    let matches = quick_view_matches(proj);
    let Some((&first, rest)) = matches.split_first() else {
        return false;
    };
    proj.select_click(first, SelectMode::Replace);
    for &node in rest {
        proj.select_click(node, SelectMode::Toggle);
    }
    true
}

/// Linkgrabber bottom action bar entries (doc 16 §4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LinkGrabberBottomAction {
    /// Add Links.
    AddLinks,
    /// Add Container.
    AddContainer,
    /// Paste Links.
    PasteLinks,
    /// Confirm selected links.
    ConfirmSelection,
    /// Continue with all.
    ConfirmAll,
    /// Auto-confirm toggle.
    AutoConfirm,
    /// Auto-start toggle.
    AutoStart,
    /// Stop an active auto-confirm countdown.
    StopAutoConfirm,
    /// Link filter toggle.
    LinkFilter,
    /// Clear list.
    ClearList,
    /// Add-at-top toggle.
    AddAtTop,
    /// Quick Settings.
    QuickSettings,
    /// Search.
    Search,
    /// Overview toggle.
    Overview,
    /// Properties toggle.
    Properties,
    /// Sidebar toggle.
    Sidebar,
}

impl LinkGrabberBottomAction {
    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::AddLinks => "action.add_links",
            Self::AddContainer => "action.add_container",
            Self::PasteLinks => "action.paste_links",
            Self::ConfirmSelection => "action.confirm_selection",
            Self::ConfirmAll => "action.continue_with_all",
            Self::AutoConfirm => "action.auto_confirm",
            Self::AutoStart => "action.auto_start",
            Self::StopAutoConfirm => "action.stop_auto_confirm",
            Self::LinkFilter => "action.link_filter",
            Self::ClearList => "action.clear_list",
            Self::AddAtTop => "action.add_at_top",
            Self::QuickSettings => "action.quick_settings",
            Self::Search => "action.search",
            Self::Overview => "action.overview",
            Self::Properties => "action.properties",
            Self::Sidebar => "action.sidebar",
        }
    }

    /// Grouping side for the left/right split bottom bar.
    pub fn group(self) -> BottomBarGroup {
        match self {
            Self::AddLinks
            | Self::AddContainer
            | Self::PasteLinks
            | Self::ClearList
            | Self::Search => BottomBarGroup::Left,
            Self::ConfirmSelection
            | Self::ConfirmAll
            | Self::AutoConfirm
            | Self::AutoStart
            | Self::StopAutoConfirm
            | Self::LinkFilter
            | Self::AddAtTop
            | Self::QuickSettings
            | Self::Overview
            | Self::Properties
            | Self::Sidebar => BottomBarGroup::Right,
        }
    }
}

/// Left/right split of the Linkgrabber bottom bar.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BottomBarGroup {
    /// Left group.
    Left,
    /// Right group.
    Right,
}

/// Rendered bottom bar item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkGrabberBottomItem {
    /// Action id.
    pub action: LinkGrabberBottomAction,
    /// Label key.
    pub label_key: &'static str,
    /// Enabled state and disabled reason.
    pub state: ActionState,
    /// Toggle active state when the item is a toggle.
    pub active: Option<bool>,
}

/// Config keys for Linkgrabber toggles (doc 16 §4).
pub const CONFIG_AUTO_CONFIRM_ENABLED: &str = "linkgrabber.auto_confirm_enabled";
/// Auto-start toggle key.
pub const CONFIG_AUTO_START_ENABLED: &str = "linkgrabber.auto_start_enabled";
/// Link filter toggle key.
pub const CONFIG_LINK_FILTER_ENABLED: &str = "linkfilter.LinkFilterEnabled";
/// Add-at-top toggle key.
pub const CONFIG_ADD_AT_TOP: &str = "linkgrabber.add_at_top";

/// Derived Linkgrabber bottom bar state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkGrabberActions {
    /// Auto-confirm toggle.
    pub auto_confirm: ToggleState,
    /// Auto-start toggle.
    pub auto_start: ToggleState,
    /// Link filter toggle.
    pub link_filter: ToggleState,
    /// Add-at-top toggle.
    pub add_at_top: ToggleState,
    /// Confirm selected links.
    pub confirm_selection: ActionState,
    /// Confirm all links.
    pub confirm_all: ActionState,
    /// Clear list.
    pub clear_list: ActionState,
    /// Auto-confirm toggle is on or a countdown is running.
    pub auto_confirm_active: bool,
    /// Linkgrabber has crawled links.
    pub has_links: bool,
}

impl LinkGrabberActions {
    /// Derives availability from the host snapshot and selection.
    pub fn derive(state: &AppState, selection: &Selection) -> Self {
        let has_links = !state.linkgrabber.is_empty();
        let has_selection = !selection.is_empty();
        let bool_config = |key: &str| {
            state
                .config_value("linkgrabber", key.trim_start_matches("linkgrabber."))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let auto_confirm_active =
            bool_config(CONFIG_AUTO_CONFIRM_ENABLED) || state.status.auto_confirm.is_some();
        Self {
            auto_confirm: ToggleState {
                active: bool_config(CONFIG_AUTO_CONFIRM_ENABLED),
                enabled: true,
            },
            auto_start: ToggleState {
                active: bool_config(CONFIG_AUTO_START_ENABLED),
                enabled: true,
            },
            link_filter: ToggleState {
                active: state
                    .config_value("linkfilter", "LinkFilterEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true),
                enabled: true,
            },
            add_at_top: ToggleState {
                active: bool_config(CONFIG_ADD_AT_TOP),
                enabled: true,
            },
            confirm_selection: if has_selection && has_links {
                ActionState::enabled()
            } else {
                ActionState::disabled("disabled.nothing_selected")
            },
            confirm_all: if has_links {
                ActionState::enabled()
            } else {
                ActionState::disabled("disabled.no_linkgrabber_links")
            },
            clear_list: if has_links {
                ActionState::enabled()
            } else {
                ActionState::disabled("disabled.empty_list")
            },
            auto_confirm_active,
            has_links,
        }
    }

    /// Ordered bottom bar items split into left and right groups.
    pub fn items(&self) -> (Vec<LinkGrabberBottomItem>, Vec<LinkGrabberBottomItem>) {
        let mut left = Vec::new();
        let mut right = Vec::new();
        let push = |action: LinkGrabberBottomAction,
                    state: ActionState,
                    active: Option<bool>,
                    left: &mut Vec<LinkGrabberBottomItem>,
                    right: &mut Vec<LinkGrabberBottomItem>| {
            let item = LinkGrabberBottomItem {
                action,
                label_key: action.label_key(),
                state,
                active,
            };
            match action.group() {
                BottomBarGroup::Left => left.push(item),
                BottomBarGroup::Right => right.push(item),
            }
        };
        let toggle = |t: ToggleState| ActionState {
            enabled: t.enabled,
            reason_key: None,
        };
        push(
            LinkGrabberBottomAction::AddLinks,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::AddContainer,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::PasteLinks,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::ClearList,
            self.clear_list,
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::Search,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::ConfirmSelection,
            self.confirm_selection,
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::ConfirmAll,
            self.confirm_all,
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::AutoConfirm,
            toggle(self.auto_confirm),
            Some(self.auto_confirm.active),
            &mut left,
            &mut right,
        );
        if self.auto_confirm_active {
            push(
                LinkGrabberBottomAction::StopAutoConfirm,
                ActionState::enabled(),
                None,
                &mut left,
                &mut right,
            );
        }
        push(
            LinkGrabberBottomAction::AutoStart,
            toggle(self.auto_start),
            Some(self.auto_start.active),
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::LinkFilter,
            toggle(self.link_filter),
            Some(self.link_filter.active),
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::AddAtTop,
            toggle(self.add_at_top),
            Some(self.add_at_top.active),
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::QuickSettings,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::Overview,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::Properties,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        push(
            LinkGrabberBottomAction::Sidebar,
            ActionState::enabled(),
            None,
            &mut left,
            &mut right,
        );
        (left, right)
    }
}

/// Empty/crawling state of the Linkgrabber view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkGrabberEmptyState {
    /// No crawled links and no active crawler jobs.
    Empty,
    /// No crawled links yet but crawler jobs run inline progress rows.
    Crawling,
    /// Rows are present.
    Populated,
}

/// Selects the Linkgrabber empty state.
pub fn linkgrabber_empty_state(state: &AppState, visible_len: usize) -> LinkGrabberEmptyState {
    if visible_len > 0 {
        LinkGrabberEmptyState::Populated
    } else if state.linkgrabber.active_jobs > 0 || state.status.crawler_active {
        LinkGrabberEmptyState::Crawling
    } else {
        LinkGrabberEmptyState::Empty
    }
}

/// Inline crawler progress text using live job count.
pub fn crawling_text(i18n: &I18n, active_jobs: usize) -> String {
    i18n.format("linkgrabber.crawling", &[&active_jobs.to_string()])
}

/// Builds a Linkgrabber projection for `state`.
pub fn linkgrabber_projection(state: &AppState) -> TableProjection {
    TableProjection::build(Arc::new(TableSnapshot::from_linkgrabber(state)))
}

/// Formats one Linkgrabber cell reusing the shared Downloads formatter.
pub fn format_linkgrabber_cell(
    proj: &TableProjection,
    node: crate::table::NodeId,
    column: Column,
    i18n: &I18n,
) -> String {
    crate::views::downloads::format_cell(proj, node, column, i18n)
}

/// Quick filter label count summary for the sidebar header.
pub fn sidebar_counts_summary(counts: &QuickFilterCounts) -> (usize, usize, usize) {
    (
        counts.extensions.len(),
        counts.hosters.len(),
        counts.exceptions.len(),
    )
}

/// Countdown text shown in the Linkgrabber bottom bar while auto-confirm runs.
pub fn auto_confirm_countdown_text(state: &AppState, i18n: &I18n) -> Option<String> {
    let status = state.status.auto_confirm.as_ref()?;
    let secs = (status.remaining_ms.max(0) as u64).div_ceil(1000);
    Some(i18n.format("statusbar.auto_confirm", &[&format_duration(secs)]))
}

/// Config key for the new-links attention action (`gui.new_links_action`).
pub const CONFIG_NEW_LINKS_ACTION: &str = "gui.new_links_action";
/// Config key for taskbar flashing on new links (`gui.flash_taskbar`).
pub const CONFIG_FLASH_TASKBAR: &str = "gui.flash_taskbar";

/// What to do when new links arrive while another tab is active (doc 16 §4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NewLinksAction {
    /// Ignore new links.
    #[default]
    Nothing,
    /// Switch to the Linkgrabber tab.
    Switch,
    /// Bring the main window to the front.
    ToFront,
    /// Bring the main window to the front and focus it.
    Focus,
}

impl NewLinksAction {
    /// Config/serde spelling of the action.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nothing => "NOTHING",
            Self::Switch => "SWITCH",
            Self::ToFront => "TO_FRONT",
            Self::Focus => "FOCUS",
        }
    }

    /// Parses the config spelling case-insensitively; unknown values mean `Nothing`.
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_uppercase().as_str() {
            "SWITCH" => Self::Switch,
            "TO_FRONT" | "TOFRONT" => Self::ToFront,
            "FOCUS" => Self::Focus,
            _ => Self::Nothing,
        }
    }
}

/// Configured new-links attention action.
pub fn new_links_action(state: &AppState) -> NewLinksAction {
    state
        .config_value("gui", "new_links_action")
        .and_then(|v| v.as_str())
        .map(NewLinksAction::parse)
        .unwrap_or_default()
}

/// True when the taskbar should flash on new links.
pub fn flash_taskbar_enabled(state: &AppState) -> bool {
    state
        .config_value("gui", "flash_taskbar")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Resolved attention behavior when `new_links` links arrive on `active_tab`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewLinksAttention {
    /// Effective action; `Nothing` when no attention is needed.
    pub action: NewLinksAction,
    /// Switch to the Linkgrabber tab.
    pub switch_tab: bool,
    /// Bring the main window to the front.
    pub bring_to_front: bool,
    /// Focus the main window.
    pub focus_window: bool,
    /// Flash the taskbar entry.
    pub flash_taskbar: bool,
}

/// Resolves new-links attention; triggers only while another tab is active.
pub fn resolve_new_links_attention(
    state: &AppState,
    active_tab: Tab,
    new_links: usize,
) -> NewLinksAttention {
    let configured = new_links_action(state);
    if new_links == 0 || active_tab == Tab::Linkgrabber || configured == NewLinksAction::Nothing {
        return NewLinksAttention {
            action: NewLinksAction::Nothing,
            switch_tab: false,
            bring_to_front: false,
            focus_window: false,
            flash_taskbar: false,
        };
    }
    NewLinksAttention {
        action: configured,
        switch_tab: configured == NewLinksAction::Switch,
        bring_to_front: matches!(configured, NewLinksAction::ToFront | NewLinksAction::Focus),
        focus_window: configured == NewLinksAction::Focus,
        flash_taskbar: flash_taskbar_enabled(state),
    }
}

/// Typed Linkgrabber context menu action (doc 16 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkGrabberMenuAction {
    /// Open the Add Links dialog.
    AddLinks,
    /// Paste links from the clipboard.
    Paste,
    /// Open the Add Container dialog.
    AddContainer,
    /// Confirm selected links.
    ConfirmSelection,
    /// Continue with all links.
    ConfirmAll,
    /// Plugin-provided links submenu.
    PluginLinksMenu,
    /// Settings submenu.
    SettingsMenu,
    /// Rename selected package or link.
    Rename,
    /// Open the URL editor.
    UrlEditor,
    /// Set download folder.
    SetDownloadFolder,
    /// Set download password.
    SetDownloadPassword,
    /// Set comment.
    SetComment,
    /// Priority submenu.
    PriorityMenu,
    /// Set priority on selected nodes.
    SetPriority(Priority),
    /// Edit chunks (0-20).
    Chunks,
    /// Sort selected rows.
    Sort,
    /// Enable or disable selected nodes to the given state.
    Enabled(bool),
    /// Check link status.
    CheckStatus,
    /// Open selected links in the browser.
    OpenInBrowser,
    /// More submenu.
    MoreMenu,
    /// Create a DLC container.
    CreateDlc,
    /// Merge links into packages.
    MergeToPackage,
    /// Split packages by host.
    SplitPackagesByHost,
    /// Merge same-named packages.
    MergeSameNamedPackages,
    /// Delete selected links.
    Delete,
    /// Cleanup submenu.
    CleanupMenu,
    /// Run one cleanup mode.
    Cleanup(CleanupMode),
    /// Open the properties panel.
    Properties,
    /// Open the menu editor.
    Editor,
}

impl LinkGrabberMenuAction {
    /// `rd-i18n` key for the menu label.
    pub fn label_key(&self) -> &'static str {
        match self {
            Self::AddLinks => "action.add_links",
            Self::Paste => "action.paste",
            Self::AddContainer => "action.add_container",
            Self::ConfirmSelection => "action.confirm_selection",
            Self::ConfirmAll => "action.continue_with_all",
            Self::PluginLinksMenu => "menu.plugin_links",
            Self::SettingsMenu => "menu.settings",
            Self::Rename => "action.rename",
            Self::UrlEditor => "action.url_editor",
            Self::SetDownloadFolder => "action.set_download_folder",
            Self::SetDownloadPassword => "action.set_download_password",
            Self::SetComment => "action.set_comment",
            Self::PriorityMenu => "menu.priority",
            Self::SetPriority(priority) => crate::views::downloads::priority_label_key(*priority),
            Self::Chunks => "action.chunks",
            Self::Sort => "menu.sort",
            Self::Enabled(_) => "menu.enabled",
            Self::CheckStatus => "action.check_status",
            Self::OpenInBrowser => "action.open_in_browser",
            Self::MoreMenu => "menu.more",
            Self::CreateDlc => "action.create_dlc",
            Self::MergeToPackage => "action.merge_to_package",
            Self::SplitPackagesByHost => "action.split_by_host",
            Self::MergeSameNamedPackages => "action.merge_same_named",
            Self::Delete => "action.delete",
            Self::CleanupMenu => "action.cleanup",
            Self::Cleanup(mode) => cleanup_label_key(*mode),
            Self::Properties => "menu.properties",
            Self::Editor => "menu.editor",
        }
    }

    /// Maps leaf actions that have a direct backend command to [`UiCommand`].
    ///
    /// Dialog/popover actions return `None`; the caller opens the matching UI.
    pub fn ui_command(&self, nodes: &[NodeId]) -> Option<UiCommand> {
        match self {
            Self::ConfirmSelection => Some(UiCommand::ConfirmLinks(Some(nodes.to_vec()))),
            Self::ConfirmAll => Some(UiCommand::ConfirmLinks(None)),
            Self::Enabled(enabled) => Some(UiCommand::SetEnabled {
                nodes: nodes.to_vec(),
                enabled: *enabled,
            }),
            Self::SetPriority(priority) => Some(UiCommand::SetPriority {
                nodes: nodes.to_vec(),
                priority: *priority,
            }),
            Self::Delete => Some(UiCommand::DeleteSelection {
                nodes: nodes.to_vec(),
                delete_files: false,
                final_selection: false,
            }),
            Self::Cleanup(mode) => Some(UiCommand::CleanupLinkgrabber(*mode)),
            _ => None,
        }
    }

    /// True for items that open a submenu.
    pub fn is_submenu(&self) -> bool {
        matches!(
            self,
            Self::PluginLinksMenu
                | Self::SettingsMenu
                | Self::PriorityMenu
                | Self::MoreMenu
                | Self::CleanupMenu
        )
    }
}

/// `rd-i18n` key for a cleanup mode menu entry.
pub fn cleanup_label_key(mode: CleanupMode) -> &'static str {
    match mode {
        CleanupMode::All => "action.cleanup_all",
        CleanupMode::Disabled => "action.cleanup_disabled",
        CleanupMode::Dupes => "action.cleanup_dupes",
        CleanupMode::Offline => "action.cleanup_offline",
        CleanupMode::IncompleteArchives => "action.cleanup_incomplete_archives",
    }
}

/// One rendered context menu entry (disabled-not-hidden).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkGrabberMenuItem {
    /// Typed action.
    pub action: LinkGrabberMenuAction,
    /// Label key.
    pub label_key: &'static str,
    /// Enabled state and disabled reason.
    pub state: ActionState,
    /// Checked state for checkbox/radio items.
    pub checked: Option<bool>,
    /// Submenu entries.
    pub children: Vec<LinkGrabberMenuItem>,
}

impl LinkGrabberMenuItem {
    fn leaf(action: LinkGrabberMenuAction, state: ActionState) -> Self {
        let label_key = action.label_key();
        Self {
            action,
            label_key,
            state,
            checked: None,
            children: Vec::new(),
        }
    }

    fn submenu(
        action: LinkGrabberMenuAction,
        state: ActionState,
        children: Vec<LinkGrabberMenuItem>,
    ) -> Self {
        let label_key = action.label_key();
        Self {
            action,
            label_key,
            state,
            checked: None,
            children,
        }
    }

    fn with_checked(mut self, checked: bool) -> Self {
        self.checked = Some(checked);
        self
    }
}

/// State derived from the host snapshot and selection for the context menu.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LinkGrabberMenuContext {
    /// Linkgrabber has crawled links.
    pub has_links: bool,
    /// At least one row is selected.
    pub has_selection: bool,
    /// Common priority of selected nodes; `None` when mixed or unknown.
    pub selected_priority: Option<Priority>,
    /// Common enabled flag of selected nodes; `None` when mixed.
    pub selected_enabled: Option<bool>,
    /// Any crawled link or package is disabled.
    pub has_disabled: bool,
    /// Crawled links contain duplicate URLs.
    pub has_dupes: bool,
    /// Any crawled link is offline.
    pub has_offline: bool,
    /// Any crawled link is flagged incomplete-archive.
    pub has_incomplete_archives: bool,
}

impl LinkGrabberMenuContext {
    /// Derives context flags from the crawled links and current selection.
    pub fn derive(state: &AppState, selection: &Selection) -> Self {
        let lg = &state.linkgrabber;
        let mut urls: BTreeSet<&str> = BTreeSet::new();
        let mut has_dupes = false;
        for link in lg.links.values() {
            if !urls.insert(link.url.as_str()) {
                has_dupes = true;
            }
        }
        let has_disabled =
            lg.links.values().any(|l| !l.enabled) || lg.packages.iter().any(|p| !p.enabled);
        let has_offline = lg
            .links
            .values()
            .any(|l| l.availability == Availability::Offline);
        let has_incomplete_archives = lg.links.values().any(|l| {
            l.properties
                .get("incomplete")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });

        let mut priorities: Vec<Priority> = Vec::new();
        let mut enabled_flags: Vec<bool> = Vec::new();
        for node in selection.iter() {
            match node {
                NodeId::Package(id) => {
                    if let Some(pkg) = lg.packages.iter().find(|p| p.id == id) {
                        priorities.push(pkg.priority);
                        enabled_flags.push(pkg.enabled);
                    }
                }
                NodeId::Link(id) => {
                    if let Some(link) = lg.links.get(&id) {
                        enabled_flags.push(link.enabled);
                        if let Some(pkg_id) = link.package_id {
                            if let Some(pkg) = lg.packages.iter().find(|p| p.id == pkg_id) {
                                priorities.push(pkg.priority);
                            }
                        }
                    }
                }
            }
        }
        let uniform = |values: &[bool]| -> Option<bool> {
            let first = *values.first()?;
            values.iter().all(|v| *v == first).then_some(first)
        };
        let selected_priority = priorities
            .first()
            .copied()
            .filter(|first| priorities.iter().all(|p| p == first));

        Self {
            has_links: !lg.is_empty(),
            has_selection: !selection.is_empty(),
            selected_priority,
            selected_enabled: uniform(&enabled_flags),
            has_disabled,
            has_dupes,
            has_offline,
            has_incomplete_archives,
        }
    }
}

/// Builds the Linkgrabber context menu from `state` and `selection`.
pub fn linkgrabber_context_menu(
    state: &AppState,
    selection: &Selection,
) -> Vec<LinkGrabberMenuItem> {
    linkgrabber_context_menu_for(&LinkGrabberMenuContext::derive(state, selection))
}

/// Builds the Linkgrabber context menu from pre-derived context flags.
pub fn linkgrabber_context_menu_for(ctx: &LinkGrabberMenuContext) -> Vec<LinkGrabberMenuItem> {
    let need_sel = if ctx.has_selection {
        ActionState::enabled()
    } else {
        ActionState::disabled("disabled.nothing_selected")
    };
    let need_links = if ctx.has_links {
        ActionState::enabled()
    } else {
        ActionState::disabled("disabled.no_linkgrabber_links")
    };
    let cleanup_state = |available: bool, reason: &'static str| {
        if available {
            ActionState::enabled()
        } else {
            ActionState::disabled(reason)
        }
    };

    let priority_children: Vec<LinkGrabberMenuItem> = [
        Priority::Lowest,
        Priority::Low,
        Priority::Lower,
        Priority::Normal,
        Priority::Higher,
        Priority::High,
        Priority::Highest,
    ]
    .into_iter()
    .map(|priority| {
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::SetPriority(priority), need_sel)
            .with_checked(ctx.selected_priority == Some(priority))
    })
    .collect();

    let settings = LinkGrabberMenuItem::submenu(
        LinkGrabberMenuAction::SettingsMenu,
        need_sel,
        vec![
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Rename, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::UrlEditor, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::SetDownloadFolder, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::SetDownloadPassword, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::SetComment, need_sel),
            LinkGrabberMenuItem::submenu(
                LinkGrabberMenuAction::PriorityMenu,
                need_sel,
                priority_children,
            ),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Chunks, need_sel),
        ],
    );

    let more = LinkGrabberMenuItem::submenu(
        LinkGrabberMenuAction::MoreMenu,
        need_sel,
        vec![
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::CreateDlc, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::MergeToPackage, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::SplitPackagesByHost, need_sel),
            LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::MergeSameNamedPackages, need_sel),
        ],
    );

    let cleanup_all_state = if ctx.has_links {
        ActionState::enabled()
    } else {
        ActionState::disabled("disabled.empty_list")
    };
    let cleanup_children = vec![
        LinkGrabberMenuItem::leaf(
            LinkGrabberMenuAction::Cleanup(CleanupMode::All),
            cleanup_all_state,
        ),
        LinkGrabberMenuItem::leaf(
            LinkGrabberMenuAction::Cleanup(CleanupMode::Disabled),
            cleanup_state(ctx.has_disabled, "disabled.no_disabled_links"),
        ),
        LinkGrabberMenuItem::leaf(
            LinkGrabberMenuAction::Cleanup(CleanupMode::Dupes),
            cleanup_state(ctx.has_dupes, "disabled.no_duplicates"),
        ),
        LinkGrabberMenuItem::leaf(
            LinkGrabberMenuAction::Cleanup(CleanupMode::Offline),
            cleanup_state(ctx.has_offline, "disabled.no_offline_links"),
        ),
        LinkGrabberMenuItem::leaf(
            LinkGrabberMenuAction::Cleanup(CleanupMode::IncompleteArchives),
            cleanup_state(
                ctx.has_incomplete_archives,
                "disabled.no_incomplete_archives",
            ),
        ),
    ];
    let cleanup_state_parent = if cleanup_children.iter().any(|i| i.state.enabled) {
        ActionState::enabled()
    } else {
        ActionState::disabled("disabled.empty_list")
    };
    let cleanup = LinkGrabberMenuItem::submenu(
        LinkGrabberMenuAction::CleanupMenu,
        cleanup_state_parent,
        cleanup_children,
    );

    let enabled_target = ctx.selected_enabled != Some(true);
    let enabled_item =
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Enabled(enabled_target), need_sel);
    let enabled_item = match ctx.selected_enabled {
        Some(enabled) => enabled_item.with_checked(enabled),
        None => enabled_item,
    };

    let plugin_links = LinkGrabberMenuItem::submenu(
        LinkGrabberMenuAction::PluginLinksMenu,
        ActionState::disabled("disabled.no_plugin_links"),
        Vec::new(),
    );

    vec![
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::AddLinks, ActionState::enabled()),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Paste, ActionState::enabled()),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::AddContainer, ActionState::enabled()),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::ConfirmSelection, need_sel),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::ConfirmAll, need_links),
        plugin_links,
        settings,
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Sort, need_sel),
        enabled_item,
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::CheckStatus, need_sel),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::OpenInBrowser, need_sel),
        more,
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Delete, need_sel),
        cleanup,
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Properties, need_sel),
        LinkGrabberMenuItem::leaf(LinkGrabberMenuAction::Editor, ActionState::enabled()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use rd_core::PackageId;

    #[test]
    fn default_columns_include_documented_visible_set() {
        let state = default_column_state();
        let visible = state.visible_columns();
        assert_eq!(
            visible,
            vec![
                Column::File,
                Column::Variant,
                Column::Url,
                Column::DownloadFolder,
                Column::EnabledDisabled,
                Column::Size,
                Column::Hoster,
                Column::Availability,
            ]
        );
        assert_eq!(LINKGRABBER_COLUMNS.len(), 24);
        let persisted = default_persisted_state();
        assert_eq!(persisted.columns, state);
        let restored = PersistedTableState::from_json(&persisted.to_json(), LINKGRABBER_COLUMNS);
        assert_eq!(restored, persisted);
    }

    #[test]
    fn quick_filter_counts_derive_from_crawled_links() {
        let state = fixture_state();
        let counts = derive_quick_filters(&state, &QuickFilter::default());
        assert_eq!(
            counts
                .extensions
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            vec!["mp4", "pdf"]
        );
        let mp4 = &counts.extensions[0];
        assert_eq!(mp4.count, 1);
        assert!(!mp4.enabled);
        assert_eq!(
            counts
                .hosters
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            vec!["host-a.example", "host-b.example"]
        );
        assert_eq!(
            counts.exceptions,
            vec![QuickFilterItem {
                name: "skip-ads".into(),
                count: 1,
                enabled: false
            }]
        );
        let active = QuickFilter {
            extension: Some("pdf".into()),
            ..QuickFilter::default()
        };
        let counts = derive_quick_filters(&state, &active);
        assert_eq!(counts.extensions[0].name, "pdf");
        assert!(counts.extensions[0].enabled, "enabled rows sort first");
        assert_eq!(counts.extensions[1].name, "mp4");
    }

    #[test]
    fn quick_filter_toggle_and_projection_filtering() {
        let state = fixture_state();
        let mut active = QuickFilter::default();
        active = toggle_quick_filter_value(&active, QuickFilterGroup::Hosters, "host-a.example");
        assert_eq!(active.hoster.as_deref(), Some("host-a.example"));
        let mut proj = linkgrabber_projection(&state);
        proj.set_quick_filter(active.clone());
        assert_eq!(
            proj.visible(),
            &[
                NodeId::Package(PackageId(100)),
                NodeId::Link(rd_core::LinkId(300))
            ]
        );
        active = toggle_quick_filter_value(&active, QuickFilterGroup::Hosters, "HOST-A.EXAMPLE");
        assert_eq!(active.hoster, None);
        active = toggle_quick_filter_value(&active, QuickFilterGroup::Exceptions, "skip-ads");
        proj.set_quick_filter(active);
        assert_eq!(
            proj.visible(),
            &[
                NodeId::Package(PackageId(100)),
                NodeId::Link(rd_core::LinkId(301))
            ]
        );
    }

    #[test]
    fn bottom_bar_actions_follow_links_and_selection() {
        let mut state = fixture_state();
        let empty = Selection::default();
        let actions = LinkGrabberActions::derive(&state, &empty);
        assert!(actions.confirm_all.enabled);
        assert!(actions.clear_list.enabled);
        assert!(!actions.confirm_selection.enabled);
        assert_eq!(
            actions.confirm_selection.reason_key,
            Some("disabled.nothing_selected")
        );
        assert!(!actions.auto_confirm.active);

        let mut proj = linkgrabber_projection(&state);
        proj.select_click(NodeId::Link(rd_core::LinkId(300)), SelectMode::Replace);
        let actions = LinkGrabberActions::derive(&state, proj.selection());
        assert!(actions.confirm_selection.enabled);
        let (left, right) = actions.items();
        let left_actions: Vec<_> = left.iter().map(|i| i.action).collect();
        assert_eq!(
            left_actions,
            vec![
                LinkGrabberBottomAction::AddLinks,
                LinkGrabberBottomAction::AddContainer,
                LinkGrabberBottomAction::PasteLinks,
                LinkGrabberBottomAction::ClearList,
                LinkGrabberBottomAction::Search,
            ]
        );
        assert!(right
            .iter()
            .any(|i| i.action == LinkGrabberBottomAction::ConfirmSelection));
        assert!(right
            .iter()
            .any(|i| i.action == LinkGrabberBottomAction::Sidebar));
        assert!(left
            .iter()
            .all(|i| i.action.group() == BottomBarGroup::Left));
        assert!(right
            .iter()
            .all(|i| i.action.group() == BottomBarGroup::Right));

        // Config toggles flow into the derived state.
        state.config.insert(
            CONFIG_AUTO_CONFIRM_ENABLED.to_owned(),
            serde_json::json!(true),
        );
        let actions = LinkGrabberActions::derive(&state, &empty);
        assert!(actions.auto_confirm.active);
        let (_, right) = actions.items();
        let auto = right
            .iter()
            .find(|i| i.action == LinkGrabberBottomAction::AutoConfirm)
            .unwrap();
        assert_eq!(auto.active, Some(true));

        // Empty list disables confirm-all and cleanup.
        state.linkgrabber.links.clear();
        let actions = LinkGrabberActions::derive(&state, &empty);
        assert!(!actions.confirm_all.enabled);
        assert!(!actions.clear_list.enabled);
        assert_eq!(actions.clear_list.reason_key, Some("disabled.empty_list"));
    }

    #[test]
    fn empty_crawling_and_populated_states() {
        let i18n = crate::i18n_keys::i18n();
        let mut state = fixture_state();
        let proj = linkgrabber_projection(&state);
        assert_eq!(
            linkgrabber_empty_state(&state, proj.visible_len()),
            LinkGrabberEmptyState::Populated
        );
        state.linkgrabber.links.clear();
        state.linkgrabber.packages.clear();
        state.linkgrabber.active_jobs = 2;
        assert_eq!(
            linkgrabber_empty_state(&state, 0),
            LinkGrabberEmptyState::Crawling
        );
        assert_eq!(
            crawling_text(&i18n, 2),
            "Collecting links: 2 job(s) running"
        );
        state.linkgrabber.active_jobs = 0;
        assert_eq!(
            linkgrabber_empty_state(&state, 0),
            LinkGrabberEmptyState::Empty
        );
        let counts = QuickFilterCounts::default();
        assert!(counts.is_empty());
        assert_eq!(sidebar_counts_summary(&counts), (0, 0, 0));
    }

    #[test]
    fn linkgrabber_cells_reuse_formatter() {
        let i18n = crate::i18n_keys::i18n();
        let state = fixture_state();
        let proj = linkgrabber_projection(&state);
        let pkg = NodeId::Package(PackageId(100));
        assert_eq!(
            format_linkgrabber_cell(&proj, pkg, Column::File, &i18n),
            "Crawled Pack"
        );
        assert_eq!(
            format_linkgrabber_cell(&proj, pkg, Column::FileCount, &i18n),
            "2"
        );
        let link = NodeId::Link(rd_core::LinkId(300));
        assert_eq!(
            format_linkgrabber_cell(&proj, link, Column::Size, &i18n),
            "3.91 KiB"
        );
        assert_eq!(
            format_linkgrabber_cell(&proj, link, Column::Availability, &i18n),
            "Online"
        );
    }

    #[test]
    fn sidebar_min_width_and_visibility_config() {
        assert_eq!(SIDEBAR_MIN_WIDTH, 250.0);
        let mut state = fixture_state();
        assert!(sidebar_visible(&state));
        state
            .config
            .insert(CONFIG_SIDEBAR_VISIBLE.into(), serde_json::json!(false));
        assert!(!sidebar_visible(&state));
    }

    #[test]
    fn quick_filter_cache_debounces_recount() {
        let state = fixture_state();
        let active = QuickFilter::default();
        let mut cache = QuickFilterCache::with_interval(10);
        assert_eq!(cache.interval_ms(), QUICK_FILTER_DEBOUNCE_MIN_MS);
        assert_eq!(
            QuickFilterCache::with_interval(60_000).interval_ms(),
            QUICK_FILTER_DEBOUNCE_MAX_MS
        );
        assert!(cache.counts().is_empty());
        assert!(!cache.poll(&state, &active, 10_000), "clean cache no-op");

        cache.invalidate(1_000);
        assert!(cache.is_pending());
        assert_eq!(cache.due_ms(), Some(2_000));
        assert!(!cache.poll(&state, &active, 1_999));
        // Trailing edge: another change restarts the debounce window.
        cache.invalidate(2_000);
        assert_eq!(cache.due_ms(), Some(3_000));
        assert!(!cache.poll(&state, &active, 2_999));
        assert!(cache.poll(&state, &active, 3_000));
        assert!(!cache.is_pending());
        assert_eq!(cache.counts().extensions.len(), 2);

        // Immediate refresh clears any pending recount.
        cache.invalidate(4_000);
        cache.refresh(&state, &active);
        assert!(!cache.is_pending());
        assert_eq!(cache.counts().hosters.len(), 2);
    }

    #[test]
    fn quick_filter_ordering_active_state_and_space_toggle() {
        let items = vec![
            QuickFilterItem {
                name: "mp4".into(),
                count: 2,
                enabled: false,
            },
            QuickFilterItem {
                name: "pdf".into(),
                count: 1,
                enabled: true,
            },
        ];
        let sorted = sort_quick_items(items.clone());
        assert_eq!(sorted[0].name, "pdf");
        assert!(sorted[0].enabled);
        assert_eq!(sorted[1].name, "mp4");

        let active =
            toggle_quick_filter_value(&QuickFilter::default(), QuickFilterGroup::Extensions, "pdf");
        assert_eq!(
            active_filter_value(&active, QuickFilterGroup::Extensions),
            Some("pdf")
        );
        assert_eq!(
            active_filter_value(&active, QuickFilterGroup::Hosters),
            None
        );
        assert!(is_quick_filter_active(
            &active,
            QuickFilterGroup::Extensions,
            "PDF"
        ));
        assert!(!is_quick_filter_active(
            &active,
            QuickFilterGroup::Hosters,
            "pdf"
        ));

        // Space on the highlighted row toggles that row's checkbox.
        let off = toggle_highlighted_quick_filter(
            &active,
            QuickFilterGroup::Extensions,
            &sorted,
            Some(0),
        )
        .expect("highlighted row");
        assert_eq!(off.extension, None);
        let other = toggle_highlighted_quick_filter(
            &active,
            QuickFilterGroup::Extensions,
            &sorted,
            Some(1),
        )
        .expect("highlighted row");
        assert_eq!(other.extension.as_deref(), Some("mp4"));
        assert!(toggle_highlighted_quick_filter(
            &active,
            QuickFilterGroup::Extensions,
            &sorted,
            None
        )
        .is_none());
        assert!(toggle_highlighted_quick_filter(
            &active,
            QuickFilterGroup::Extensions,
            &sorted,
            Some(9)
        )
        .is_none());
    }

    #[test]
    fn quick_view_selection_selects_matching_links() {
        let state = fixture_state();
        let hoster_a = QuickFilter {
            hoster: Some("host-a.example".into()),
            ..QuickFilter::default()
        };
        let mut proj = linkgrabber_projection(&state);
        assert!(quick_view_matches(&proj).is_empty());
        assert!(!apply_quick_view_selection(&mut proj, &state));

        proj.set_quick_filter(hoster_a.clone());
        let matched = vec![NodeId::Link(rd_core::LinkId(300))];
        assert_eq!(quick_view_matches(&proj), matched);
        assert!(apply_quick_view_selection(&mut proj, &state));
        assert_eq!(proj.selection().len(), 1);
        assert!(proj.selection().contains(matched[0]));

        let mut disabled = fixture_state();
        disabled.config.insert(
            CONFIG_QUICK_VIEW_SELECTION_ENABLED.into(),
            serde_json::json!(false),
        );
        let mut proj = linkgrabber_projection(&disabled);
        proj.set_quick_filter(hoster_a);
        assert!(!apply_quick_view_selection(&mut proj, &disabled));
        assert!(proj.selection().is_empty());
    }

    #[test]
    fn new_links_attention_resolves_from_config() {
        let mut state = fixture_state();
        assert_eq!(new_links_action(&state), NewLinksAction::Nothing);
        let attention = resolve_new_links_attention(&state, Tab::Downloads, 3);
        assert_eq!(attention.action, NewLinksAction::Nothing);
        assert!(!attention.switch_tab);
        assert!(!attention.bring_to_front);
        assert!(!attention.focus_window);
        assert!(!attention.flash_taskbar);

        state
            .config
            .insert(CONFIG_NEW_LINKS_ACTION.into(), serde_json::json!("switch"));
        assert_eq!(new_links_action(&state), NewLinksAction::Switch);
        let attention = resolve_new_links_attention(&state, Tab::Downloads, 1);
        assert!(attention.switch_tab);
        assert!(!attention.bring_to_front);
        assert!(!attention.focus_window);
        assert!(!attention.flash_taskbar);
        assert_eq!(
            resolve_new_links_attention(&state, Tab::Linkgrabber, 1).action,
            NewLinksAction::Nothing
        );
        assert_eq!(
            resolve_new_links_attention(&state, Tab::Downloads, 0).action,
            NewLinksAction::Nothing
        );

        state.config.insert(
            CONFIG_NEW_LINKS_ACTION.into(),
            serde_json::json!("TO_FRONT"),
        );
        let attention = resolve_new_links_attention(&state, Tab::Settings, 1);
        assert!(attention.bring_to_front);
        assert!(!attention.focus_window);
        assert!(!attention.switch_tab);

        state
            .config
            .insert(CONFIG_NEW_LINKS_ACTION.into(), serde_json::json!("FOCUS"));
        state
            .config
            .insert(CONFIG_FLASH_TASKBAR.into(), serde_json::json!(true));
        let attention = resolve_new_links_attention(&state, Tab::Settings, 2);
        assert_eq!(attention.action, NewLinksAction::Focus);
        assert!(attention.bring_to_front);
        assert!(attention.focus_window);
        assert!(attention.flash_taskbar);

        assert_eq!(NewLinksAction::parse("bogus"), NewLinksAction::Nothing);
        assert_eq!(NewLinksAction::ToFront.as_str(), "TO_FRONT");
        assert_eq!(NewLinksAction::parse("to_front"), NewLinksAction::ToFront);
    }

    #[test]
    fn bottom_bar_clear_list_stop_auto_confirm_and_countdown() {
        let i18n = crate::i18n_keys::i18n();
        assert_eq!(
            LinkGrabberBottomAction::ClearList.label_key(),
            "action.clear_list"
        );
        assert_eq!(
            LinkGrabberBottomAction::StopAutoConfirm.label_key(),
            "action.stop_auto_confirm"
        );
        assert_eq!(
            LinkGrabberBottomAction::StopAutoConfirm.group(),
            BottomBarGroup::Right
        );

        let mut state = fixture_state();
        let selection = Selection::default();
        let actions = LinkGrabberActions::derive(&state, &selection);
        assert!(actions.auto_confirm_active);
        let (_, right) = actions.items();
        let stop = right
            .iter()
            .find(|i| i.action == LinkGrabberBottomAction::StopAutoConfirm)
            .expect("stop auto-confirm item while countdown runs");
        assert_eq!(stop.label_key, "action.stop_auto_confirm");
        assert!(stop.state.enabled);
        assert_eq!(
            auto_confirm_countdown_text(&state, &i18n).as_deref(),
            Some("Auto-confirm in 5s")
        );

        // No countdown and toggle off: stop action disappears.
        state.status.auto_confirm = None;
        let actions = LinkGrabberActions::derive(&state, &selection);
        assert!(!actions.auto_confirm_active);
        let (_, right) = actions.items();
        assert!(right
            .iter()
            .all(|i| i.action != LinkGrabberBottomAction::StopAutoConfirm));
        assert_eq!(auto_confirm_countdown_text(&state, &i18n), None);

        // Toggle config alone keeps stop action available.
        state
            .config
            .insert(CONFIG_AUTO_CONFIRM_ENABLED.into(), serde_json::json!(true));
        let actions = LinkGrabberActions::derive(&state, &selection);
        assert!(actions.auto_confirm_active);
        let (_, right) = actions.items();
        assert!(right
            .iter()
            .any(|i| i.action == LinkGrabberBottomAction::StopAutoConfirm));

        state
            .config
            .insert(CONFIG_AUTO_START_ENABLED.into(), serde_json::json!(true));
        let actions = LinkGrabberActions::derive(&state, &selection);
        assert!(actions.auto_start.active);
    }

    fn find_item<'a>(
        menu: &'a [LinkGrabberMenuItem],
        action: &LinkGrabberMenuAction,
    ) -> &'a LinkGrabberMenuItem {
        menu.iter()
            .find(|item| &item.action == action)
            .expect("menu item present")
    }

    #[test]
    fn context_menu_structure_disabled_reasons_and_commands() {
        let state = fixture_state();
        let empty = Selection::default();
        let menu = linkgrabber_context_menu(&state, &empty);
        let actions: Vec<_> = menu.iter().map(|i| i.action.clone()).collect();
        assert_eq!(actions[0], LinkGrabberMenuAction::AddLinks);
        assert!(actions.contains(&LinkGrabberMenuAction::Paste));
        assert!(actions.contains(&LinkGrabberMenuAction::AddContainer));
        assert!(actions.contains(&LinkGrabberMenuAction::ConfirmSelection));
        assert!(actions.contains(&LinkGrabberMenuAction::ConfirmAll));
        assert!(actions.contains(&LinkGrabberMenuAction::CleanupMenu));
        assert!(actions.contains(&LinkGrabberMenuAction::Properties));
        assert!(actions.contains(&LinkGrabberMenuAction::Editor));

        let confirm_selection = find_item(&menu, &LinkGrabberMenuAction::ConfirmSelection);
        assert!(!confirm_selection.state.enabled);
        assert_eq!(
            confirm_selection.state.reason_key,
            Some("disabled.nothing_selected")
        );
        let confirm_all = find_item(&menu, &LinkGrabberMenuAction::ConfirmAll);
        assert!(confirm_all.state.enabled);
        let plugin = find_item(&menu, &LinkGrabberMenuAction::PluginLinksMenu);
        assert!(!plugin.state.enabled);
        assert_eq!(plugin.state.reason_key, Some("disabled.no_plugin_links"));
        assert!(plugin.children.is_empty());

        let cleanup = find_item(&menu, &LinkGrabberMenuAction::CleanupMenu);
        let modes: Vec<_> = cleanup.children.iter().map(|i| i.action.clone()).collect();
        assert_eq!(
            modes,
            vec![
                LinkGrabberMenuAction::Cleanup(CleanupMode::All),
                LinkGrabberMenuAction::Cleanup(CleanupMode::Disabled),
                LinkGrabberMenuAction::Cleanup(CleanupMode::Dupes),
                LinkGrabberMenuAction::Cleanup(CleanupMode::Offline),
                LinkGrabberMenuAction::Cleanup(CleanupMode::IncompleteArchives),
            ]
        );
        let cleanup_item = |mode: CleanupMode| {
            cleanup
                .children
                .iter()
                .find(|i| i.action == LinkGrabberMenuAction::Cleanup(mode))
                .expect("cleanup child")
        };
        assert!(cleanup_item(CleanupMode::All).state.enabled);
        assert_eq!(
            cleanup_item(CleanupMode::Disabled).state.reason_key,
            Some("disabled.no_disabled_links")
        );
        assert_eq!(
            cleanup_item(CleanupMode::Dupes).state.reason_key,
            Some("disabled.no_duplicates")
        );
        assert_eq!(
            cleanup_item(CleanupMode::Offline).state.reason_key,
            Some("disabled.no_offline_links")
        );
        assert_eq!(
            cleanup_item(CleanupMode::IncompleteArchives)
                .state
                .reason_key,
            Some("disabled.no_incomplete_archives")
        );

        // Selecting one link enables selection actions and maps to UiCommand.
        let mut proj = linkgrabber_projection(&state);
        let link = NodeId::Link(rd_core::LinkId(300));
        proj.select_click(link, SelectMode::Replace);
        let nodes = vec![link];
        let menu = linkgrabber_context_menu(&state, proj.selection());
        let confirm_selection = find_item(&menu, &LinkGrabberMenuAction::ConfirmSelection);
        assert!(confirm_selection.state.enabled);
        assert_eq!(
            confirm_selection.action.ui_command(&nodes),
            Some(UiCommand::ConfirmLinks(Some(nodes.clone())))
        );
        let confirm_all = find_item(&menu, &LinkGrabberMenuAction::ConfirmAll);
        assert_eq!(
            confirm_all.action.ui_command(&nodes),
            Some(UiCommand::ConfirmLinks(None))
        );
        let enabled = find_item(&menu, &LinkGrabberMenuAction::Enabled(false));
        assert_eq!(enabled.checked, Some(true));
        assert_eq!(
            enabled.action.ui_command(&nodes),
            Some(UiCommand::SetEnabled {
                nodes: nodes.clone(),
                enabled: false,
            })
        );
        let delete = find_item(&menu, &LinkGrabberMenuAction::Delete);
        assert_eq!(
            delete.action.ui_command(&nodes),
            Some(UiCommand::DeleteSelection {
                nodes: nodes.clone(),
                delete_files: false,
                final_selection: false,
            })
        );

        let settings = find_item(&menu, &LinkGrabberMenuAction::SettingsMenu);
        assert!(settings.state.enabled);
        assert!(settings.children.iter().all(|i| i.state.enabled));
        let priority = find_item(&settings.children, &LinkGrabberMenuAction::PriorityMenu);
        assert!(priority.state.enabled);
        assert_eq!(priority.children.len(), 7);
        let normal = find_item(
            &priority.children,
            &LinkGrabberMenuAction::SetPriority(Priority::Normal),
        );
        assert_eq!(normal.checked, Some(true));
        assert_eq!(
            normal.action.ui_command(&nodes),
            Some(UiCommand::SetPriority {
                nodes: nodes.clone(),
                priority: Priority::Normal,
            })
        );
        let chunks = find_item(&settings.children, &LinkGrabberMenuAction::Chunks);
        assert_eq!(chunks.label_key, "action.chunks");
        assert_eq!(chunks.action.ui_command(&nodes), None);

        // Duplicate, disabled and offline links enable the matching cleanups.
        let mut dirty = fixture_state();
        let mut duplicate = dirty
            .linkgrabber
            .links
            .get(&rd_core::LinkId(300))
            .expect("fixture link")
            .clone();
        duplicate.id = rd_core::LinkId(302);
        duplicate.enabled = false;
        duplicate.availability = Availability::Offline;
        dirty.linkgrabber.links.insert(duplicate.id, duplicate);
        let ctx = LinkGrabberMenuContext::derive(&dirty, &Selection::default());
        assert!(ctx.has_dupes);
        assert!(ctx.has_disabled);
        assert!(ctx.has_offline);
        let menu = linkgrabber_context_menu_for(&ctx);
        let cleanup = find_item(&menu, &LinkGrabberMenuAction::CleanupMenu);
        assert!(cleanup.state.enabled);
        let cleanup_item = |mode: CleanupMode| {
            cleanup
                .children
                .iter()
                .find(|i| i.action == LinkGrabberMenuAction::Cleanup(mode))
                .expect("cleanup child")
        };
        assert!(cleanup_item(CleanupMode::Disabled).state.enabled);
        assert!(cleanup_item(CleanupMode::Dupes).state.enabled);
        assert!(cleanup_item(CleanupMode::Offline).state.enabled);
        assert!(!cleanup_item(CleanupMode::IncompleteArchives).state.enabled);
    }
}
