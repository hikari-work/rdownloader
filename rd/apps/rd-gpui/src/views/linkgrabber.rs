//! Linkgrabber view-models: columns, quick filter sidebar counts, bottom bar
//! availability, auto-confirm/auto-start toggles and empty/crawling states.

use std::collections::BTreeMap;
use std::sync::Arc;

use rd_i18n::I18n;
use serde::{Deserialize, Serialize};

use crate::state::AppState;
use crate::table::{Column, QuickFilter, Selection, TableProjection, TableSnapshot};
use crate::views::downloads::{
    ActionState, ColumnDef, ColumnState, PersistedTableState, ToggleState,
};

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

fn sort_quick_items(mut items: Vec<QuickFilterItem>) -> Vec<QuickFilterItem> {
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
            Self::LinkFilter => "action.link_filter",
            Self::ClearList => "action.cleanup",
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
            | Self::ConfirmSelection
            | Self::ConfirmAll
            | Self::AutoConfirm
            | Self::AutoStart
            | Self::LinkFilter
            | Self::ClearList
            | Self::AddAtTop => BottomBarGroup::Left,
            _ => BottomBarGroup::Right,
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
pub const CONFIG_LINK_FILTER_ENABLED: &str = "linkgrabber.link_filter_enabled";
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
                active: bool_config(CONFIG_LINK_FILTER_ENABLED),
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
            LinkGrabberBottomAction::ClearList,
            self.clear_list,
            None,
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
            LinkGrabberBottomAction::Search,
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
        push(
            LinkGrabberBottomAction::QuickSettings,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use crate::table::{NodeId, SelectMode};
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
        assert!(left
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
        let (left, _) = actions.items();
        let auto = left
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
}
