//! Shell view-models: window title, geometry, menu bar and close behavior.

use rd_core::units::format_speed;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::shortcuts::ShortcutAction;
use crate::state::AppState;

/// Default window title pattern (doc 16 §2.4).
pub const DEFAULT_TITLE_PATTERN: &str = "RDownloader |#SPEED| - |#RUNNING_DOWNLOADS|";
/// Product title token.
pub const TITLE_TOKEN_TITLE: &str = "|#TITLE|";
/// Update notification token.
pub const TITLE_TOKEN_UPDATE_NOTIFY: &str = "|#UPDATENOTIFY|";
/// Current total speed token.
pub const TITLE_TOKEN_SPEED: &str = "|#SPEED|";
/// Average speed token.
pub const TITLE_TOKEN_AVG_SPEED: &str = "|#AVGSPEED|";
/// Running downloads count token.
pub const TITLE_TOKEN_RUNNING_DOWNLOADS: &str = "|#RUNNING_DOWNLOADS|";

/// Values substituted into a window title pattern.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TitleInputs<'a> {
    /// Replacement for `|#TITLE|`.
    pub title: &'a str,
    /// Replacement for `|#UPDATENOTIFY|` (already localized by the caller).
    pub update_notify: &'a str,
    /// Current total download speed in bytes per second.
    pub speed_bps: i64,
    /// Average download speed in bytes per second.
    pub avg_speed_bps: i64,
    /// Running download count.
    pub running_downloads: usize,
}

/// True when the pattern contains a token that changes with download speed.
#[must_use]
pub fn pattern_has_speed_tokens(pattern: &str) -> bool {
    pattern.contains(TITLE_TOKEN_SPEED) || pattern.contains(TITLE_TOKEN_AVG_SPEED)
}

/// Window title refresh interval in seconds: 1 s with speed tokens, else 0.
#[must_use]
pub fn title_refresh_secs(pattern: &str) -> u64 {
    u64::from(pattern_has_speed_tokens(pattern))
}

/// Formats a title pattern, replacing the known tokens and leaving others intact.
#[must_use]
pub fn format_title(pattern: &str, inputs: &TitleInputs<'_>) -> String {
    pattern
        .replace(TITLE_TOKEN_TITLE, inputs.title)
        .replace(TITLE_TOKEN_UPDATE_NOTIFY, inputs.update_notify)
        .replace(TITLE_TOKEN_SPEED, &format_speed(inputs.speed_bps))
        .replace(TITLE_TOKEN_AVG_SPEED, &format_speed(inputs.avg_speed_bps))
        .replace(
            TITLE_TOKEN_RUNNING_DOWNLOADS,
            &inputs.running_downloads.to_string(),
        )
}

/// Title pattern from `gui.title_pattern`, falling back to the default.
#[must_use]
pub fn title_pattern(state: &AppState) -> &str {
    state
        .config_value("gui", "title_pattern")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_TITLE_PATTERN)
}

/// Builds the main window title from state and config.
#[must_use]
pub fn window_title_from_state(
    state: &AppState,
    avg_speed_bps: i64,
    update_notify: &str,
) -> String {
    format_title(
        title_pattern(state),
        &TitleInputs {
            title: "RDownloader",
            update_notify,
            speed_bps: state.status.speed_bps,
            avg_speed_bps,
            running_downloads: state.running_count(),
        },
    )
}

/// Minimum main window width in logical pixels.
pub const MIN_WINDOW_WIDTH: i32 = 640;
/// Minimum main window height in logical pixels.
pub const MIN_WINDOW_HEIGHT: i32 = 480;
/// Default main window width in logical pixels.
pub const DEFAULT_WINDOW_WIDTH: i32 = 800;
/// Default main window height in logical pixels.
pub const DEFAULT_WINDOW_HEIGHT: i32 = 600;

/// Display work area in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Width.
    pub width: i32,
    /// Height.
    pub height: i32,
}

/// Persisted main window geometry (doc 16 §2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowGeometry {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Width.
    pub width: i32,
    /// Height.
    pub height: i32,
    /// Window is maximized.
    pub maximized: bool,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            width: DEFAULT_WINDOW_WIDTH,
            height: DEFAULT_WINDOW_HEIGHT,
            maximized: false,
        }
    }
}

impl WindowGeometry {
    /// Clamps the window into the work area, enforcing the minimum size first.
    #[must_use]
    pub fn clamp_to_work_area(self, work: Rect) -> Self {
        let work_width = work.width.max(1);
        let work_height = work.height.max(1);
        let min_width = MIN_WINDOW_WIDTH.min(work_width);
        let min_height = MIN_WINDOW_HEIGHT.min(work_height);
        let width = self.width.clamp(min_width, work_width);
        let height = self.height.clamp(min_height, work_height);
        let max_x = work.x.saturating_add(work_width).saturating_sub(width);
        let max_y = work.y.saturating_add(work_height).saturating_sub(height);
        Self {
            x: self.x.clamp(work.x, max_x),
            y: self.y.clamp(work.y, max_y),
            width,
            height,
            maximized: self.maximized,
        }
    }

    /// Parses a JSON config value; missing fields use the defaults.
    #[must_use]
    pub fn from_config_value(value: &Value) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }

    /// Serializes the geometry for `gui.window_geometry`.
    #[must_use]
    pub fn to_config_value(&self) -> Value {
        serde_json::to_value(self).expect("window geometry serializes")
    }

    /// Reads `gui.window_geometry` from the snapshot, falling back to the default.
    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        state
            .config_value("gui", "window_geometry")
            .and_then(Self::from_config_value)
            .unwrap_or_default()
    }
}

/// Kind of main-menu entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuItemKind {
    /// Regular command.
    Action,
    /// Toggle command.
    Toggle,
    /// Inline editor item.
    InlineEditor,
    /// Submenu with children.
    Submenu,
    /// Visual separator.
    Separator,
}

/// One entry in the main menu bar (doc 16 §6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    /// Stable action id used by menu structure JSON and dispatch.
    pub action_id: &'static str,
    /// `rd-i18n` key for the label.
    pub label_key: &'static str,
    /// Legacy icon key, when the item shows an icon.
    pub icon_key: Option<&'static str>,
    /// Bound shortcut action, when the item has one.
    pub shortcut: Option<ShortcutAction>,
    /// Display accelerator text from doc 16 §6.1/§6.3.
    pub accelerator: Option<&'static str>,
    /// Disabled reason key; `None` means enabled.
    pub enabled_reason: Option<&'static str>,
    /// Entry kind.
    pub kind: MenuItemKind,
    /// Submenu entries in display order.
    pub children: Vec<MenuItem>,
}

impl MenuItem {
    /// True when the item is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled_reason.is_none()
    }

    /// True when the item is a separator.
    #[must_use]
    pub fn is_separator(&self) -> bool {
        self.kind == MenuItemKind::Separator
    }

    fn action(action_id: &'static str, label_key: &'static str) -> Self {
        Self::new(action_id, label_key, MenuItemKind::Action, Vec::new())
    }

    fn toggle(action_id: &'static str, label_key: &'static str) -> Self {
        Self::new(action_id, label_key, MenuItemKind::Toggle, Vec::new())
    }

    fn inline_editor(action_id: &'static str, label_key: &'static str) -> Self {
        Self::new(action_id, label_key, MenuItemKind::InlineEditor, Vec::new())
    }

    fn submenu(action_id: &'static str, label_key: &'static str, children: Vec<MenuItem>) -> Self {
        Self::new(action_id, label_key, MenuItemKind::Submenu, children)
    }

    fn separator() -> Self {
        Self::new("", "", MenuItemKind::Separator, Vec::new())
    }

    fn new(
        action_id: &'static str,
        label_key: &'static str,
        kind: MenuItemKind,
        children: Vec<MenuItem>,
    ) -> Self {
        Self {
            action_id,
            label_key,
            icon_key: None,
            shortcut: None,
            accelerator: None,
            enabled_reason: None,
            kind,
            children,
        }
    }

    fn icon(mut self, icon: &'static str) -> Self {
        self.icon_key = Some(icon);
        self
    }

    fn shortcut(mut self, shortcut: ShortcutAction) -> Self {
        self.shortcut = Some(shortcut);
        self
    }

    fn accel(mut self, accelerator: &'static str) -> Self {
        self.accelerator = Some(accelerator);
        self
    }

    fn disabled(mut self, reason: &'static str) -> Self {
        self.enabled_reason = Some(reason);
        self
    }
}

/// Main menu bar in legacy order (doc 16 §6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuBarModel {
    /// Top-level menus: File, Settings, Extensions, About, Captcha quick settings.
    pub menus: Vec<MenuItem>,
}

impl Default for MenuBarModel {
    fn default() -> Self {
        Self::from_state(&AppState::default())
    }
}

impl MenuBarModel {
    /// Builds the menu bar from the host snapshot (update availability drives About).
    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        let mut check_for_updates =
            MenuItem::action("check_for_updates", "action.find_updates").icon("update");
        if !state.status.update_available {
            check_for_updates = check_for_updates.disabled("disabled.update_unavailable");
        }

        let file = MenuItem::submenu(
            "file",
            "menu.file",
            vec![
                MenuItem::action("add_links", "action.analyse_links")
                    .icon("add")
                    .shortcut(ShortcutAction::AddLinks)
                    .accel("Ctrl+L"),
                MenuItem::action("add_container", "action.add_container")
                    .icon("load")
                    .shortcut(ShortcutAction::AddContainer)
                    .accel("Ctrl+O"),
                MenuItem::separator(),
                MenuItem::submenu(
                    "file.backup",
                    "menu.file.backup",
                    vec![
                        MenuItem::action("backup_create", "action.backup_create")
                            .icon("save")
                            .disabled("disabled.not_available"),
                        MenuItem::action("backup_restore", "action.backup_restore")
                            .icon("load")
                            .disabled("disabled.not_available"),
                    ],
                )
                .icon("save"),
                MenuItem::action("restart", "action.restart")
                    .icon("restart")
                    .accel("Ctrl+Shift+R")
                    .disabled("disabled.not_available"),
                MenuItem::action("exit", "action.exit")
                    .icon("exit")
                    .accel("Ctrl+Q"),
            ],
        );

        let settings = MenuItem::submenu(
            "settings",
            "menu.settings",
            vec![
                MenuItem::action("open_settings", "toolbar.settings")
                    .icon("settings")
                    .accel("Ctrl+P"),
                MenuItem::action("open_myjd", "action.myjdownloader")
                    .icon("logo/myjdownloader")
                    .accel("Ctrl+M"),
                MenuItem::separator(),
                MenuItem::inline_editor("inline_chunks", "menu.inline.chunks").icon("chunks"),
                MenuItem::inline_editor(
                    "inline_parallel_downloads",
                    "menu.inline.parallel_downloads",
                ),
                MenuItem::inline_editor(
                    "inline_parallel_downloads_per_host",
                    "menu.inline.parallel_downloads_per_host",
                ),
                MenuItem::inline_editor("inline_speed_limit", "menu.inline.speed_limit")
                    .icon("speed"),
            ],
        );

        let tools = MenuItem::submenu(
            "tools",
            "menu.tools",
            vec![
                MenuItem::submenu("tools.windows", "menu.tools.windows", Vec::new())
                    .icon("extension"),
            ],
        )
        .icon("extension");

        let help = MenuItem::submenu(
            "help",
            "menu.help",
            vec![
                MenuItem::action("knowledge", "action.online_help")
                    .icon("help")
                    .disabled("disabled.not_available"),
                MenuItem::action("log_send", "action.create_log")
                    .icon("log")
                    .disabled("disabled.not_available"),
                MenuItem::separator(),
                check_for_updates,
                MenuItem::action("latest_changes", "action.changelog")
                    .icon("changelog")
                    .disabled("disabled.not_available"),
                MenuItem::action("contribute", "action.contribute")
                    .icon("extension")
                    .disabled("disabled.not_available"),
                MenuItem::separator(),
                MenuItem::action("about_app", "action.about").icon("about"),
            ],
        );

        let captcha = MenuItem::submenu(
            "captcha_quick_settings",
            "menu.captcha_quick_settings",
            vec![
                MenuItem::action("captcha_mode", "menu.captcha.mode").icon("dialogOCR"),
                MenuItem::toggle("captcha_solver_services", "menu.captcha.solver_services")
                    .icon("ocr"),
                MenuItem::toggle(
                    "captcha_use_solver_accounts",
                    "menu.captcha.use_solver_accounts",
                )
                .icon("ocr"),
            ],
        )
        .icon("ocr");

        Self {
            menus: vec![file, settings, tools, help, captcha],
        }
    }

    /// Looks up a top-level menu by action id.
    #[must_use]
    pub fn menu(&self, action_id: &str) -> Option<&MenuItem> {
        self.menus.iter().find(|menu| menu.action_id == action_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::EngineState;

    #[test]
    fn title_tokens_format_and_refresh_flag() {
        assert!(pattern_has_speed_tokens(DEFAULT_TITLE_PATTERN));
        assert!(pattern_has_speed_tokens("x |#AVGSPEED|"));
        assert!(!pattern_has_speed_tokens("RDownloader |#TITLE|"));
        assert_eq!(title_refresh_secs(DEFAULT_TITLE_PATTERN), 1);
        assert_eq!(title_refresh_secs("RDownloader"), 0);

        let inputs = TitleInputs {
            title: "RDownloader",
            update_notify: "UPD",
            speed_bps: 0,
            avg_speed_bps: 2048,
            running_downloads: 3,
        };
        assert_eq!(
            format_title(DEFAULT_TITLE_PATTERN, &inputs),
            "RDownloader 0 B/s - 3"
        );
        assert_eq!(
            format_title(
                "|#TITLE| |#UPDATENOTIFY| |#SPEED| |#AVGSPEED| |#RUNNING_DOWNLOADS| |#OTHER|",
                &inputs
            ),
            "RDownloader UPD 0 B/s 2.00 KiB/s 3 |#OTHER|"
        );
    }

    #[test]
    fn window_title_reads_pattern_config_and_state() {
        let mut state = AppState::empty();
        assert_eq!(
            window_title_from_state(&state, 0, "update"),
            "RDownloader 0 B/s - 0"
        );
        state.config.insert(
            "gui.title_pattern".into(),
            serde_json::json!("X |#TITLE| |#SPEED|"),
        );
        state.status.engine = EngineState::Running;
        state.status.speed_bps = 1024;
        assert_eq!(
            window_title_from_state(&state, 0, "update"),
            "X RDownloader 1.00 KiB/s"
        );
        assert_eq!(title_refresh_secs(title_pattern(&state)), 1);
    }

    #[test]
    fn geometry_serde_roundtrip_and_partial_defaults() {
        let geometry = WindowGeometry {
            x: 120,
            y: 80,
            width: 1024,
            height: 700,
            maximized: true,
        };
        let value = geometry.to_config_value();
        assert_eq!(value["maximized"], serde_json::json!(true));
        assert_eq!(WindowGeometry::from_config_value(&value), Some(geometry));

        let partial: Value = serde_json::from_str(r#"{"x": 5, "width": 900}"#).expect("json");
        let parsed = WindowGeometry::from_config_value(&partial).expect("partial geometry");
        assert_eq!(parsed.x, 5);
        assert_eq!(parsed.width, 900);
        assert_eq!(parsed.height, DEFAULT_WINDOW_HEIGHT);
        assert!(!parsed.maximized);
        assert_eq!(
            WindowGeometry::from_config_value(&serde_json::json!("bad")),
            None
        );

        let mut state = AppState::empty();
        assert_eq!(
            WindowGeometry::from_state(&state),
            WindowGeometry::default()
        );
        state
            .config
            .insert("gui.window_geometry".into(), value.clone());
        assert_eq!(WindowGeometry::from_state(&state), geometry);
    }

    #[test]
    fn geometry_clamps_off_screen_and_enforces_min_size() {
        let work = Rect {
            x: 100,
            y: 50,
            width: 1000,
            height: 800,
        };
        let inside = WindowGeometry {
            x: 200,
            y: 100,
            width: 800,
            height: 600,
            maximized: false,
        };
        assert_eq!(inside.clamp_to_work_area(work), inside);

        let tiny_off_screen = WindowGeometry {
            x: -500,
            y: -500,
            width: 100,
            height: 100,
            maximized: false,
        };
        let clamped = tiny_off_screen.clamp_to_work_area(work);
        assert_eq!(
            clamped,
            WindowGeometry {
                x: 100,
                y: 50,
                width: MIN_WINDOW_WIDTH,
                height: MIN_WINDOW_HEIGHT,
                maximized: false,
            }
        );

        let off_bottom_right = WindowGeometry {
            x: 5000,
            y: 5000,
            width: 800,
            height: 600,
            maximized: true,
        };
        let clamped = off_bottom_right.clamp_to_work_area(work);
        assert_eq!((clamped.x, clamped.y), (300, 250));
        assert!(clamped.maximized);

        let small_work = Rect {
            x: 0,
            y: 0,
            width: 320,
            height: 200,
        };
        let clamped = WindowGeometry::default().clamp_to_work_area(small_work);
        assert_eq!((clamped.width, clamped.height), (320, 200));
        assert_eq!((clamped.x, clamped.y), (0, 0));
    }

    fn child_ids(menu: &MenuItem) -> Vec<&'static str> {
        menu.children
            .iter()
            .filter(|item| !item.is_separator())
            .map(|item| item.action_id)
            .collect()
    }

    fn child<'a>(menu: &'a MenuItem, action_id: &str) -> &'a MenuItem {
        menu.children
            .iter()
            .find(|item| item.action_id == action_id)
            .unwrap_or_else(|| panic!("missing child {action_id}"))
    }

    #[test]
    fn menu_bar_uses_legacy_top_level_order() {
        let bar = MenuBarModel::default();
        let ids: Vec<&str> = bar.menus.iter().map(|menu| menu.action_id).collect();
        assert_eq!(
            ids,
            vec![
                "file",
                "settings",
                "tools",
                "help",
                "captcha_quick_settings"
            ]
        );
        assert!(bar
            .menus
            .iter()
            .all(|menu| menu.kind == MenuItemKind::Submenu));
        let tools = bar.menu("tools").expect("tools menu");
        assert_eq!(child_ids(tools), vec!["tools.windows"]);
        assert_eq!(child(tools, "tools.windows").kind, MenuItemKind::Submenu);
        assert!(child(tools, "tools.windows").children.is_empty());
        assert!(bar.menu("help").is_some());
        assert!(bar.menu("missing").is_none());
    }

    #[test]
    fn file_menu_has_items_accelerators_and_backup_submenu() {
        let bar = MenuBarModel::default();
        let file = bar.menu("file").expect("file menu");
        assert_eq!(
            child_ids(file),
            vec![
                "add_links",
                "add_container",
                "file.backup",
                "restart",
                "exit"
            ]
        );
        let add_links = child(file, "add_links");
        assert_eq!(add_links.label_key, "action.analyse_links");
        assert_eq!(add_links.icon_key, Some("add"));
        assert_eq!(add_links.shortcut, Some(ShortcutAction::AddLinks));
        assert_eq!(add_links.accelerator, Some("Ctrl+L"));
        let add_container = child(file, "add_container");
        assert_eq!(add_container.shortcut, Some(ShortcutAction::AddContainer));
        assert_eq!(add_container.accelerator, Some("Ctrl+O"));
        assert_eq!(child(file, "restart").accelerator, Some("Ctrl+Shift+R"));
        assert_eq!(child(file, "exit").accelerator, Some("Ctrl+Q"));
        let restart = child(file, "restart");
        assert_eq!(restart.enabled_reason, Some("disabled.not_available"));
        let backup = child(file, "file.backup");
        assert_eq!(backup.kind, MenuItemKind::Submenu);
        assert_eq!(child_ids(backup), vec!["backup_create", "backup_restore"]);
        assert_eq!(backup.children.len(), 2);
        for id in ["backup_create", "backup_restore"] {
            assert_eq!(
                child(backup, id).enabled_reason,
                Some("disabled.not_available")
            );
        }
    }

    #[test]
    fn settings_menu_has_inline_editors_and_myjd_shortcut() {
        let bar = MenuBarModel::default();
        let settings = bar.menu("settings").expect("settings menu");
        assert_eq!(
            child_ids(settings),
            vec![
                "open_settings",
                "open_myjd",
                "inline_chunks",
                "inline_parallel_downloads",
                "inline_parallel_downloads_per_host",
                "inline_speed_limit"
            ]
        );
        assert_eq!(child(settings, "open_settings").accelerator, Some("Ctrl+P"));
        assert_eq!(child(settings, "open_myjd").accelerator, Some("Ctrl+M"));
        for id in [
            "inline_chunks",
            "inline_parallel_downloads",
            "inline_parallel_downloads_per_host",
            "inline_speed_limit",
        ] {
            assert_eq!(child(settings, id).kind, MenuItemKind::InlineEditor);
        }
    }

    #[test]
    fn about_menu_disables_update_check_with_reason() {
        let mut state = AppState::empty();
        let bar = MenuBarModel::from_state(&state);
        let help = bar.menu("help").expect("help menu");
        assert_eq!(
            child_ids(help),
            vec![
                "knowledge",
                "log_send",
                "check_for_updates",
                "latest_changes",
                "contribute",
                "about_app"
            ]
        );
        let update = child(help, "check_for_updates");
        assert_eq!(update.label_key, "action.find_updates");
        assert!(!update.is_enabled());
        assert_eq!(update.enabled_reason, Some("disabled.update_unavailable"));
        for id in ["knowledge", "log_send", "latest_changes", "contribute"] {
            assert_eq!(
                child(help, id).enabled_reason,
                Some("disabled.not_available")
            );
        }
        assert!(child(help, "about_app").is_enabled());
        assert!(help.children.iter().any(MenuItem::is_separator));

        state.status.update_available = true;
        let bar = MenuBarModel::from_state(&state);
        let update = child(bar.menu("help").expect("help menu"), "check_for_updates");
        assert!(update.is_enabled());
        assert_eq!(update.enabled_reason, None);
        assert_eq!(update.icon_key, Some("update"));
    }

    #[test]
    fn captcha_quick_settings_has_three_entries() {
        let bar = MenuBarModel::default();
        let captcha = bar.menu("captcha_quick_settings").expect("captcha menu");
        assert_eq!(captcha.label_key, "menu.captcha_quick_settings");
        assert_eq!(bar.menu("help").expect("help menu").label_key, "menu.help");
        assert_eq!(
            bar.menu("tools").expect("tools menu").label_key,
            "menu.tools"
        );
        assert_eq!(
            child_ids(captcha),
            vec![
                "captcha_mode",
                "captcha_solver_services",
                "captcha_use_solver_accounts"
            ]
        );
        assert_eq!(child(captcha, "captcha_mode").kind, MenuItemKind::Action);
        assert_eq!(
            child(captcha, "captcha_solver_services").kind,
            MenuItemKind::Toggle
        );
        assert_eq!(
            child(captcha, "captcha_use_solver_accounts").kind,
            MenuItemKind::Toggle
        );
        assert_eq!(child(captcha, "captcha_mode").icon_key, Some("dialogOCR"));
    }
}
