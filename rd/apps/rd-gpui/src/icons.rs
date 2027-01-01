//! Bundled icon keys, GPUI asset source and icon element helper.
//!
//! Icons are vendored from the legacy JDownloader icon themes into
//! `rd/assets/icons` and compiled in via [`rd_theme::BUNDLED_ICONS`]; runtime
//! code never reads the legacy checkout.

use rd_theme::{BundledIcon, ScaleFactor, BUNDLED_ICONS};

use crate::theme::UiTheme;

/// Role icon keys; values match the legacy `IconKey` asset names.
pub mod keys {
    // Tabs
    /// Downloads tab.
    pub const DOWNLOADS: &str = "download";
    /// Linkgrabber tab.
    pub const LINKGRABBER: &str = "linkgrabber";
    /// Settings tab and toolbar entry.
    pub const SETTINGS: &str = "settings";
    /// MyJD tab.
    pub const MYJD: &str = "logo/myjdownloader";

    // Toolbar
    /// Start / resume.
    pub const START: &str = "start";
    /// Pause.
    pub const PAUSE: &str = "media-playback-pause";
    /// Stop.
    pub const STOP: &str = "stop";
    /// Stop mark.
    pub const STOP_MARK: &str = "stopsign";
    /// Speed limiter toggle.
    pub const SPEED: &str = "speed";
    /// Clipboard monitoring toggle.
    pub const CLIPBOARD: &str = "clipboard";
    /// Reconnect.
    pub const RECONNECT: &str = "reconnect";
    /// Auto-reconnect toggle.
    pub const AUTO_RECONNECT: &str = "auto-reconnect";
    /// Update.
    pub const UPDATE: &str = "update";
    /// Open download folder.
    pub const FOLDER: &str = "folder_open";
    /// Silent mode toggle.
    pub const SILENT: &str = "silentmode";
    /// Global premium toggle.
    pub const PREMIUM: &str = "premium";
    /// Always-on-top toggle.
    pub const PIN: &str = "pinned";

    // Menu bar
    /// File menu.
    pub const FILE: &str = "file";
    /// Extensions menu.
    pub const EXTENSIONS: &str = "extension";
    /// About menu.
    pub const ABOUT: &str = "about";

    // Bottom action bars
    /// Add links.
    pub const ADD_LINKS: &str = "add";
    /// Add container.
    pub const ADD_CONTAINER: &str = "addContainer";
    /// Delete links.
    pub const DELETE: &str = "delete";
    /// Search field icon.
    pub const SEARCH: &str = "search";
    /// Quick filter toggle.
    pub const FILTER: &str = "filter";
    /// Linkgrabber sidebar toggle.
    pub const SIDEBAR: &str = "sidebar";
    /// Overview panel toggle.
    pub const OVERVIEW: &str = "list";
    /// Properties panel toggle.
    pub const PROPERTIES: &str = "document";
    /// Quick settings.
    pub const QUICK_SETTINGS: &str = "advancedConfig";
    /// Confirm selected links.
    pub const CONFIRM_SELECTED: &str = "confirmSelectedLinks";
    /// Confirm all / continue with all.
    pub const CONFIRM_ALL: &str = "confirmAll";
    /// Cleanup.
    pub const CLEANUP: &str = "remove_dupes";
    /// Clear list.
    pub const CLEAR: &str = "clear";
    /// Paste links.
    pub const PASTE: &str = "paste";

    // Table rows and states
    /// Closed package.
    pub const PACKAGE_CLOSED: &str = "package_closed";
    /// Expanded package.
    pub const PACKAGE_OPEN: &str = "package_open";
    /// Password protected / lock.
    pub const LOCK: &str = "lock";
    /// Close dialog / remove.
    pub const CLOSE: &str = "close";
    /// Cancel.
    pub const CANCEL: &str = "cancel";
    /// OK / success.
    pub const OK: &str = "ok";
    /// Error status.
    pub const ERROR: &str = "error";
    /// Warning status.
    pub const WARNING: &str = "warning";
    /// Info status.
    pub const INFO: &str = "info";
    /// Checked checkbox.
    pub const CHECKBOX_ON: &str = "checkbox_true";
    /// Unchecked checkbox.
    pub const CHECKBOX_OFF: &str = "checkbox_false";
}

/// Resolves the vendored asset for `key`, honoring the active icon set,
/// `standard` fallback and `final_`/`@2x` precedence.
pub fn bundled_icon(theme: &UiTheme, key: &str) -> Option<&'static BundledIcon> {
    BUNDLED_ICONS.resolve(theme.icon_set, key, ScaleFactor::ONE)
}

/// Rendering decision for an icon key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IconLookup {
    Asset(&'static BundledIcon),
    Placeholder,
}

fn lookup_icon(theme: &UiTheme, key: &str) -> IconLookup {
    if let Some(asset) = bundled_icon(theme, key) {
        return IconLookup::Asset(asset);
    }
    match alias_key(key).and_then(|alias| bundled_icon(theme, alias)) {
        Some(asset) => IconLookup::Asset(asset),
        None => IconLookup::Placeholder,
    }
}

/// Maps legacy icon names that are not vendored onto a vendored equivalent.
fn alias_key(key: &str) -> Option<&'static str> {
    Some(match key {
        "add_links" => keys::ADD_LINKS,
        "container" => keys::ADD_CONTAINER,
        "package" => keys::PACKAGE_CLOSED,
        "folder" => keys::FOLDER,
        "password" => keys::LOCK,
        "comment" => keys::PROPERTIES,
        "links" => keys::LINKGRABBER,
        "open_file" => keys::FILE,
        "toggle" => keys::CHECKBOX_ON,
        "skip" => keys::CANCEL,
        "force" => keys::START,
        "stopmark" => keys::STOP_MARK,
        "resume" => keys::START,
        "merge" => keys::ADD_CONTAINER,
        "checksum" => keys::OK,
        "dlc" => keys::FILE,
        "properties" => keys::PROPERTIES,
        "collapse" => keys::PACKAGE_CLOSED,
        "expand" => keys::PACKAGE_OPEN,
        "copy" => keys::PROPERTIES,
        "move_up" => "go-up",
        "move_down" => "go-down",
        "move_top" => "go-top",
        "move_bottom" => "go-bottom",
        "status_finished" => keys::OK,
        "status_failed" => keys::ERROR,
        "status_offline" => keys::ERROR,
        "status_captcha" => keys::WARNING,
        "status_ip_blocked" => keys::WARNING,
        "status_retry" => keys::RECONNECT,
        "status_plugin_defect" => keys::WARNING,
        "status_skipped" => keys::CANCEL,
        "status_running" => keys::DOWNLOADS,
        "status_waiting" => keys::INFO,
        "status_disabled" => keys::CHECKBOX_OFF,
        "status_unchecked" => keys::CHECKBOX_OFF,
        "status_unknown" => keys::INFO,
        _ => return None,
    })
}

/// Single-character fallback glyphs for legacy icons with no bundled asset.
fn glyph_fallback(key: &str) -> Option<&'static str> {
    Some(match key {
        "refresh" => "↻",
        "rename" | "edit" => "✎",
        "browser" => "↗",
        "priority" => "!",
        "chunks" => "≡",
        "move_up" => "▲",
        "move_down" => "▼",
        "move_top" => "⤒",
        "move_bottom" => "⤓",
        "reset" => "↺",
        "split" => "⑂",
        "contribute" => "♥",
        _ => return None,
    })
}

#[cfg(feature = "gpui-ui")]
mod gpui_render {
    use std::borrow::Cow;

    use gpui::prelude::*;
    use gpui::{div, img, px, svg, AnyElement, AssetSource, SharedString};

    use super::{glyph_fallback, lookup_icon, IconLookup};
    use crate::theme::UiTheme;

    /// Embedded asset source for `gpui_platform::application().with_assets(BundledAssets)`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct BundledAssets;

    impl AssetSource for BundledAssets {
        fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
            Ok(rd_theme::BUNDLED_ICONS
                .find_by_path(path)
                .map(|asset| Cow::Borrowed(asset.bytes)))
        }

        fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
            let prefix = path.trim_end_matches('/');
            Ok(rd_theme::BUNDLED_ICONS
                .entries()
                .iter()
                .filter(|asset| asset.asset_path.starts_with(prefix))
                .map(|asset| SharedString::new_static(asset.asset_path))
                .collect())
        }
    }

    fn gpui_color(color: rd_theme::Rgba) -> gpui::Rgba {
        gpui::rgba(
            (u32::from(color.r) << 24)
                | (u32::from(color.g) << 16)
                | (u32::from(color.b) << 8)
                | u32::from(color.a),
        )
    }

    /// Renders `key` at `size` logical pixels; unknown keys draw a visible
    /// placeholder box instead of panicking.
    pub fn icon(theme: &UiTheme, key: &str, size: f32) -> AnyElement {
        let size = if size.is_finite() && size > 0.0 {
            size
        } else {
            16.0
        };
        match lookup_icon(theme, key) {
            IconLookup::Asset(asset) => match asset.format {
                rd_theme::IconFormat::Svg => svg()
                    .data(asset.bytes)
                    .size(px(size))
                    .flex_none()
                    .text_color(gpui_color(theme.tokens.fg))
                    .into_any_element(),
                _ => img(SharedString::new_static(asset.asset_path))
                    .size(px(size))
                    .flex_none()
                    .into_any_element(),
            },
            IconLookup::Placeholder => match glyph_fallback(key) {
                Some(glyph) => div()
                    .size(px(size))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(gpui_color(theme.tokens.fg))
                    .child(SharedString::new_static(glyph))
                    .into_any_element(),
                None => div()
                    .size(px(size))
                    .flex_none()
                    .border_1()
                    .border_color(gpui_color(theme.tokens.disabled))
                    .bg(gpui_color(theme.tokens.row_alternate))
                    .into_any_element(),
            },
        }
    }
}

#[cfg(feature = "gpui-ui")]
pub use gpui_render::{icon, BundledAssets};

#[cfg(test)]
mod tests {
    use super::*;
    use rd_theme::{IconFormat, IconSet};

    const ROLE_KEYS: &[&str] = &[
        keys::DOWNLOADS,
        keys::LINKGRABBER,
        keys::SETTINGS,
        keys::MYJD,
        keys::START,
        keys::PAUSE,
        keys::STOP,
        keys::STOP_MARK,
        keys::SPEED,
        keys::CLIPBOARD,
        keys::RECONNECT,
        keys::AUTO_RECONNECT,
        keys::UPDATE,
        keys::FOLDER,
        keys::SILENT,
        keys::PREMIUM,
        keys::PIN,
        keys::FILE,
        keys::EXTENSIONS,
        keys::ABOUT,
        keys::ADD_LINKS,
        keys::ADD_CONTAINER,
        keys::DELETE,
        keys::SEARCH,
        keys::FILTER,
        keys::SIDEBAR,
        keys::OVERVIEW,
        keys::PROPERTIES,
        keys::QUICK_SETTINGS,
        keys::CONFIRM_SELECTED,
        keys::CONFIRM_ALL,
        keys::CLEANUP,
        keys::CLEAR,
        keys::PASTE,
        keys::PACKAGE_CLOSED,
        keys::PACKAGE_OPEN,
        keys::LOCK,
        keys::CLOSE,
        keys::CANCEL,
        keys::OK,
        keys::ERROR,
        keys::WARNING,
        keys::INFO,
        keys::CHECKBOX_ON,
        keys::CHECKBOX_OFF,
    ];

    #[test]
    fn every_role_key_is_vendored_for_each_set() {
        for set in [IconSet::Standard, IconSet::Flat, IconSet::Simple] {
            let mut theme = UiTheme::light();
            theme.icon_set = set;
            for key in ROLE_KEYS {
                let asset =
                    bundled_icon(&theme, key).unwrap_or_else(|| panic!("missing {set:?}/{key}"));
                if key == &keys::PIN && set != IconSet::Standard {
                    assert_eq!(
                        asset.set,
                        IconSet::Standard,
                        "pinned falls back to standard"
                    );
                } else {
                    assert_eq!(asset.set, set, "set mismatch for {key}");
                }
            }
        }
    }

    const REFERENCED_LEGACY_KEYS: &[&str] = &[
        "gui",
        "ocr",
        "dialogOCR",
        "extract",
        "packagizer",
        "plugin",
        "proxy_rotate",
        "backup",
        "server",
        "logo/myjdownloader",
        "home",
        "basicauth",
        "bubble",
        "extensionmanager",
        "minimize",
        "menu",
        "exit",
        "save",
        "package_new",
        "log",
        "help",
        "changelog",
        "chunks",
        "paralell",
        "batch",
        "trash",
        "edit",
        "browse",
        "split_packages",
        "skipped",
        "sort",
        "copy",
        "restart",
        "load",
        "resume",
        "reset",
        "undo",
        "remove_disabled",
        "remove_failed",
        "remove_ok",
        "remove_offline",
        "prio_2",
        "true",
        "false",
        "link",
        "folder",
        "go-up",
        "go-down",
        "go-top",
        "go-bottom",
    ];

    #[test]
    fn referenced_legacy_icons_are_vendored() {
        for set in [IconSet::Standard, IconSet::Flat, IconSet::Simple] {
            let mut theme = UiTheme::light();
            theme.icon_set = set;
            for key in REFERENCED_LEGACY_KEYS {
                let asset = bundled_icon(&theme, key)
                    .unwrap_or_else(|| panic!("missing legacy icon {set:?}/{key}"));
                assert_eq!(asset.set, set, "set mismatch for {key}");
                assert!(
                    matches!(lookup_icon(&theme, key), IconLookup::Asset(_)),
                    "lookup dropped {key}"
                );
            }
        }
    }

    #[test]
    fn missing_key_selects_placeholder_path() {
        let theme = UiTheme::light();
        assert_eq!(lookup_icon(&theme, "no-such-icon"), IconLookup::Placeholder);
        assert_eq!(glyph_fallback("move_top"), Some("⤒"));
        assert!(matches!(
            lookup_icon(&theme, "add_links"),
            IconLookup::Asset(_)
        ));
    }

    #[test]
    fn flat_and_simple_use_original_svg_assets() {
        for set in [IconSet::Flat, IconSet::Simple] {
            let mut theme = UiTheme::light();
            theme.icon_set = set;
            let asset = bundled_icon(&theme, keys::DOWNLOADS).expect("download icon");
            assert_eq!(asset.format, IconFormat::Svg);
        }
    }
}
