//! Extra English UI keys merged into `rd-i18n`'s English pack at startup.
//!
//! Base keys (tabs, toolbar, main actions, settings sections, status labels)
//! already live in `rd-i18n::builtin_english`; this table fills the gaps for
//! table columns, dialogs, status bar indicators and settings fields.

use std::collections::HashMap;

use rd_i18n::{I18n, LanguagePack};

/// Additional English entries registered into the `en` pack.
pub const EXTRA_EN: &[(&str, &str)] = &[
    // Table columns.
    ("column.file", "File"),
    ("column.variant", "Variant"),
    ("column.part", "Part"),
    ("column.size", "Size"),
    ("column.hoster", "Hoster"),
    ("column.url", "URL"),
    ("column.connection", "Connection"),
    ("column.candidate_gateway", "Candidate Gateway"),
    ("column.candidate_account", "Candidate Account"),
    ("column.task", "Task"),
    ("column.remaining", "Remaining"),
    ("column.enabled_disabled", "Enabled"),
    ("column.added_date", "Added Date"),
    ("column.modified_date", "Modified Date"),
    ("column.finished_date", "Finished Date"),
    ("column.duration", "Duration"),
    ("column.speed", "Speed"),
    ("column.eta", "ETA"),
    ("column.loaded", "Loaded"),
    ("column.progress", "Progress"),
    ("column.priority", "Priority"),
    ("column.availability", "Availability"),
    ("column.download_folder", "Download Folder"),
    ("column.extract_to", "Extract To"),
    ("column.comment", "Comment"),
    ("column.link_id", "Link ID"),
    ("column.download_password", "Download Password"),
    ("column.checksum", "Checksum"),
    ("column.file_type", "File Type"),
    ("column.has_captcha", "Captcha"),
    ("column.captcha_attempts", "Captcha Attempts"),
    ("column.captcha_type", "Captcha Type"),
    ("column.expected_captcha_type", "Expected Captcha Type"),
    ("column.file_size", "File Size"),
    ("column.file_count", "File Count"),
    ("column.enabled_file_count", "Enabled File Count"),
    ("column.stop_sign", "Stop Sign"),
    ("column.index", "Index"),
    // Priority labels.
    ("priority.lowest", "Lowest"),
    ("priority.low", "Low"),
    ("priority.lower", "Lower"),
    ("priority.normal", "Normal"),
    ("priority.higher", "Higher"),
    ("priority.high", "High"),
    ("priority.highest", "Highest"),
    // Availability labels.
    ("availability.online", "Online"),
    ("availability.offline", "Offline"),
    ("availability.unchecked", "Unchecked"),
    ("availability.uncheckable", "Uncheckable"),
    // Additional actions.
    ("action.quick_settings", "Quick Settings"),
    ("action.search", "Search"),
    ("action.overview", "Overview"),
    ("action.quick_filter", "Quick Filter"),
    ("action.sidebar", "Sidebar"),
    ("action.link_filter", "Link Filter"),
    ("action.add_at_top", "Add at Top"),
    ("action.stop_auto_confirm", "Stop Auto Confirm"),
    ("action.confirm_selection", "Confirm Selected"),
    ("action.confirm_all", "Confirm All"),
    ("action.select_all", "Select All"),
    ("action.move_up", "Move Up"),
    ("action.move_down", "Move Down"),
    ("action.move_top", "Move to Top"),
    ("action.move_bottom", "Move to Bottom"),
    ("action.copy", "Copy"),
    ("action.cut", "Cut"),
    ("action.paste", "Paste"),
    ("action.refresh", "Refresh"),
    ("action.retry", "Retry"),
    ("action.block_hoster", "Block Hoster"),
    ("action.block_package", "Block Package"),
    ("action.block_all", "Block All"),
    ("action.stop_downloads", "Stop Downloads"),
    ("action.abort", "Abort"),
    ("action.skip_single", "Skip"),
    ("action.submit", "Submit"),
    ("action.rotate_left", "Rotate Left"),
    ("action.rotate_right", "Rotate Right"),
    ("action.greyscale", "Greyscale"),
    ("action.remove_click", "Remove Last Click"),
    ("action.connect", "Connect"),
    ("action.disconnect", "Disconnect"),
    ("action.reset_default", "Reset to Default"),
    ("action.open_in_browser", "Open in Browser"),
    ("action.url_editor", "URL Editor"),
    ("action.set_download_folder", "Set Download Folder"),
    ("action.set_download_password", "Set Download Password"),
    ("action.set_comment", "Set Comment"),
    ("action.check_status", "Check Status"),
    ("action.resume", "Resume"),
    ("action.split_by_host", "Split Packages by Host"),
    ("action.merge_to_package", "Merge to Package"),
    ("action.create_dlc", "Create DLC"),
    ("action.collapse", "Collapse"),
    ("action.expand", "Expand"),
    ("quick_filter.all", "All"),
    ("quick_filter.running", "Running"),
    ("quick_filter.finished", "Finished"),
    ("quick_filter.failed", "Failed"),
    ("quick_filter.skipped", "Skipped"),
    ("quick_filter.captcha", "Captcha"),
    // Disabled reasons.
    ("disabled.no_running_downloads", "No running downloads"),
    ("disabled.no_downloads_to_start", "No downloads to start"),
    ("disabled.no_active_downloads", "No active downloads"),
    ("disabled.nothing_selected", "Nothing selected"),
    ("disabled.empty_list", "List is empty"),
    ("disabled.no_linkgrabber_links", "No links in Linkgrabber"),
    (
        "disabled.captcha_empty_answer",
        "Enter the captcha answer first",
    ),
    ("disabled.captcha_expired", "Captcha timed out"),
    ("disabled.delete_selection_empty", "Select links to delete"),
    // Empty and loading states.
    ("empty.downloads.title", "No downloads yet"),
    (
        "empty.downloads.hint",
        "Add links in Linkgrabber and confirm them to start downloading.",
    ),
    ("empty.linkgrabber.title", "Linkgrabber is empty"),
    (
        "empty.linkgrabber.hint",
        "Add links, paste from the clipboard, or drop files here to collect downloads.",
    ),
    ("empty.search", "No rows match the current filter."),
    ("state.loading", "Loading download list..."),
    ("state.error", "Could not load data from the host."),
    // Search field.
    ("search.placeholder", "Search"),
    ("search.category.filename", "Filename"),
    ("search.category.filepath", "File Path"),
    ("search.category.hoster", "Hoster"),
    ("search.category.package", "Package"),
    ("search.category.comment", "Comment"),
    ("search.category.comment_package", "Package Comment"),
    ("search.category.status", "Status"),
    ("search.mode.plain", "Text"),
    ("search.mode.regex", "Regex"),
    ("search.mode.wildcard", "Wildcard"),
    ("search.history.empty", "No recent searches"),
    ("search.invalid_pattern", "Invalid regular expression"),
    // Status bar indicators.
    ("statusbar.crawler", "Crawler: %s1"),
    ("statusbar.linkcheck", "Link check: %s1"),
    ("statusbar.captcha", "Captcha: %s1"),
    ("statusbar.skipped", "Skipped: %s1"),
    ("statusbar.auto_confirm", "Auto-confirm in %s1"),
    ("statusbar.reconnect", "Reconnecting"),
    ("statusbar.premium", "Premium: %s1"),
    ("statusbar.idle_linkgrabber", "Idle"),
    // Linkgrabber.
    ("linkgrabber.sidebar.extensions", "File Types"),
    ("linkgrabber.sidebar.hosters", "Hosters"),
    ("linkgrabber.sidebar.exceptions", "Exceptions"),
    ("linkgrabber.sidebar.empty", "No filters available"),
    (
        "linkgrabber.crawling",
        "Collecting links: %s1 job(s) running",
    ),
    // Add Links dialog fields.
    ("dialog.add_links.archive_password", "Archive Password"),
    ("dialog.add_links.download_password", "Download Password"),
    ("dialog.add_links.priority", "Priority"),
    ("dialog.add_links.comment", "Comment"),
    (
        "dialog.add_links.extract",
        "Extract archives after download",
    ),
    ("dialog.add_links.deep_analyse", "Deep link analysis"),
    (
        "dialog.add_links.overwrite_packagizer",
        "Overwrite Packagizer results",
    ),
    // Captcha dialog.
    ("dialog.captcha.title", "Captcha Required"),
    ("dialog.captcha.hoster", "Hoster: %s1"),
    ("dialog.captcha.answer", "Answer"),
    ("dialog.captcha.clicks", "Placed clicks: %s1"),
    ("dialog.captcha.countdown", "Time left: %s1"),
    (
        "dialog.captcha.no_image",
        "Captcha image is not available yet.",
    ),
    // File-exists dialog.
    ("dialog.file_exists.title", "File Already Exists"),
    ("dialog.file_exists.message", "%s1 already exists in %s2."),
    ("dialog.file_exists.overwrite", "Overwrite"),
    ("dialog.file_exists.rename", "Rename"),
    ("dialog.file_exists.skip", "Skip"),
    (
        "dialog.file_exists.apply_to_all",
        "Apply to all files in this job",
    ),
    // Confirm delete dialog.
    ("dialog.confirm_delete.title", "Delete Links"),
    (
        "dialog.confirm_delete.message",
        "Delete %s1 selected link(s)?",
    ),
    (
        "dialog.confirm_delete.delete_files",
        "Also move downloaded files to trash",
    ),
    ("dialog.confirm_delete.dont_ask_again", "Do not ask again"),
    (
        "dialog.confirm_delete.final_selection",
        "Final selection delete (removes files)",
    ),
    // General settings fields.
    (
        "settings.general.max_simultaneous",
        "Max simultaneous downloads",
    ),
    ("settings.general.max_forced", "Max forced downloads"),
    (
        "settings.general.max_per_host",
        "Max simultaneous downloads per host",
    ),
    ("settings.general.max_chunks", "Max chunks per file"),
    ("settings.general.max_retries", "Max plugin retries"),
    (
        "settings.general.forced_free_space",
        "Forced free disk space",
    ),
    ("settings.general.speed_limit", "Download speed limit"),
    ("settings.general.pause_speed", "Pause speed"),
    ("settings.general.linkcheck_threads", "Link check threads"),
    ("settings.general.crawler_threads", "Crawler threads"),
    ("settings.general.if_file_exists", "If file exists"),
    (
        "settings.general.download_folder",
        "Default download folder",
    ),
    ("settings.general.ip_check", "IP check URL"),
    ("settings.validation.out_of_range", "Value is out of range"),
    ("settings.validation.invalid_value", "Invalid value"),
    ("if_file_exists.overwrite", "Overwrite"),
    ("if_file_exists.skip", "Skip"),
    ("if_file_exists.auto_rename", "Auto rename"),
    ("if_file_exists.ask", "Ask for each file"),
    // MyJD.
    ("myjd.email", "Email"),
    ("myjd.password", "Password"),
    ("myjd.device_name", "Device Name"),
    ("myjd.auto_connect", "Auto Connect"),
    ("myjd.direct_connect_mode", "Direct Connect Mode"),
    ("myjd.direct.none", "None"),
    ("myjd.direct.lan", "LAN"),
    ("myjd.direct.lan_wan_manual", "LAN / WAN (manual)"),
    ("myjd.direct.lan_wan_upnp", "LAN / WAN (UPnP)"),
    ("myjd.local_port", "Local Port"),
    ("myjd.remote_port", "Remote Port"),
    ("myjd.status", "Status"),
    ("myjd.status.disconnected", "Disconnected"),
    ("myjd.status.connecting", "Connecting"),
    ("myjd.status.connected", "Connected"),
    ("myjd.status.error", "Connection error"),
    ("myjd.validation.email", "Enter a valid email address."),
    ("myjd.validation.password", "Enter your password."),
    ("myjd.validation.device", "Enter a device name."),
    ("myjd.validation.port", "Port must be between 1 and 65535."),
    // Overview panel.
    ("overview.links", "Links: %s1"),
    ("overview.loaded", "Loaded: %s1"),
    ("overview.speed", "Speed: %s1"),
    // Window title.
    ("window.title", "RDownloader"),
    ("window.title.speed", "%s1/s"),
    ("window.reset_geometry", "Reset Window Geometry"),
    // Shortcut descriptions.
    ("action.next_tab", "Next Tab"),
    ("action.prev_tab", "Previous Tab"),
    ("action.close_tab", "Close Tab"),
    ("action.escape", "Close Popup or Clear Search"),
    ("action.toggle_enabled", "Toggle Enabled"),
    ("action.select_up", "Select Up"),
    ("action.select_down", "Select Down"),
    ("action.reset_window", "Reset Window Geometry"),
    ("action.delete_history_entry", "Remove History Entry"),
    ("action.select_tab", "Switch Tab"),
    ("action.accept", "Accept"),
];

/// Registers the extra English keys into `i18n`.
pub fn register(i18n: &mut I18n) {
    let entries: HashMap<String, String> = EXTRA_EN
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    i18n.register_pack(LanguagePack::from_entries("en", entries));
}

/// Builds an `I18n` service with the built-in pack plus the extra UI keys.
pub fn i18n() -> I18n {
    let mut i18n = I18n::new();
    register(&mut i18n);
    i18n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_keys_resolve_to_text() {
        let i18n = i18n();
        for (key, expected) in EXTRA_EN {
            assert_eq!(i18n.t(key), *expected, "key {key}");
        }
        assert_eq!(i18n.t("tab.downloads"), "Downloads");
        assert_eq!(i18n.t("action.add_links"), "Add Links");
    }
}
