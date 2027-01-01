//! Built-in English translations for the core desktop UI.

use std::collections::HashMap;

use crate::LanguagePack;

/// Entries of the built-in English pack.
const BUILTIN_EN: &[(&str, &str)] = &[
    // Tabs.
    ("tab.downloads", "Downloads"),
    ("tab.linkgrabber", "Linkgrabber"),
    ("tab.settings", "Settings"),
    ("tab.myjd", "MyJD"),
    // Toolbar.
    ("toolbar.start", "Start Downloads"),
    ("toolbar.pause", "Pause Downloads"),
    ("toolbar.stop", "Stop Downloads"),
    ("toolbar.stop_mark", "Stop after current download"),
    ("toolbar.speed_limiter", "Speed Limiter"),
    ("toolbar.clipboard_monitor", "Clipboard Monitoring"),
    ("toolbar.reconnect", "Reconnect"),
    ("toolbar.auto_reconnect", "Auto Reconnect"),
    ("toolbar.update_check", "Check for Updates"),
    ("toolbar.open_download_folder", "Open Download Folder"),
    ("toolbar.silent_mode", "Silent Mode"),
    ("toolbar.global_premium", "Global Premium"),
    ("toolbar.always_on_top", "Always on Top"),
    ("toolbar.settings", "Settings"),
    // Actions and buttons.
    ("action.add_links", "Add Links"),
    ("action.add_container", "Add Container"),
    ("action.paste_links", "Paste Links"),
    ("action.continue_with_all", "Continue with all"),
    ("action.confirm", "Confirm"),
    ("action.delete", "Delete"),
    ("action.cancel", "Cancel"),
    ("action.ok", "OK"),
    ("action.apply", "Apply"),
    ("action.close", "Close"),
    ("action.cleanup", "Cleanup"),
    ("action.set_stop_mark", "Set Stop Mark"),
    ("action.force_download", "Force Download"),
    ("action.start", "Start"),
    ("action.pause", "Pause"),
    ("action.stop", "Stop"),
    ("action.auto_confirm", "Auto Confirm"),
    ("action.auto_start", "Auto Start"),
    ("action.properties", "Properties"),
    ("action.open", "Open"),
    ("action.open_folder", "Open in Folder"),
    ("action.copy_url", "Copy URL"),
    ("action.copy_urls", "Copy URLs"),
    ("action.rename", "Rename"),
    ("action.reset", "Reset"),
    // Settings sections.
    ("settings.section.general", "General"),
    ("settings.section.gui", "GUI"),
    ("settings.section.captcha", "Captcha"),
    ("settings.section.reconnect", "Reconnect"),
    ("settings.section.extraction", "Extraction"),
    ("settings.section.linkgrabber", "Linkgrabber & Filter"),
    ("settings.section.packagizer", "Packagizer"),
    ("settings.section.hoster", "Hoster / Accounts"),
    ("settings.section.plugins", "Plugins"),
    ("settings.section.proxy", "Proxy"),
    ("settings.section.advanced", "Advanced Settings"),
    ("settings.section.backup", "Backup"),
    ("settings.section.myjd", "MyJD"),
    ("settings.section.api", "API"),
    ("settings.section.extensions", "Extensions"),
    // Status labels.
    ("status.downloading", "Downloading"),
    ("status.waiting", "Waiting"),
    ("status.paused", "Paused"),
    ("status.finished", "Finished"),
    ("status.error", "Error"),
    ("status.offline", "Offline"),
    ("status.running", "Running"),
    ("status.connecting", "Connecting"),
    ("status.stopped", "Stopped"),
    ("status.queued", "Queued"),
    ("status.checking", "Checking"),
    ("status.extracting", "Extracting"),
    ("status.idle", "Idle"),
    // Dialogs.
    ("dialog.add_links.title", "Add Links"),
    (
        "dialog.add_links.description",
        "Enter links, URLs, websites, or any text below to analyse for downloadable files.",
    ),
    (
        "dialog.add_links.input_placeholder",
        "Enter links, URLs, websites, or any other text here...",
    ),
    ("dialog.add_links.packagename", "Package Name"),
    ("dialog.add_links.destination", "Download Destination"),
    ("dialog.add_links.analyse", "Start Analyse"),
    (
        "dialog.add_links.analysing",
        "Searching for Downloads in %s1...",
    ),
    ("dialog.add_links.found", "Downloads found: %s1"),
    (
        "dialog.add_links.validation_input",
        "Please enter URLs, links, websites, or plain text",
    ),
    (
        "dialog.add_links.validation_destination",
        "Please enter a valid Download Destination.",
    ),
    ("dialog.confirm.title", "Confirm"),
    ("dialog.error.title", "Error"),
    // Context menu common items.
    ("menu.start", "Start"),
    ("menu.pause", "Pause"),
    ("menu.stop", "Stop"),
    ("menu.force_download", "Force Download"),
    ("menu.set_stop_mark", "Set Stop Mark"),
    ("menu.reset", "Reset"),
    ("menu.delete", "Delete"),
    ("menu.delete_package", "Delete Package"),
    ("menu.copy_url", "Copy URL"),
    ("menu.copy_urls", "Copy URLs"),
    ("menu.open_folder", "Open Folder"),
    ("menu.properties", "Properties"),
    ("menu.rename", "Rename"),
    ("menu.priority", "Priority"),
    // Status bar.
    ("statusbar.downloads", "%s1 downloads"),
    ("statusbar.speed", "%s1/s"),
    ("statusbar.active", "Active: %s1"),
    // Error strings.
    ("error.network", "Network error"),
    ("error.timeout", "Connection timed out"),
    ("error.file_not_found", "File not found"),
    ("error.offline", "File is offline"),
    ("error.permission_denied", "Permission denied"),
    ("error.disk_full", "Not enough disk space"),
    ("error.cancelled", "Download cancelled"),
    ("error.captcha", "Captcha required"),
    ("error.plugin", "Plugin error"),
    ("error.account", "Account error"),
    ("error.unknown", "Unknown error"),
    ("error.detail", "%s1: %s2"),
];

/// Builds the built-in English pack containing the core UI keys.
pub fn builtin_english() -> LanguagePack {
    let entries: HashMap<String, String> = BUILTIN_EN
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    LanguagePack::from_entries("en", entries)
}
