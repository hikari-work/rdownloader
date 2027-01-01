//! Well-known `CrawledLink.properties` keys written by packagizer and crawler glue.

use rd_core::{CrawledLink, PackageInfo, Priority, RuleId};
use serde_json::Value;

/// Desired package info JSON (`PackageInfo`).
pub const DESIRED_PACKAGE_INFO: &str = "desiredPackageInfo";
/// Forced filename (`filename` action).
pub const FORCED_FILENAME: &str = "forcedFilename";
/// Link comment (`comment` action / `.crawljob`).
pub const COMMENT: &str = "comment";
/// Per-link chunk count.
pub const CHUNKS: &str = "chunks";
/// Link priority (legacy name string).
pub const PRIORITY: &str = "priority";
/// Desired package name mirror.
pub const PACKAGE_NAME: &str = "packageName";
/// Desired package key mirror.
pub const PACKAGE_KEY: &str = "packageKey";
/// Desired download folder mirror.
pub const DOWNLOAD_FOLDER: &str = "downloadFolder";
/// Auto-extraction toggle.
pub const AUTO_EXTRACT: &str = "autoExtract";
/// Move-to-download-list mode (`CONFIRM`, ...).
pub const MOVE_MODE: &str = "moveToDownloadlistMode";
/// Auto-confirm flag.
pub const AUTO_CONFIRM: &str = "autoConfirm";
/// Auto-start flag.
pub const AUTO_START: &str = "autoStart";
/// Forced-start flag.
pub const FORCED_AUTO_START: &str = "forcedAutoStart";
/// Matched packagizer rule ids (JSON array).
pub const MATCHED_RULES: &str = "matchedPackagizerRules";
/// Plugin-provided relative subfolder (`<jd:subfolderbyplugin/>`).
pub const SUBFOLDER_BY_PLUGIN: &str = "subfolderbyplugin";
/// Rule id that allowed/denied this link (user override marker).
pub const MATCHING_FILTER: &str = "matchingFilter";
/// Whether [`MATCHING_FILTER`] references an accept rule.
pub const MATCHING_FILTER_ACCEPT: &str = "matchingFilterAccept";

/// Reads a string property.
pub fn string_prop(link: &CrawledLink, key: &str) -> Option<String> {
    match link.properties.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

/// Reads a boolean property.
pub fn bool_prop(link: &CrawledLink, key: &str) -> Option<bool> {
    link.properties.get(key).and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

/// Reads an integer property.
pub fn i64_prop(link: &CrawledLink, key: &str) -> Option<i64> {
    link.properties.get(key).and_then(|v| match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

/// Builds the desired `PackageInfo` from link properties.
pub fn desired_package_info(link: &CrawledLink) -> PackageInfo {
    if let Some(value) = link.properties.get(DESIRED_PACKAGE_INFO) {
        if let Ok(info) = serde_json::from_value::<PackageInfo>(value.clone()) {
            return info;
        }
    }
    PackageInfo {
        name: string_prop(link, PACKAGE_NAME),
        package_key: string_prop(link, PACKAGE_KEY),
        download_folder: string_prop(link, DOWNLOAD_FOLDER),
        comment: string_prop(link, COMMENT),
        ..PackageInfo::default()
    }
}

/// Stores desired package info and mirrors its fields as flat properties.
pub fn set_desired_package_info(link: &mut CrawledLink, info: &PackageInfo) {
    if let Some(name) = &info.name {
        link.properties
            .insert(PACKAGE_NAME.to_owned(), Value::String(name.clone()));
    }
    if let Some(key) = &info.package_key {
        link.properties
            .insert(PACKAGE_KEY.to_owned(), Value::String(key.clone()));
    }
    if let Some(folder) = &info.download_folder {
        link.properties
            .insert(DOWNLOAD_FOLDER.to_owned(), Value::String(folder.clone()));
    }
    if let Some(comment) = &info.comment {
        link.properties
            .insert(COMMENT.to_owned(), Value::String(comment.clone()));
    }
    match serde_json::to_value(info) {
        Ok(v) => {
            link.properties.insert(DESIRED_PACKAGE_INFO.to_owned(), v);
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to encode desired package info");
        }
    }
}

/// Appends a matched packagizer rule id to the link and desired package info.
pub fn add_matched_rule(link: &mut CrawledLink, rule_id: &RuleId) {
    if rule_id.0.is_empty() {
        return;
    }
    let mut info = desired_package_info(link);
    let entry = info
        .extra
        .entry(MATCHED_RULES.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(items) = entry {
        if !items.iter().any(|v| v.as_str() == Some(rule_id.0.as_str())) {
            items.push(Value::String(rule_id.0.clone()));
        }
    } else {
        *entry = Value::Array(vec![Value::String(rule_id.0.clone())]);
    }
    set_desired_package_info(link, &info);
    let top = link
        .properties
        .entry(MATCHED_RULES.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(items) = top {
        if !items.iter().any(|v| v.as_str() == Some(rule_id.0.as_str())) {
            items.push(Value::String(rule_id.0.clone()));
        }
    } else {
        *top = Value::Array(vec![Value::String(rule_id.0.clone())]);
    }
}

/// Rule ids matched for this link, in application order.
pub fn matched_rules(link: &CrawledLink) -> Vec<RuleId> {
    link.properties
        .get(MATCHED_RULES)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(|s| RuleId(s.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// Priority stored on the link.
pub fn link_priority(link: &CrawledLink) -> Option<Priority> {
    let value = link.properties.get(PRIORITY)?;
    crate::packagizer::rule::parse_priority_value(value)
}
