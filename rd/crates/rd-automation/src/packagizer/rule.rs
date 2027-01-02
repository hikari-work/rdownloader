//! Packagizer/filter rule model and the shared regex pattern engine (docs 13 §2).

use std::collections::BTreeMap;

use rd_core::{
    LinkFilterRule as CoreLinkFilterRule, LinkOrigin, PackagizerRule as CorePackagizerRule,
    Priority, RuleId,
};
use regex::{Regex, RegexBuilder};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

/// RegexMatchType: how a pattern is applied (docs 13 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MatchType {
    #[default]
    #[serde(alias = "contains", alias = "Contains")]
    Contains,
    #[serde(alias = "equals", alias = "Equals")]
    Equals,
    #[serde(alias = "contains_not", alias = "containsNot")]
    ContainsNot,
    #[serde(alias = "equals_not", alias = "equalsNot")]
    EqualsNot,
}

impl MatchType {
    /// True for the negated variants.
    pub fn is_inverted(self) -> bool {
        matches!(self, Self::ContainsNot | Self::EqualsNot)
    }

    /// True when the whole value must match (`EQUALS`/`EQUALS_NOT`).
    pub fn is_equals(self) -> bool {
        matches!(self, Self::Equals | Self::EqualsNot)
    }
}

/// MatchAlways toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BooleanFilter {
    #[serde(default)]
    pub enabled: bool,
}

/// Shared regex condition (docs 13 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegexFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "match_type")]
    pub match_type: MatchType,
    #[serde(default, alias = "pattern", deserialize_with = "null_as_empty_string")]
    pub regex: String,
    #[serde(default, alias = "use_regex")]
    pub use_regex: bool,
}

/// Filesize range match type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SizeMatchType {
    #[default]
    #[serde(alias = "between")]
    Between,
    #[serde(alias = "not_between")]
    NotBetween,
}

/// Filesize condition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesizeFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub from: i64,
    #[serde(default)]
    pub to: i64,
    #[serde(default, alias = "match_type")]
    pub match_type: SizeMatchType,
}

/// Filetype category match type (`IS` / `IS_NOT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TypeMatchType {
    #[default]
    #[serde(rename = "IS", alias = "is")]
    Is,
    #[serde(rename = "IS_NOT", alias = "ISNOT", alias = "is_not", alias = "isnot")]
    IsNot,
}

/// Filetype category condition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FiletypeFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "match_type")]
    pub match_type: TypeMatchType,
    #[serde(default, alias = "hashEnabled", alias = "hash_enabled")]
    pub hash: bool,
    #[serde(default, alias = "videoFilesEnabled", alias = "video_enabled")]
    pub video: bool,
    #[serde(
        default,
        alias = "archives",
        alias = "archivesEnabled",
        alias = "archive_enabled"
    )]
    pub archive: bool,
    #[serde(default, alias = "audioFilesEnabled", alias = "audio_enabled")]
    pub audio: bool,
    #[serde(
        default,
        alias = "images",
        alias = "imagesEnabled",
        alias = "image_enabled"
    )]
    pub image: bool,
    #[serde(default, alias = "docFilesEnabled", alias = "doc_enabled")]
    pub doc: bool,
    #[serde(default, alias = "subFilesEnabled", alias = "sub_enabled")]
    pub sub: bool,
    #[serde(default, alias = "exeFilesEnabled", alias = "exe_enabled")]
    pub exe: bool,
    #[serde(default, deserialize_with = "null_as_empty_string")]
    pub customs: String,
    #[serde(default, alias = "use_regex")]
    pub use_regex: bool,
}

/// `IS` / `ISNOT` match type used by origin, online and plugin status filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FilterMatchType {
    #[default]
    #[serde(rename = "IS", alias = "is")]
    Is,
    #[serde(rename = "ISNOT", alias = "IS_NOT", alias = "isnot", alias = "is_not")]
    IsNot,
}

/// Origin condition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OriginFilter {
    pub enabled: bool,
    pub origins: Vec<LinkOrigin>,
    pub match_type: FilterMatchType,
}

impl Serialize for OriginFilter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("enabled", &self.enabled)?;
        map.serialize_entry("origins", &self.origins)?;
        map.serialize_entry("matchType", &self.match_type)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for OriginFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        OriginFilter::from_map(&mut map).map_err(serde::de::Error::custom)
    }
}

impl OriginFilter {
    fn from_map(map: &mut Map<String, Value>) -> Result<Self, String> {
        let enabled = take_bool(map, &["enabled"])?.unwrap_or(false);
        let match_type = take_enum(map, &["matchType", "match_type"])?.unwrap_or_default();
        let origins = match take_raw(map, &["origins"]) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|v| v.as_str().and_then(parse_origin))
                .collect(),
            Some(Value::String(s)) => parse_origin(&s).into_iter().collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            enabled,
            origins,
            match_type,
        })
    }
}

/// Parses a legacy/current `LinkOrigin` name.
pub(crate) fn parse_origin(raw: &str) -> Option<LinkOrigin> {
    let s = raw.trim().to_ascii_uppercase();
    match s.as_str() {
        "ADD_LINKS_DIALOG" => Some(LinkOrigin::AddLinksDialog),
        "CLIPBOARD" => Some(LinkOrigin::Clipboard),
        "ADD_CONTAINER_ACTION" => Some(LinkOrigin::AddContainerAction),
        "START_PARAMETER" => Some(LinkOrigin::StartParameter),
        "MAC_DOCK" | "MACDOCK" => Some(LinkOrigin::MacDock),
        "MYJD" | "MY_JD" => Some(LinkOrigin::MyJd),
        "CNL" => Some(LinkOrigin::Cnl),
        "FLASHGOT" => Some(LinkOrigin::FlashGot),
        "TOOLBAR" => Some(LinkOrigin::Toolbar),
        "DRAG_DROP_ACTION" => Some(LinkOrigin::DragDropAction),
        "PASTE_LINKS_ACTION" => Some(LinkOrigin::PasteLinksAction),
        "DOWNLOADED_CONTAINER" => Some(LinkOrigin::DownloadedContainer),
        "EXTENSION" => Some(LinkOrigin::Extension),
        _ => None,
    }
}

/// Online availability value used by `OnlineStatusFilter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OnlineStatus {
    #[serde(alias = "uncheckable", alias = "UNKNOWN")]
    Uncheckable,
    #[serde(alias = "online")]
    Online,
    #[serde(alias = "offline")]
    Offline,
}

/// Online status condition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnlineStatusFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "match_type")]
    pub match_type: FilterMatchType,
    #[serde(default)]
    pub online_status: Option<OnlineStatus>,
}

/// Plugin capability values used by `PluginStatusFilter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginStatus {
    #[serde(alias = "premium")]
    Premium,
    #[serde(alias = "account")]
    Account,
    #[serde(alias = "account_any", alias = "AccountAny", alias = "ACCOUNTANY")]
    AccountAny,
    #[serde(alias = "autocaptcha")]
    Autocaptcha,
    #[serde(
        alias = "no_direct_http",
        alias = "NoDirectHTTP",
        alias = "NODIRECTHTTP"
    )]
    NoDirectHttp,
}

/// Plugin status condition.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginStatusFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "match_type")]
    pub match_type: FilterMatchType,
    #[serde(default)]
    pub plugin_status: Option<PluginStatus>,
}

/// `IS_TRUE` / `IS_FALSE` boolean condition match type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BooleanMatchType {
    #[default]
    #[serde(alias = "is_true", alias = "IsTrue")]
    IsTrue,
    #[serde(alias = "is_false", alias = "IsFalse")]
    IsFalse,
}

/// Link enabled / dupe boolean condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BooleanStatusFilter {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "match_type")]
    pub match_type: BooleanMatchType,
}

/// Shared condition set for packagizer and link filter rules (docs 13 §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleCondition {
    #[serde(rename = "matchAlwaysFilter", skip_serializing_if = "Option::is_none")]
    pub match_always: Option<BooleanFilter>,
    #[serde(rename = "filenameFilter")]
    pub filename: RegexFilter,
    #[serde(rename = "packagenameFilter")]
    pub package_name: RegexFilter,
    #[serde(rename = "commentFilter")]
    pub comment: RegexFilter,
    #[serde(rename = "hosterURLFilter")]
    pub hoster_url: RegexFilter,
    #[serde(rename = "sourceURLFilter")]
    pub source_url: RegexFilter,
    #[serde(rename = "filesizeFilter")]
    pub filesize: FilesizeFilter,
    #[serde(rename = "filetypeFilter")]
    pub filetype: FiletypeFilter,
    #[serde(rename = "originFilter")]
    pub origin: OriginFilter,
    #[serde(rename = "onlineStatusFilter")]
    pub online_status: OnlineStatusFilter,
    #[serde(rename = "pluginStatusFilter")]
    pub plugin_status: PluginStatusFilter,
    #[serde(rename = "linkEnabledFilter")]
    pub link_enabled: BooleanStatusFilter,
    #[serde(rename = "downloadListDupeFilter")]
    pub dl_dupe: BooleanStatusFilter,
    #[serde(rename = "linkgrabberDupeFilter")]
    pub lg_dupe: BooleanStatusFilter,
}

impl RuleCondition {
    /// True when no condition is enabled.
    pub fn is_empty(&self) -> bool {
        !(self.match_always.map(|f| f.enabled).unwrap_or(false)
            || self.filename.enabled
            || self.package_name.enabled
            || self.comment.enabled
            || self.hoster_url.enabled
            || self.source_url.enabled
            || self.filesize.enabled
            || self.filetype.enabled
            || self.origin.enabled
            || self.online_status.enabled
            || self.plugin_status.enabled
            || self.link_enabled.enabled
            || self.dl_dupe.enabled
            || self.lg_dupe.enabled)
    }

    fn from_map(map: &mut Map<String, Value>) -> Result<Self, String> {
        let match_always = match take_raw(
            map,
            &[
                "matchAlwaysFilter",
                "matchAlways",
                "match_always_filter",
                "match_always",
            ],
        ) {
            Some(Value::Bool(enabled)) => Some(BooleanFilter { enabled }),
            Some(value) => {
                Some(serde_json::from_value(value).map_err(|e| format!("matchAlwaysFilter: {e}"))?)
            }
            None => None,
        };
        let mut cond = RuleCondition {
            match_always,
            filename: take_or_default(map, &["filenameFilter", "filename"])?,
            package_name: take_or_default(
                map,
                &[
                    "packagenameFilter",
                    "packageNameFilter",
                    "packagename",
                    "packageName",
                    "package_name_filter",
                ],
            )?,
            comment: take_or_default(map, &["commentFilter", "comment"])?,
            hoster_url: take_or_default(
                map,
                &[
                    "hosterURLFilter",
                    "hosterUrlFilter",
                    "hosterurl",
                    "hoster_url",
                ],
            )?,
            source_url: take_or_default(
                map,
                &[
                    "sourceURLFilter",
                    "sourceUrlFilter",
                    "sourceurl",
                    "source_url",
                ],
            )?,
            filesize: take_or_default(map, &["filesizeFilter", "fileSizeFilter", "filesize"])?,
            filetype: take_or_default(map, &["filetypeFilter", "fileTypeFilter", "filetype"])?,
            origin: take_or_default(map, &["originFilter", "origin"])?,
            online_status: take_or_default(
                map,
                &["onlineStatusFilter", "online_status_filter", "onlineStatus"],
            )?,
            plugin_status: take_or_default(
                map,
                &["pluginStatusFilter", "plugin_status_filter", "pluginStatus"],
            )?,
            link_enabled: take_or_default(
                map,
                &["linkEnabledFilter", "link_enabled_filter", "linkEnabled"],
            )?,
            dl_dupe: take_or_default(
                map,
                &[
                    "downloadListDupeFilter",
                    "download_list_dupe_filter",
                    "dlDupeFilter",
                ],
            )?,
            lg_dupe: take_or_default(
                map,
                &[
                    "linkgrabberDupeFilter",
                    "linkgrabber_dupe_filter",
                    "lgDupeFilter",
                ],
            )?,
        };
        // Legacy combined conditionFilter -> dedicated boolean filters (`_migrateLegacyFilters`).
        if let Some(value) = take_raw(map, &["conditionFilter", "condition_filter"]) {
            migrate_legacy_condition_filter(&mut cond, &value);
        }
        Ok(cond)
    }
}

impl<'de> Deserialize<'de> for RuleCondition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        Self::from_map(&mut map).map_err(serde::de::Error::custom)
    }
}

fn migrate_legacy_condition_filter(cond: &mut RuleCondition, value: &Value) {
    let Some(obj) = value.as_object() else {
        return;
    };
    let enabled = obj.get("enabled").and_then(as_bool).unwrap_or(false);
    if !enabled {
        return;
    }
    let match_type = match obj.get("matchType").and_then(Value::as_str) {
        Some(s) if s.eq_ignore_ascii_case("IS_FALSE") => BooleanMatchType::IsFalse,
        _ => BooleanMatchType::IsTrue,
    };
    let Some(conditions) = obj.get("conditions").and_then(Value::as_array) else {
        return;
    };
    for item in conditions {
        match item.as_str().map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("DOWNLOAD_LIST_DUPE") => {
                cond.dl_dupe = BooleanStatusFilter {
                    enabled: true,
                    match_type,
                };
            }
            Some("IS_ENABLED") => {
                cond.link_enabled = BooleanStatusFilter {
                    enabled: true,
                    match_type,
                };
            }
            _ => {}
        }
    }
}

/// Behaviour after a crawled link is moved to the download list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MoveToDownloadlistMode {
    #[serde(alias = "confirm")]
    Confirm,
    #[serde(alias = "confirm_and_start")]
    ConfirmAndStart,
    #[serde(alias = "confirm_and_start_forced")]
    ConfirmAndStartForced,
}

/// Packagizer rule actions (docs 13 §2.1); `None` means no change.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackagizerActions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moveto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rename: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "priority_serde::serialize"
    )]
    pub priority: Option<Priority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunks: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_extraction: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub move_to_downloadlist_mode: Option<MoveToDownloadlistMode>,
    #[serde(default)]
    pub stop_after_this_rule: bool,
}

impl PackagizerActions {
    /// True when no action field is set (besides stop flag).
    pub fn is_empty(&self) -> bool {
        self.download_destination.is_none()
            && self.filename.is_none()
            && self.package_name.is_none()
            && self.package_key.is_none()
            && self.comment.is_none()
            && self.moveto.is_none()
            && self.rename.is_none()
            && self.priority.is_none()
            && self.chunks.is_none()
            && self.link_enabled.is_none()
            && self.auto_extraction.is_none()
            && self.move_to_downloadlist_mode.is_none()
    }

    fn from_map(map: &mut Map<String, Value>) -> Result<Self, String> {
        let download_destination = take_str(map, &["downloadDestination", "download_destination"])?;
        let filename = take_str(map, &["filename"])?;
        let package_name = take_str(map, &["packageName", "package_name"])?;
        let package_key = take_str(map, &["packageKey", "package_key"])?;
        let comment = take_str(map, &["comment"])?;
        let moveto = take_str(map, &["moveto", "moveTo", "move_to"])?;
        let rename = take_str(map, &["rename"])?;
        let priority = match take_raw(map, &["priority"]) {
            Some(v) => parse_priority_value(&v),
            None => None,
        };
        let chunks = match take_raw(map, &["chunks"]) {
            Some(Value::Number(n)) => n.as_i64().map(|v| v as i32),
            Some(Value::String(s)) => s.trim().parse::<i32>().ok(),
            _ => None,
        };
        let link_enabled = take_opt_bool(map, &["linkEnabled", "link_enabled"])?;
        let auto_extraction = take_opt_bool(
            map,
            &[
                "autoExtractionEnabled",
                "autoExtraction",
                "auto_extraction_enabled",
                "auto_extraction",
            ],
        )?;
        let move_to_downloadlist_mode = match take_raw(
            map,
            &["moveToDownloadlistMode", "move_to_downloadlist_mode"],
        ) {
            Some(Value::String(s)) => parse_move_mode(&s),
            _ => None,
        };
        let stop_after_this_rule =
            take_bool(map, &["stopAfterThisRule", "stop_after_this_rule"])?.unwrap_or(false);
        let mut actions = PackagizerActions {
            download_destination,
            filename,
            package_name,
            package_key,
            comment,
            moveto,
            rename,
            priority,
            chunks,
            link_enabled,
            auto_extraction,
            move_to_downloadlist_mode,
            stop_after_this_rule,
        };
        // Legacy auto flags migrate into moveToDownloadlistMode.
        let auto_add = take_opt_bool(map, &["autoAddEnabled", "auto_add_enabled"])?;
        let auto_start = take_opt_bool(map, &["autoStartEnabled", "auto_start_enabled"])?;
        let auto_forced = take_opt_bool(
            map,
            &["autoForcedStartEnabled", "auto_forced_start_enabled"],
        )?;
        if (auto_add.is_some() || auto_start.is_some() || auto_forced.is_some())
            && actions.move_to_downloadlist_mode.is_none()
        {
            actions.move_to_downloadlist_mode = if auto_forced == Some(true) {
                Some(MoveToDownloadlistMode::ConfirmAndStartForced)
            } else if auto_start == Some(true) {
                Some(MoveToDownloadlistMode::ConfirmAndStart)
            } else if auto_add == Some(true) {
                Some(MoveToDownloadlistMode::Confirm)
            } else {
                None
            };
        }
        Ok(actions)
    }
}

impl<'de> Deserialize<'de> for PackagizerActions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(deserializer)?;
        Self::from_map(&mut map).map_err(serde::de::Error::custom)
    }
}

fn parse_move_mode(raw: &str) -> Option<MoveToDownloadlistMode> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CONFIRM" => Some(MoveToDownloadlistMode::Confirm),
        "CONFIRM_AND_START" => Some(MoveToDownloadlistMode::ConfirmAndStart),
        "CONFIRM_AND_START_FORCED" => Some(MoveToDownloadlistMode::ConfirmAndStartForced),
        _ => None,
    }
}

/// Packagizer rule (docs 13 §2.1, domain 04 §4.6).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackagizerRule {
    #[serde(default)]
    pub id: RuleId,
    #[serde(default)]
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub static_rule: bool,
    #[serde(default)]
    pub broken: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_url: Option<String>,
    #[serde(default)]
    pub order: i32,
    #[serde(flatten)]
    pub conditions: RuleCondition,
    #[serde(flatten)]
    pub actions: PackagizerActions,
}

impl Default for PackagizerRule {
    fn default() -> Self {
        Self {
            id: RuleId::default(),
            name: String::new(),
            enabled: true,
            created: 0,
            static_rule: false,
            broken: false,
            icon_key: None,
            test_url: None,
            order: 0,
            conditions: RuleCondition::default(),
            actions: PackagizerActions::default(),
        }
    }
}

impl<'de> Deserialize<'de> for PackagizerRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let build = || -> Result<Self, String> {
            let mut map =
                Map::<String, Value>::deserialize(deserializer).map_err(|e| e.to_string())?;
            if let Some(Value::Object(nested)) = map.remove("actions") {
                for (key, value) in nested {
                    map.entry(key).or_insert(value);
                }
            }
            let id = take_rule_id(&mut map)?;
            let name = take_str(&mut map, &["name"])?.unwrap_or_default();
            let enabled = take_bool(&mut map, &["enabled"])?.unwrap_or(true);
            let created = take_i64(&mut map, &["created"])?.unwrap_or(0);
            let static_rule = take_bool(&mut map, &["staticRule", "static_rule"])?.unwrap_or(false);
            let broken = take_bool(&mut map, &["broken"])?.unwrap_or(false);
            let icon_key = take_str(&mut map, &["iconKey", "icon_key"])?;
            let test_url = take_str(&mut map, &["testUrl", "test_url"])?;
            let order = take_i64(&mut map, &["order"])?.unwrap_or(0) as i32;
            let actions = PackagizerActions::from_map(&mut map)?;
            let conditions = RuleCondition::from_map(&mut map)?;
            Ok(Self {
                id,
                name,
                enabled,
                created,
                static_rule,
                broken,
                icon_key,
                test_url,
                order,
                conditions,
                actions,
            })
        };
        build().map_err(serde::de::Error::custom)
    }
}

impl PackagizerRule {
    /// Converts into the `rd-store` envelope DTO; array position is persisted in `order`.
    pub fn to_store(&self, position: i32) -> CorePackagizerRule {
        let full = serde_json::to_value(self).expect("packagizer rule serializes to JSON");
        CorePackagizerRule {
            id: self.id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            order: position,
            conditions: vec![full],
            actions: BTreeMap::new(),
            stop_after_this_rule: self.actions.stop_after_this_rule,
        }
    }

    /// Decodes a rule stored through [`PackagizerRule::to_store`].
    pub fn from_store(core: CorePackagizerRule) -> Self {
        let mut rule = match core.conditions.first() {
            Some(value) => match serde_json::from_value::<PackagizerRule>(value.clone()) {
                Ok(rule) => rule,
                Err(err) => {
                    tracing::warn!(
                        rule_id = %core.id.0,
                        error = %err,
                        "packagizer rule decode failed; falling back to default rule"
                    );
                    PackagizerRule::default()
                }
            },
            None => PackagizerRule::default(),
        };
        if !core.id.0.is_empty() {
            rule.id = core.id;
        }
        if !core.name.is_empty() {
            rule.name = core.name;
        }
        rule.enabled = core.enabled;
        rule
    }

    /// Rule display name or id fallback.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id.0
        } else {
            &self.name
        }
    }
}

/// Link filter rule (docs 13 §3.1, domain 04 §4.7).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkFilterRule {
    #[serde(default)]
    pub id: RuleId,
    #[serde(default)]
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub static_rule: bool,
    #[serde(default)]
    pub broken: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_url: Option<String>,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub accept: bool,
    #[serde(default)]
    pub negated: bool,
    #[serde(flatten)]
    pub conditions: RuleCondition,
}

impl Default for LinkFilterRule {
    fn default() -> Self {
        Self {
            id: RuleId::default(),
            name: String::new(),
            enabled: true,
            created: 0,
            static_rule: false,
            broken: false,
            icon_key: None,
            test_url: None,
            order: 0,
            accept: false,
            negated: false,
            conditions: RuleCondition::default(),
        }
    }
}

impl<'de> Deserialize<'de> for LinkFilterRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let build = || -> Result<Self, String> {
            let mut map =
                Map::<String, Value>::deserialize(deserializer).map_err(|e| e.to_string())?;
            let id = take_rule_id(&mut map)?;
            let name = take_str(&mut map, &["name"])?.unwrap_or_default();
            let enabled = take_bool(&mut map, &["enabled"])?.unwrap_or(true);
            let created = take_i64(&mut map, &["created"])?.unwrap_or(0);
            let static_rule = take_bool(&mut map, &["staticRule", "static_rule"])?.unwrap_or(false);
            let broken = take_bool(&mut map, &["broken"])?.unwrap_or(false);
            let icon_key = take_str(&mut map, &["iconKey", "icon_key"])?;
            let test_url = take_str(&mut map, &["testUrl", "test_url"])?;
            let order = take_i64(&mut map, &["order"])?.unwrap_or(0) as i32;
            let accept = take_bool(&mut map, &["accept"])?.unwrap_or(false);
            let negated = take_bool(&mut map, &["negated"])?.unwrap_or(false);
            let conditions = RuleCondition::from_map(&mut map)?;
            Ok(Self {
                id,
                name,
                enabled,
                created,
                static_rule,
                broken,
                icon_key,
                test_url,
                order,
                accept,
                negated,
                conditions,
            })
        };
        build().map_err(serde::de::Error::custom)
    }
}

impl LinkFilterRule {
    /// Converts into the `rd-store` envelope DTO; array position is persisted in `order`.
    pub fn to_store(&self, position: i32) -> CoreLinkFilterRule {
        let full = serde_json::to_value(self).expect("link filter rule serializes to JSON");
        CoreLinkFilterRule {
            id: self.id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            accept: self.accept,
            conditions: vec![full],
            order: position,
        }
    }

    /// Decodes a rule stored through [`LinkFilterRule::to_store`].
    pub fn from_store(core: CoreLinkFilterRule) -> Self {
        let mut rule = match core.conditions.first() {
            Some(value) => match serde_json::from_value::<LinkFilterRule>(value.clone()) {
                Ok(rule) => rule,
                Err(err) => {
                    tracing::warn!(
                        rule_id = %core.id.0,
                        error = %err,
                        "link filter rule decode failed; falling back to default rule"
                    );
                    LinkFilterRule::default()
                }
            },
            None => LinkFilterRule::default(),
        };
        if !core.id.0.is_empty() {
            rule.id = core.id;
        }
        if !core.name.is_empty() {
            rule.name = core.name;
        }
        rule.enabled = core.enabled;
        rule.accept = core.accept;
        rule
    }

    /// Rule display name or id fallback.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id.0
        } else {
            &self.name
        }
    }
}

// Pattern engine (docs 13 §2.2).

/// Pattern compilation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid regex pattern: {message}")]
pub struct RegexError {
    pub message: String,
}

/// Compiled regex/wildcard filter with match type semantics.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    regex: Regex,
    match_type: MatchType,
}

impl CompiledRegex {
    /// Compiles a filter pattern; wildcard path translates `*`/`?`.
    pub fn compile(filter: &RegexFilter) -> Result<Self, RegexError> {
        let pattern = build_pattern(&filter.regex, filter.use_regex, filter.match_type)?;
        Ok(Self {
            regex: pattern,
            match_type: filter.match_type,
        })
    }

    /// Applies the filter's match type to `text`.
    pub fn is_match(&self, text: &str) -> bool {
        let found = self.regex.is_match(text);
        if self.match_type.is_inverted() {
            !found
        } else {
            found
        }
    }

    /// Raw underlying pattern match, ignoring `CONTAINS_NOT`/`EQUALS_NOT` inversion.
    pub fn raw_is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }

    /// Capture groups 1..=N as strings (unmatched groups become empty).
    pub fn captures(&self, text: &str) -> Vec<String> {
        if self.match_type.is_inverted() {
            return Vec::new();
        }
        match self.regex.captures(text) {
            Some(caps) => caps
                .iter()
                .skip(1)
                .map(|m| m.map(|m| m.as_str().to_owned()).unwrap_or_default())
                .collect(),
            None => Vec::new(),
        }
    }

    pub(crate) fn match_type(&self) -> MatchType {
        self.match_type
    }

    /// Number of capture groups (`calcPlaceholderCount`).
    pub fn group_count(&self) -> usize {
        self.regex.captures_len().saturating_sub(1)
    }

    pub fn pattern(&self) -> &str {
        self.regex.as_str()
    }
}

fn build_pattern(raw: &str, use_regex: bool, match_type: MatchType) -> Result<Regex, RegexError> {
    if use_regex {
        // Inline flag presence disables the corresponding default flag (docs 13 §2.2).
        let inline_i = raw.contains("(?i)") || raw.contains("(?-i)");
        let inline_s = raw.contains("(?s)") || raw.contains("(?-s)");
        let body = if match_type.is_equals() {
            format!("^(?:{raw})$")
        } else {
            raw.to_owned()
        };
        RegexBuilder::new(&body)
            .case_insensitive(!inline_i)
            .dot_matches_new_line(!inline_s)
            .build()
            .map_err(|e| RegexError {
                message: e.to_string(),
            })
    } else {
        let translated = translate_wildcard(raw);
        let body = if match_type.is_equals() {
            format!("^(?:{translated})$")
        } else {
            translated
        };
        RegexBuilder::new(&body)
            .case_insensitive(true)
            .dot_matches_new_line(true)
            .build()
            .map_err(|e| RegexError {
                message: e.to_string(),
            })
    }
}

/// Translates `*`/`?` wildcards into a capturing regex fragment.
pub(crate) fn translate_wildcard(raw: &str) -> String {
    if raw.is_empty() {
        return "(.*)".to_owned();
    }
    let started_star = raw.starts_with('*');
    let ended_star = raw.ends_with('*');
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0usize;
    for (i, ch) in raw.char_indices() {
        if ch == '*' {
            if i > start {
                segments.push(&raw[start..i]);
            }
            start = i + ch.len_utf8();
        }
    }
    if start < raw.len() {
        segments.push(&raw[start..]);
    }
    if segments.is_empty() {
        return "(.*)".to_owned();
    }
    let mut out = String::new();
    if started_star {
        out.push_str("(.*)");
    }
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push_str("(.*?)");
        }
        let mut literal = String::new();
        for ch in seg.chars() {
            if ch == '?' {
                if !literal.is_empty() {
                    out.push_str(&regex::escape(&literal));
                    literal.clear();
                }
                out.push('.');
            } else {
                literal.push(ch);
            }
        }
        if !literal.is_empty() {
            out.push_str(&regex::escape(&literal));
        }
    }
    if ended_star {
        out.push_str("(.*)");
    }
    out
}

// Small JSON tolerance helpers.

pub(crate) fn null_as_empty_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_i64().map(|v| v != 0),
        _ => None,
    }
}

pub(crate) fn parse_priority_str(raw: &str) -> Option<Priority> {
    let s = raw.trim().to_ascii_uppercase();
    match s.as_str() {
        "HIGHEST" => Some(Priority::Highest),
        // Legacy names: HIGHER=2, HIGH=1.
        "HIGHER" => Some(Priority::High),
        "HIGH" => Some(Priority::Higher),
        "DEFAULT" | "NORMAL" => Some(Priority::Normal),
        // Legacy LOW=-1, LOWER=-2 (rd-core names for -1/-2 are Lower/Low).
        "LOW" => Some(Priority::from_i8(-1)),
        "LOWER" => Some(Priority::from_i8(-2)),
        "LOWEST" => Some(Priority::Lowest),
        other => other.parse::<i8>().ok().map(Priority::from_i8),
    }
}

pub(crate) fn parse_priority_value(value: &Value) -> Option<Priority> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .map(|v| Priority::from_i8(v.clamp(-3, 3) as i8))
            .or_else(|| n.as_f64().map(|v| Priority::from_i8(v as i8))),
        Value::String(s) => parse_priority_str(s),
        _ => None,
    }
}

/// Legacy priority names for JSON round-trips (legacy `HIGHER` is value 2).
pub(crate) fn priority_to_legacy_str(priority: Priority) -> &'static str {
    match priority {
        Priority::Highest => "HIGHEST",
        Priority::High => "HIGHER",
        Priority::Higher => "HIGH",
        Priority::Normal => "DEFAULT",
        Priority::Low => "LOWER",
        Priority::Lower => "LOW",
        Priority::Lowest => "LOWEST",
    }
}

/// Serde helper for optional legacy priority names.
pub(crate) mod priority_serde {
    use super::{parse_priority_value, priority_to_legacy_str};
    use rd_core::Priority;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(
        value: &Option<Priority>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(p) => serializer.serialize_str(priority_to_legacy_str(*p)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Priority>, D::Error> {
        let value = Option::<Value>::deserialize(deserializer)?;
        Ok(value.as_ref().and_then(parse_priority_value))
    }
}

pub(crate) fn take_raw(map: &mut Map<String, Value>, keys: &[&str]) -> Option<Value> {
    let mut found = None;
    for key in keys {
        if let Some(value) = map.remove(*key) {
            if !value.is_null() && found.is_none() {
                found = Some(value);
            }
        }
    }
    found
}

fn take_json<T: DeserializeOwned>(
    map: &mut Map<String, Value>,
    keys: &[&str],
) -> Result<Option<T>, String> {
    match take_raw(map, keys) {
        Some(value) => serde_json::from_value(value)
            .map(Some)
            .map_err(|e| format!("{}: {e}", keys.first().copied().unwrap_or("field"))),
        None => Ok(None),
    }
}

fn take_or_default<T: DeserializeOwned + Default>(
    map: &mut Map<String, Value>,
    keys: &[&str],
) -> Result<T, String> {
    Ok(take_json(map, keys)?.unwrap_or_default())
}

pub(crate) fn take_str(
    map: &mut Map<String, Value>,
    keys: &[&str],
) -> Result<Option<String>, String> {
    match take_raw(map, keys) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(Value::Bool(b)) => Ok(Some(b.to_string())),
        Some(_) => Ok(None),
    }
}

fn take_bool(map: &mut Map<String, Value>, keys: &[&str]) -> Result<Option<bool>, String> {
    Ok(take_raw(map, keys).and_then(|v| as_bool(&v)))
}

fn take_opt_bool(map: &mut Map<String, Value>, keys: &[&str]) -> Result<Option<bool>, String> {
    Ok(take_raw(map, keys).and_then(|v| as_bool(&v)))
}

fn take_i64(map: &mut Map<String, Value>, keys: &[&str]) -> Result<Option<i64>, String> {
    match take_raw(map, keys) {
        None => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_i64()),
        Some(Value::String(s)) => Ok(s.trim().parse::<i64>().ok()),
        Some(_) => Ok(None),
    }
}

fn take_enum<T: DeserializeOwned + Default>(
    map: &mut Map<String, Value>,
    keys: &[&str],
) -> Result<Option<T>, String> {
    match take_raw(map, keys) {
        Some(Value::String(s)) => {
            let upper = Value::String(s.trim().to_ascii_uppercase());
            serde_json::from_value::<T>(upper)
                .map(Some)
                .map_err(|e| format!("{}: {e}", keys.first().copied().unwrap_or("field")))
        }
        Some(value) => serde_json::from_value::<T>(value)
            .map(Some)
            .map_err(|e| format!("{}: {e}", keys.first().copied().unwrap_or("field"))),
        None => Ok(None),
    }
}

fn take_rule_id(map: &mut Map<String, Value>) -> Result<RuleId, String> {
    match take_raw(map, &["id", "UID"]) {
        None => Ok(RuleId::default()),
        Some(Value::String(s)) => Ok(RuleId(s)),
        Some(Value::Number(n)) => Ok(RuleId(n.to_string())),
        Some(_) => Ok(RuleId::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_count(filter: &RegexFilter) -> usize {
        CompiledRegex::compile(filter)
            .map(|c| c.group_count())
            .unwrap_or(0)
    }

    #[test]
    fn wildcard_translation_matches_docs_examples() {
        assert_eq!(translate_wildcard("a*b"), "a(.*?)b");
        assert_eq!(translate_wildcard("*.txt"), "(.*)\\.txt");
        assert_eq!(translate_wildcard("a**b*"), "a(.*?)b(.*)");
        assert_eq!(translate_wildcard("*"), "(.*)");
        assert_eq!(translate_wildcard(""), "(.*)");
        assert_eq!(translate_wildcard("a?c"), "a.c");
    }

    #[test]
    fn inline_flags_override_defaults() {
        let insensitive = RegexFilter {
            enabled: true,
            match_type: MatchType::Contains,
            regex: "abc".into(),
            use_regex: true,
        };
        let c = CompiledRegex::compile(&insensitive).unwrap();
        assert!(c.is_match("xxABCxx"));

        let force_sensitive = RegexFilter {
            regex: "(?-i)abc".into(),
            ..insensitive.clone()
        };
        let c = CompiledRegex::compile(&force_sensitive).unwrap();
        assert!(c.is_match("xxabcxx"));
        assert!(!c.is_match("xxABCxx"));

        let dotall = RegexFilter {
            regex: "a.b".into(),
            ..insensitive.clone()
        };
        assert!(CompiledRegex::compile(&dotall).unwrap().is_match("a\nb"));
        let no_dotall = RegexFilter {
            regex: "(?-s)a.b".into(),
            ..insensitive
        };
        assert!(!CompiledRegex::compile(&no_dotall).unwrap().is_match("a\nb"));
    }

    #[test]
    fn captures_are_one_based_and_negated_has_none() {
        let f = RegexFilter {
            enabled: true,
            match_type: MatchType::Contains,
            regex: r"(\w+)@(\w+)".into(),
            use_regex: true,
        };
        let c = CompiledRegex::compile(&f).unwrap();
        assert_eq!(
            c.captures("mail to bob@example now"),
            vec!["bob", "example"]
        );
        let neg = RegexFilter {
            match_type: MatchType::ContainsNot,
            ..f
        };
        let c = CompiledRegex::compile(&neg).unwrap();
        assert!(c.captures("bob@example").is_empty());
        assert!(c.is_match("nothing"));
    }

    #[test]
    fn legacy_fields_migrate_on_deserialize() {
        let value = serde_json::json!({
            "id": 7,
            "name": "legacy",
            "enabled": true,
            "matchAlwaysFilter": true,
            "conditionFilter": {
                "enabled": true,
                "matchType": "IS_TRUE",
                "conditions": ["DOWNLOAD_LIST_DUPE", "IS_ENABLED"]
            },
            "autoStartEnabled": true,
            "autoAddEnabled": true,
            "filenameFilter": { "enabled": true, "matchType": "CONTAINS", "regex": "x", "useRegex": false }
        });
        let rule: PackagizerRule = serde_json::from_value(value).unwrap();
        assert_eq!(rule.id, RuleId("7".into()));
        assert!(rule.conditions.match_always.unwrap().enabled);
        assert!(rule.conditions.dl_dupe.enabled);
        assert!(rule.conditions.link_enabled.enabled);
        assert_eq!(
            rule.actions.move_to_downloadlist_mode,
            Some(MoveToDownloadlistMode::ConfirmAndStart)
        );
        let back = serde_json::to_value(&rule).unwrap();
        assert!(back.get("conditionFilter").is_none());
        assert!(back.get("autoStartEnabled").is_none());
        assert_eq!(group_count(&rule.conditions.filename), 0);
    }
}
