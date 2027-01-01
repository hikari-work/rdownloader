//! Read-only import of a legacy JDownloader home (`cfg/downloadList*.zip`,
//! `cfg/linkcollector*.zip`, `AccountSettings.ejs/.json`).
//!
//! The legacy directory is never written to. All writes happen in one
//! immediate transaction; a dry run only parses and reports.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockDecryptMut as _, KeyIvInit as _};
use base64::Engine as _;
use rd_core::{
    Account, AccountInfo, AccountType, ArchiveInfo, Availability, CrawledLink, CrawledPackage,
    CrawledPackageKind, DownloadLink, DownloadPackage, ExtractionStatus, FinalLinkState, HashInfo,
    HashKind, LinkId, LinkOrigin, LinkStatus, PackageId, PluginId, Priority, UrlProtection,
};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::error::StoreError;
use crate::repos::accounts::{self, parse_account_error, parse_account_type, AccountRecord};
use crate::repos::crawled;
use crate::repos::downloads;
use crate::repos::links::{self, LinkRecord};
use crate::repos::settings;
use crate::repos::util::now_ms;
use crate::store::Store;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// `DownloadLinkStorable` obfuscation key (key = IV = `0x00..0x0F`).
const LINK_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// `@CryptedStorage` key for `AccountSettings.ejs` (key = IV).
const ACCOUNT_KEY: [u8; 16] = [1, 6, 4, 5, 2, 7, 4, 3, 12, 61, 14, 75, 254, 249, 212, 33];
const UNMAPPED_HOSTER: &str = "hoster:unmapped";
const UNMAPPED_DECRYPTER: &str = "decrypter:unmapped";
const LAST_IMPORT_SETTING: &str = "import.legacy.last";

/// Report issue codes (persistence doc §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueCode {
    /// Config/JSON parse failure.
    ConfigParseError,
    /// Legacy config key without a mapping.
    ConfigUnknownKey,
    /// Encrypted config format not supported.
    UnsupportedEncryptedConfig,
    /// AccountSettings decryption failed.
    AccountDecryptFailed,
    /// List zip is corrupt.
    ZipCorrupt,
    /// List zip contains no packages.
    ZipEmpty,
    /// A list entry failed to parse.
    ListEntryParseError,
    /// `CRYPTED:` value failed to decode.
    UrlDecryptFailed,
    /// Plugin class could not be mapped.
    PluginUnmapped,
    /// Rule could not be converted.
    RuleUnmapped,
    /// Entry already existed.
    DuplicateSkipped,
    /// Import feature disabled by legacy config.
    SkippedDisabled,
    /// Same legacy fingerprint was already imported.
    ImportAlreadyDone,
}

/// Report severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Non-fatal problem.
    Warning,
    /// Serious problem.
    Error,
}

/// One import report issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportIssue {
    /// Issue code.
    pub code: IssueCode,
    /// Relative legacy path.
    pub path: String,
    /// Legacy zip entry name, when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// Human-readable detail (never contains credentials).
    pub detail: String,
    /// Severity.
    pub severity: Severity,
}

/// Imported row counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCounts {
    /// Imported download packages.
    pub packages: u64,
    /// Imported download links.
    pub links: u64,
    /// Imported crawled packages.
    pub crawled_packages: u64,
    /// Imported crawled links.
    pub crawled_links: u64,
    /// Imported accounts.
    pub accounts: u64,
    /// Imported packagizer rules.
    pub packagizer_rules: u64,
    /// Imported link filter rules.
    pub link_filters: u64,
    /// Imported domain rules.
    pub domain_rules: u64,
    /// Imported crawler rules.
    pub crawler_rules: u64,
    /// Imported schedule entries.
    pub schedule_entries: u64,
    /// Imported scripts.
    pub scripts: u64,
    /// Mapped config keys.
    pub config_keys_mapped: u64,
}

/// Result of [`import_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Legacy home path.
    pub source_home: String,
    /// Start timestamp (Unix ms).
    pub started: i64,
    /// Finish timestamp (Unix ms).
    pub finished: i64,
    /// Content fingerprint (`sha256:<hex>`).
    pub fingerprint: String,
    /// Imported counts.
    pub counts: ImportCounts,
    /// Non-fatal issues.
    pub issues: Vec<ImportIssue>,
}

fn issue(
    code: IssueCode,
    path: &str,
    entry: Option<&str>,
    detail: impl Into<String>,
    severity: Severity,
) -> ImportIssue {
    ImportIssue {
        code,
        path: path.to_owned(),
        entry: entry.map(str::to_owned),
        detail: detail.into(),
        severity,
    }
}

// ---- crypto ----

fn aes_cbc_decrypt(data: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let dec = Aes128CbcDec::new_from_slices(key, key).ok()?;
    if let Ok(out) = dec.decrypt_padded_vec_mut::<Pkcs7>(data) {
        return Some(out);
    }
    let dec = Aes128CbcDec::new_from_slices(key, key).ok()?;
    dec.decrypt_padded_vec_mut::<NoPadding>(data).ok()
}

fn decode_crypted(value: &str, key: &[u8; 16]) -> Option<String> {
    if let Some(body) = value.strip_prefix("CRYPTED:") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(body)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(body))
            .ok()?;
        let plain = aes_cbc_decrypt(&bytes, key)?;
        String::from_utf8(plain).ok()
    } else {
        Some(value.to_owned())
    }
}

fn decrypt_ejs(bytes: &[u8], key: &[u8; 16]) -> Option<String> {
    if let Some(plain) = aes_cbc_decrypt(bytes, key) {
        if let Ok(text) = String::from_utf8(plain) {
            return Some(text);
        }
    }
    let trimmed = std::str::from_utf8(bytes).ok()?.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .ok()?;
    let plain = aes_cbc_decrypt(&decoded, key)?;
    String::from_utf8(plain).ok()
}

// ---- JSON field helpers ----

fn field<'a>(obj: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for name in names {
        if let Some(value) = obj.get(*name) {
            return Some(value);
        }
    }
    for (key, value) in obj {
        if names.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            return Some(value);
        }
    }
    None
}

fn field_str(obj: &Map<String, Value>, names: &[&str]) -> Option<String> {
    field(obj, names).and_then(Value::as_str).map(str::to_owned)
}

fn field_i64(obj: &Map<String, Value>, names: &[&str]) -> Option<i64> {
    match field(obj, names) {
        Some(Value::Number(num)) => num.as_i64(),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn field_bool(obj: &Map<String, Value>, names: &[&str]) -> Option<bool> {
    match field(obj, names) {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::Number(num)) => num.as_i64().map(|v| v != 0),
        Some(Value::String(text)) => match text.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn field_object<'a>(obj: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Map<String, Value>> {
    field(obj, names).and_then(Value::as_object)
}

fn string_array(obj: &Map<String, Value>, names: &[&str]) -> Vec<String> {
    field(obj, names)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

// ---- zip discovery and parsing ----

struct ListCandidate {
    rel: String,
    path: PathBuf,
    counter: Option<u64>,
}

fn discover_list_zips(cfg: &Path, prefix: &str) -> Vec<ListCandidate> {
    let Ok(read) = fs::read_dir(cfg) else {
        return Vec::new();
    };
    let plain = format!("{prefix}.zip");
    let mut out = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let counter = if lower == plain {
            None
        } else if let Some(rest) = lower.strip_prefix(prefix) {
            if let Some(middle) = rest.strip_suffix(".zip") {
                if !middle.is_empty() && middle.chars().all(|c| c.is_ascii_digit()) {
                    middle.parse::<u64>().ok()
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else {
            continue;
        };
        out.push(ListCandidate {
            rel: format!("cfg/{name}"),
            path,
            counter,
        });
    }
    out.sort_by(|a, b| match (a.counter, b.counter) {
        (Some(x), Some(y)) => y.cmp(&x).then_with(|| a.rel.cmp(&b.rel)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.rel.cmp(&b.rel),
    });
    out
}

#[derive(Default)]
struct PackageEntry {
    package: Option<Value>,
    links: BTreeMap<u32, (String, Value)>,
}

struct ParsedList {
    root_path: Option<String>,
    packages: BTreeMap<u32, PackageEntry>,
}

fn parse_zip_entries(
    path: &Path,
    rel: &str,
    issues: &mut Vec<ImportIssue>,
) -> Result<ParsedList, ()> {
    let file = fs::File::open(path).map_err(|err| {
        issues.push(issue(
            IssueCode::ZipCorrupt,
            rel,
            None,
            format!("open failed: {err}"),
            Severity::Error,
        ));
    })?;
    let mut archive = ZipArchive::new(file).map_err(|err| {
        issues.push(issue(
            IssueCode::ZipCorrupt,
            rel,
            None,
            format!("zip corrupt: {err}"),
            Severity::Error,
        ));
    })?;
    let mut parsed = ParsedList {
        root_path: None,
        packages: BTreeMap::new(),
    };
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|err| {
            issues.push(issue(
                IssueCode::ZipCorrupt,
                rel,
                None,
                format!("entry unreadable: {err}"),
                Severity::Error,
            ));
        })?;
        let name = entry.name().to_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).map_err(|err| {
            issues.push(issue(
                IssueCode::ZipCorrupt,
                rel,
                Some(&name),
                format!("entry read failed: {err}"),
                Severity::Error,
            ));
        })?;
        let value: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(err) => {
                issues.push(issue(
                    IssueCode::ListEntryParseError,
                    rel,
                    Some(&name),
                    format!("json parse failed: {err}"),
                    Severity::Warning,
                ));
                continue;
            }
        };
        if name.eq_ignore_ascii_case("extraInfo") {
            if let Some(obj) = value.as_object() {
                parsed.root_path = field_str(obj, &["rootPath", "root_path"]);
            }
            continue;
        }
        let mut parts = name.split('_');
        let pkg_part = parts.next().unwrap_or_default();
        let link_part = parts.next();
        if parts.next().is_some() {
            continue;
        }
        let Ok(pkg_index) = pkg_part.parse::<u32>() else {
            continue;
        };
        match link_part {
            None => {
                if !value.is_object() {
                    issues.push(issue(
                        IssueCode::ListEntryParseError,
                        rel,
                        Some(&name),
                        "package entry is not an object",
                        Severity::Warning,
                    ));
                    continue;
                }
                let entry = parsed.packages.entry(pkg_index).or_default();
                entry.package = Some(value);
            }
            Some(link_text) => {
                let Ok(link_index) = link_text.parse::<u32>() else {
                    continue;
                };
                if !value.is_object() {
                    issues.push(issue(
                        IssueCode::ListEntryParseError,
                        rel,
                        Some(&name),
                        "link entry is not an object",
                        Severity::Warning,
                    ));
                    continue;
                }
                parsed
                    .packages
                    .entry(pkg_index)
                    .or_default()
                    .links
                    .insert(link_index, (name, value));
            }
        }
    }
    parsed.packages.retain(|_, entry| entry.package.is_some());
    if parsed.packages.is_empty() {
        issues.push(issue(
            IssueCode::ZipEmpty,
            rel,
            None,
            "no package entries found",
            Severity::Warning,
        ));
        return Err(());
    }
    Ok(parsed)
}

fn load_list(
    cfg: &Path,
    prefix: &str,
    issues: &mut Vec<ImportIssue>,
) -> Option<(String, ParsedList)> {
    for candidate in discover_list_zips(cfg, prefix) {
        if let Ok(parsed) = parse_zip_entries(&candidate.path, &candidate.rel, issues) {
            return Some((candidate.rel, parsed));
        }
    }
    None
}

// ---- legacy field mapping ----

fn parse_priority(value: &Value) -> Priority {
    match value {
        Value::Number(num) => Priority::from_i8(num.as_i64().unwrap_or(0) as i8),
        Value::String(text) => match text.trim().to_ascii_uppercase().as_str() {
            "HIGHEST" => Priority::Highest,
            "HIGH" => Priority::High,
            "HIGHER" => Priority::Higher,
            "LOW" => Priority::Low,
            "LOWER" => Priority::Lower,
            "LOWEST" => Priority::Lowest,
            _ => Priority::Normal,
        },
        _ => Priority::Normal,
    }
}

fn parse_legacy_final_state(text: &str) -> Option<FinalLinkState> {
    if let Some(state) = FinalLinkState::parse(text) {
        return Some(state);
    }
    let upper = text.trim().to_ascii_uppercase();
    let hash = upper
        .strip_prefix("FINISHED_")
        .or_else(|| upper.strip_prefix("FAILED_"))
        .and_then(HashKind::parse);
    if let Some(kind) = hash {
        return if upper.starts_with("FINISHED_") {
            Some(FinalLinkState::FinishedChecksum(kind))
        } else {
            Some(FinalLinkState::FailedChecksum(kind))
        };
    }
    match upper.as_str() {
        "FINISHED" => Some(FinalLinkState::Finished),
        "FINISHED_MIRROR" => Some(FinalLinkState::FinishedMirror),
        "FAILED" => Some(FinalLinkState::Failed),
        "FAILED_EXISTS" => Some(FinalLinkState::FailedExists),
        "OFFLINE" => Some(FinalLinkState::Offline),
        "FAILED_FATAL" => Some(FinalLinkState::FailedFatal),
        "PLUGIN_DEFECT" => Some(FinalLinkState::PluginDefect),
        _ => None,
    }
}

fn final_state_from_link_status(value: &Value) -> Option<FinalLinkState> {
    let check_bits = |bits: i64| -> Option<FinalLinkState> {
        if bits & (1 << 1) != 0 {
            Some(FinalLinkState::Finished)
        } else if bits & (1 << 5) != 0 {
            Some(FinalLinkState::Offline)
        } else if bits & (1 << 17) != 0 {
            Some(FinalLinkState::FailedFatal)
        } else {
            None
        }
    };
    match value {
        Value::Number(num) => num.as_i64().and_then(check_bits),
        Value::String(text) => {
            if let Ok(bits) = text.trim().parse::<i64>() {
                check_bits(bits)
            } else {
                parse_legacy_final_state(text)
            }
        }
        Value::Object(obj) => {
            if let Some(status) = field(obj, &["status"]).and_then(Value::as_i64) {
                if let Some(state) = check_bits(status) {
                    return Some(state);
                }
            }
            field(obj, &["statuses"])
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .find_map(parse_legacy_final_state)
                })
        }
        _ => None,
    }
}

fn parse_availability(value: &Value) -> Availability {
    match value {
        Value::Number(num) => num
            .as_i64()
            .and_then(Availability::from_i64)
            .unwrap_or_default(),
        Value::Bool(flag) => {
            if *flag {
                Availability::Online
            } else {
                Availability::Offline
            }
        }
        Value::String(text) => match text.trim().to_ascii_uppercase().as_str() {
            "TRUE" | "ONLINE" => Availability::Online,
            "FALSE" | "OFFLINE" => Availability::Offline,
            "UNCHECKABLE" => Availability::Uncheckable,
            _ => Availability::Unchecked,
        },
        _ => Availability::Unchecked,
    }
}

fn parse_hash_info(value: &Value) -> Option<HashInfo> {
    if let Value::String(text) = value {
        return serde_json::from_str::<HashInfo>(text).ok();
    }
    let Value::Object(obj) = value else {
        return None;
    };
    if let Ok(info) = serde_json::from_value::<HashInfo>(value.clone()) {
        return Some(info);
    }
    let kind = field_str(obj, &["type", "kind"]).and_then(|s| HashKind::parse(&s))?;
    let hex = field_str(obj, &["hex", "hash", "digest"]).unwrap_or_default();
    Some(HashInfo {
        kind,
        hex,
        trustworthy: field_bool(obj, &["trustworthy"]).unwrap_or(false),
        forced: field_bool(obj, &["forced"]).unwrap_or(false),
    })
}

fn parse_archive(props: &Map<String, Value>) -> Option<ArchiveInfo> {
    if let Some(value) = field(props, &["ARCHIVE"]) {
        if let Ok(info) = serde_json::from_value::<ArchiveInfo>(value.clone()) {
            return Some(info);
        }
        if let Some(obj) = value.as_object() {
            let passwords = string_array(obj, &["passwords", "extractionPasswords"]);
            let auto_extract = field_bool(obj, &["auto_extract", "autoExtract"]).unwrap_or(false);
            let id = field_i64(obj, &["id", "archiveId"]);
            if id.is_some() || auto_extract || !passwords.is_empty() {
                return Some(ArchiveInfo {
                    id,
                    auto_extract,
                    passwords,
                });
            }
        }
    }
    let id = field_i64(props, &["ARCHIVE_ID"]);
    let passwords = string_array(props, &["PWLIST"]);
    if id.is_some() || !passwords.is_empty() {
        return Some(ArchiveInfo {
            id,
            auto_extract: false,
            passwords,
        });
    }
    None
}

fn parse_extraction_status(props: &Map<String, Value>) -> Option<ExtractionStatus> {
    let text = field_str(props, &["EXTRACTION_STATUS"])?;
    serde_json::from_value::<ExtractionStatus>(Value::String(text)).ok()
}

fn legacy_properties(
    obj: &Map<String, Value>,
    link_key: &[u8; 16],
    issues: &mut Vec<ImportIssue>,
    rel: &str,
    entry: &str,
) -> Result<Map<String, Value>, ()> {
    let mut properties = Map::new();
    if let Some(raw) = field_str(obj, &["propertiesString"]) {
        if !raw.is_empty() {
            let Some(decoded) = decode_crypted(&raw, link_key) else {
                issues.push(issue(
                    IssueCode::UrlDecryptFailed,
                    rel,
                    Some(entry),
                    "propertiesString decrypt failed",
                    Severity::Warning,
                ));
                return Err(());
            };
            let parsed: Value = serde_json::from_str(&decoded).map_err(|err| {
                issues.push(issue(
                    IssueCode::ListEntryParseError,
                    rel,
                    Some(entry),
                    format!("propertiesString json failed: {err}"),
                    Severity::Warning,
                ));
            })?;
            if let Value::Object(map) = parsed {
                for (k, v) in map {
                    properties.insert(k, v);
                }
            }
        }
    }
    if let Some(map) = field_object(obj, &["properties"]) {
        for (k, v) in map {
            properties.insert(k.clone(), v.clone());
        }
    }
    Ok(properties)
}

/// Converts a legacy `DownloadLinkStorable` JSON object.
#[allow(clippy::too_many_arguments)]
fn convert_download_link(
    obj: &Map<String, Value>,
    id: LinkId,
    package_id: PackageId,
    now: i64,
    rel: &str,
    entry: &str,
    issues: &mut Vec<ImportIssue>,
    unmapped: &mut BTreeMap<String, (u64, Option<String>)>,
) -> Option<DownloadLink> {
    let raw_url = field_str(obj, &["url", "URL"])?;
    if raw_url.trim().is_empty() {
        issues.push(issue(
            IssueCode::ListEntryParseError,
            rel,
            Some(entry),
            "link has empty url",
            Severity::Warning,
        ));
        return None;
    }
    let Some(url) = decode_crypted(&raw_url, &LINK_KEY) else {
        issues.push(issue(
            IssueCode::UrlDecryptFailed,
            rel,
            Some(entry),
            "url decrypt failed",
            Severity::Warning,
        ));
        return None;
    };
    let mut properties = match legacy_properties(obj, &LINK_KEY, issues, rel, entry) {
        Ok(map) => map,
        Err(()) => return None,
    };
    let protection = match field_str(obj, &["urlProtection", "url_protection"])
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "PROTECTED_CONTAINER" => UrlProtection::ProtectedContainer,
        "PROTECTED_DECRYPTER" => UrlProtection::ProtectedDecrypter,
        _ => UrlProtection::Unset,
    };
    let host = field_str(obj, &["host", "hoster"])
        .or_else(|| rd_core::host_from_url(&url))
        .unwrap_or_default();
    let name = field_str(obj, &["name"])
        .filter(|s| !s.trim().is_empty())
        .or_else(|| rd_core::url_file_name(&url))
        .unwrap_or_else(|| "unknownFileName".to_owned());
    let uid = field_i64(obj, &["UID", "uid"]);
    let created = field_i64(obj, &["created"]).unwrap_or(now);
    let size = field_i64(obj, &["size"]).filter(|v| *v >= 0);
    let bytes_loaded = field_i64(obj, &["current"]).unwrap_or(0).max(0);
    let final_state = field_str(obj, &["finalLinkState"])
        .and_then(|s| parse_legacy_final_state(&s))
        .or_else(|| field(obj, &["linkStatus"]).and_then(final_state_from_link_status));
    let availability = field(obj, &["availablestatus", "availableStatus", "availability"])
        .map(parse_availability)
        .unwrap_or_default();
    let enabled = field_bool(obj, &["enabled"]).unwrap_or(true);

    let chunks = field_i64(&properties, &["CHUNKS"])
        .map(|v| u32::try_from(v.max(0)).unwrap_or(0))
        .unwrap_or(0);
    let speed_limit = field_i64(&properties, &["SPEED_LIMIT", "SPEEDLIMIT"]).unwrap_or(-1);
    let hash_info = field(&properties, &["HASHINFO"]).and_then(parse_hash_info);
    let archive = parse_archive(&properties);
    let extraction_status = parse_extraction_status(&properties);
    let comment = field_str(&properties, &["COMMENT"]).or_else(|| field_str(obj, &["comment"]));
    let download_password = field_str(&properties, &["DOWNLOAD_PASSWORD"])
        .and_then(|raw| decode_crypted(&raw, &LINK_KEY));
    let url_origin = field_str(&properties, &["URL_ORIGIN"]);
    let url_container = field_str(&properties, &["URL_CONTAINER"]);
    let url_referrer = field_str(&properties, &["URL_REFERRER"]);
    let url_content = field_str(&properties, &["URL_CONTENT"]);
    let url_custom = field_str(&properties, &["URL_CUSTOM"]);
    let priority = field(&properties, &["PRIORITY"])
        .map(parse_priority)
        .unwrap_or_default();
    let resumeable = field_bool(&properties, &["RESUMABLE", "RESUMEABLE"]);
    if let Some(value) = &uid {
        properties
            .entry("legacy.uid".to_owned())
            .or_insert_with(|| Value::from(*value));
    }
    if !host.is_empty() {
        properties
            .entry("legacy.host".to_owned())
            .or_insert_with(|| Value::String(host.clone()));
    }
    if let Some(value) = &url_referrer {
        properties
            .entry("urlReferrer".to_owned())
            .or_insert_with(|| Value::String(value.clone()));
    }
    if let Some(value) = &url_content {
        properties
            .entry("urlContent".to_owned())
            .or_insert_with(|| Value::String(value.clone()));
    }
    if let Some(value) = &url_custom {
        properties
            .entry("urlCustom".to_owned())
            .or_insert_with(|| Value::String(value.clone()));
    }
    let properties: BTreeMap<String, Value> = properties.into_iter().collect();
    let plugin_id = PluginId::parse(UNMAPPED_HOSTER).expect("static plugin id");
    let host_key = if host.is_empty() {
        "(none)".to_owned()
    } else {
        host.clone()
    };
    let tracked = unmapped.entry(host_key).or_insert((0, None));
    tracked.0 += 1;
    if tracked.1.is_none() && protection == UrlProtection::Unset {
        tracked.1 = Some(rd_security::redact(&url));
    }
    Some(DownloadLink {
        id,
        package_id,
        url,
        url_origin,
        url_container,
        url_content,
        url_referrer,
        url_custom,
        url_protection: protection,
        name,
        forced_filename: None,
        final_filename: None,
        hoster: host,
        plugin_id,
        size,
        verified_size: None,
        bytes_loaded,
        status: LinkStatus::empty(),
        status_info: Default::default(),
        final_state,
        availability,
        priority,
        enabled,
        resumeable,
        chunks,
        chunks_progress: Vec::new(),
        speed_limit,
        hash_info,
        archive,
        extraction_status,
        comment,
        download_password,
        properties,
        created,
        modified: created,
        finished_at: None,
        skip_reason: None,
        conditional_skip: None,
    })
}

fn resolve_folder(folder: Option<String>, root_path: Option<&str>) -> String {
    let Some(folder) = folder else {
        return String::new();
    };
    if folder.is_empty() {
        return folder;
    }
    let path = Path::new(&folder);
    if path.is_absolute() {
        return folder;
    }
    match root_path {
        Some(root) if !root.is_empty() => Path::new(root).join(path).to_string_lossy().into_owned(),
        _ => folder,
    }
}

fn legacy_uid_of(link: &DownloadLink) -> Option<i64> {
    link.properties.get("legacy.uid").and_then(Value::as_i64)
}

fn legacy_uid_of_crawled(link: &CrawledLink) -> Option<i64> {
    link.properties.get("legacy.uid").and_then(Value::as_i64)
}

struct PlannedPackage {
    package: DownloadPackage,
    properties: Map<String, Value>,
    links: Vec<LinkRecord>,
}

struct PlannedCrawledPackage {
    package: CrawledPackage,
    links: Vec<CrawledLink>,
}

#[derive(Default)]
struct ImportPlan {
    packages: Vec<PlannedPackage>,
    crawled: Vec<PlannedCrawledPackage>,
    accounts: Vec<AccountRecord>,
}

#[allow(clippy::too_many_arguments)]
fn plan_download_list(
    parsed: &ParsedList,
    rel: &str,
    store: &Store,
    existing: &HashSet<(String, Option<i64>)>,
    now: i64,
    plan: &mut ImportPlan,
    counts: &mut ImportCounts,
    issues: &mut Vec<ImportIssue>,
    unmapped: &mut BTreeMap<String, (u64, Option<String>)>,
) {
    let mut pkg_order: u32 = 0;
    let mut seen = existing.clone();
    for (pkg_index, entry) in &parsed.packages {
        let Some(pkg_value) = &entry.package else {
            continue;
        };
        let Some(pkg_obj) = pkg_value.as_object() else {
            continue;
        };
        let uid = field_i64(pkg_obj, &["UID", "uid"]);
        let package_id = store.id_gen().next_package();
        let mut links = Vec::new();
        let mut link_entries: Vec<(u32, String, Value)> = entry
            .links
            .iter()
            .map(|(idx, (name, value))| (*idx, name.clone(), value.clone()))
            .collect();
        if link_entries.is_empty() {
            if let Some(items) = field(pkg_obj, &["links"]).and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    link_entries.push((
                        u32::try_from(idx).unwrap_or(u32::MAX),
                        format!("{pkg_index:02}_{idx:02}"),
                        item.clone(),
                    ));
                }
            }
        }
        link_entries.sort_by_key(|(idx, _, _)| *idx);
        let mut position: u32 = 0;
        for (_, entry_name, link_value) in link_entries {
            let Some(link_obj) = link_value.as_object() else {
                issues.push(issue(
                    IssueCode::ListEntryParseError,
                    rel,
                    Some(&entry_name),
                    "link entry is not an object",
                    Severity::Warning,
                ));
                continue;
            };
            let link_id = store.id_gen().next_link();
            let Some(link) = convert_download_link(
                link_obj,
                link_id,
                package_id,
                now,
                rel,
                &entry_name,
                issues,
                unmapped,
            ) else {
                continue;
            };
            let dedupe = (link.url.clone(), legacy_uid_of(&link));
            if seen.contains(&dedupe) {
                issues.push(issue(
                    IssueCode::DuplicateSkipped,
                    rel,
                    Some(&entry_name),
                    "link already present",
                    Severity::Warning,
                ));
                continue;
            }
            seen.insert(dedupe);
            links.push(LinkRecord {
                link,
                resume_ranges: None,
                position,
            });
            position += 1;
        }
        if links.is_empty() {
            continue;
        }
        let package_props = field_object(pkg_obj, &["properties"]);
        let comment = field_str(pkg_obj, &["comment"])
            .or_else(|| package_props.and_then(|p| field_str(p, &["COMMENT"])));
        let priority = package_props
            .and_then(|p| field(p, &["PRIORITY"]))
            .map(parse_priority)
            .unwrap_or_default();
        let name = field_str(pkg_obj, &["name"])
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Package {pkg_index}"));
        let download_folder = resolve_folder(
            field_str(pkg_obj, &["downloadFolder"]),
            parsed.root_path.as_deref(),
        );
        let created = field_i64(pkg_obj, &["created"]).unwrap_or(now);
        let modified = field_i64(pkg_obj, &["modified"]).unwrap_or(created);
        let expanded = field_bool(pkg_obj, &["expanded"]).unwrap_or(true);
        let pkg = DownloadPackage {
            id: package_id,
            name,
            download_folder,
            comment,
            priority,
            expanded,
            enabled: true,
            created,
            modified,
            order: pkg_order,
            sorter_id: field_str(pkg_obj, &["sorterId", "sorter_id"]),
        };
        let mut props = downloads::properties_for_import(&pkg, uid);
        if let Some(map) = package_props {
            for (key, value) in map {
                props.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
        counts.packages += 1;
        counts.links += links.len() as u64;
        plan.packages.push(PlannedPackage {
            package: pkg,
            properties: props,
            links,
        });
        pkg_order += 1;
    }
}

fn parse_legacy_origin(text: &str) -> Option<LinkOrigin> {
    match text.trim().to_ascii_uppercase().as_str() {
        "ADD_LINKS_DIALOG" => Some(LinkOrigin::AddLinksDialog),
        "CLIPBOARD" => Some(LinkOrigin::Clipboard),
        "ADD_CONTAINER_ACTION" => Some(LinkOrigin::AddContainerAction),
        "START_PARAMETER" => Some(LinkOrigin::StartParameter),
        "MAC_DOCK" => Some(LinkOrigin::MacDock),
        "MYJD" => Some(LinkOrigin::MyJd),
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

fn parse_crawled_kind(text: Option<String>) -> CrawledPackageKind {
    match text
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "OFFLINE" => CrawledPackageKind::Offline,
        "POFFLINE" => CrawledPackageKind::POffline,
        "VARIOUS" => CrawledPackageKind::Various,
        _ => CrawledPackageKind::Normal,
    }
}

#[allow(clippy::too_many_arguments)]
fn convert_crawled_link(
    obj: &Map<String, Value>,
    id: LinkId,
    package_id: PackageId,
    now: i64,
    rel: &str,
    entry: &str,
    issues: &mut Vec<ImportIssue>,
    unmapped: &mut BTreeMap<String, (u64, Option<String>)>,
) -> Option<CrawledLink> {
    let embedded = field_object(obj, &["downloadLink", "download_link"])
        .cloned()
        .unwrap_or_default();
    let placeholder =
        convert_download_link(&embedded, id, package_id, now, rel, entry, issues, unmapped)?;
    let uid = field_i64(obj, &["UID", "uid"]).or_else(|| field_i64(&embedded, &["UID", "uid"]));
    let name = field_str(obj, &["name"])
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| placeholder.name.clone());
    let enabled = field_bool(obj, &["enabled"]).unwrap_or(placeholder.enabled);
    let created = field_i64(obj, &["created"]).unwrap_or(now);
    let origin_details = field_object(obj, &["originDetails", "origin_details"]);
    let origin = origin_details
        .and_then(|o| field_str(o, &["id"]))
        .and_then(|id| parse_legacy_origin(&id));
    let details_value = origin_details
        .and_then(|o| field(o, &["details"]))
        .filter(|v| !v.is_null())
        .cloned();
    let archive = field_object(obj, &["archiveInfo", "archive_info"]).and_then(|info| {
        let auto_text = field_str(info, &["autoExtract", "auto_extract"]).unwrap_or_default();
        let auto_extract = auto_text.eq_ignore_ascii_case("TRUE")
            || field_bool(info, &["autoExtract", "auto_extract"]).unwrap_or(false);
        let passwords = string_array(info, &["extractionPasswords", "passwords"]);
        if passwords.is_empty() && (!auto_extract || auto_text.eq_ignore_ascii_case("UNSET")) {
            None
        } else {
            Some(ArchiveInfo {
                id: None,
                auto_extract,
                passwords,
            })
        }
    });
    let mut properties = placeholder.properties;
    let source_urls = field(obj, &["sourceUrls", "source_urls"])
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !source_urls.is_empty() {
        properties.insert("sourceUrls".to_owned(), Value::Array(source_urls));
    }
    if let Some(uid) = uid {
        properties.insert("legacy.uid".to_owned(), Value::from(uid));
    }
    let host = placeholder.hoster.clone();
    if !host.is_empty() {
        properties
            .entry("legacy.host".to_owned())
            .or_insert_with(|| Value::String(host.clone()));
    }
    let plugin_id = PluginId::parse(UNMAPPED_DECRYPTER).expect("static plugin id");
    Some(CrawledLink {
        id,
        package_id: Some(package_id),
        url: placeholder.url,
        url_origin: placeholder.url_origin,
        url_container: placeholder.url_container,
        name,
        hoster: host,
        plugin_id,
        availability: placeholder.availability,
        size: placeholder.size,
        enabled,
        origin,
        origin_details: details_value,
        archive,
        properties,
        created,
        modified: created,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_crawled_list(
    parsed: &ParsedList,
    rel: &str,
    store: &Store,
    existing: &HashSet<(String, Option<i64>)>,
    now: i64,
    plan: &mut ImportPlan,
    counts: &mut ImportCounts,
    issues: &mut Vec<ImportIssue>,
    unmapped: &mut BTreeMap<String, (u64, Option<String>)>,
) {
    let mut pkg_order: u32 = 0;
    let mut seen = existing.clone();
    for (pkg_index, entry) in &parsed.packages {
        let Some(pkg_value) = &entry.package else {
            continue;
        };
        let Some(pkg_obj) = pkg_value.as_object() else {
            continue;
        };
        let package_id = store.id_gen().next_package();
        let uid = field_i64(pkg_obj, &["UID", "uid"]);
        let mut link_entries: Vec<(u32, String, Value)> = entry
            .links
            .iter()
            .map(|(idx, (name, value))| (*idx, name.clone(), value.clone()))
            .collect();
        if link_entries.is_empty() {
            if let Some(items) = field(pkg_obj, &["links"]).and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    link_entries.push((
                        u32::try_from(idx).unwrap_or(u32::MAX),
                        format!("{pkg_index:02}_{idx:02}"),
                        item.clone(),
                    ));
                }
            }
        }
        link_entries.sort_by_key(|(idx, _, _)| *idx);
        let mut links = Vec::new();
        for (_, entry_name, link_value) in link_entries {
            let Some(link_obj) = link_value.as_object() else {
                issues.push(issue(
                    IssueCode::ListEntryParseError,
                    rel,
                    Some(&entry_name),
                    "crawled link is not an object",
                    Severity::Warning,
                ));
                continue;
            };
            let link_id = store.id_gen().next_link();
            let Some(link) = convert_crawled_link(
                link_obj,
                link_id,
                package_id,
                now,
                rel,
                &entry_name,
                issues,
                unmapped,
            ) else {
                continue;
            };
            let dedupe = (link.url.clone(), legacy_uid_of_crawled(&link));
            if seen.contains(&dedupe) {
                issues.push(issue(
                    IssueCode::DuplicateSkipped,
                    rel,
                    Some(&entry_name),
                    "crawled link already present",
                    Severity::Warning,
                ));
                continue;
            }
            seen.insert(dedupe);
            links.push(link);
        }
        if links.is_empty() {
            continue;
        }
        let mut properties = BTreeMap::new();
        if let Some(uid) = uid {
            properties.insert("legacy.uid".to_owned(), Value::from(uid));
        }
        let name = field_str(pkg_obj, &["name"])
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Package {pkg_index}"));
        let created = field_i64(pkg_obj, &["created"]).unwrap_or(now);
        let modified = field_i64(pkg_obj, &["modified"]).unwrap_or(created);
        let package = CrawledPackage {
            id: package_id,
            name,
            kind: parse_crawled_kind(field_str(pkg_obj, &["type"])),
            comment: field_str(pkg_obj, &["comment"]),
            download_folder: field_str(pkg_obj, &["downloadFolder", "download_folder"]),
            priority: field(pkg_obj, &["priority"])
                .map(parse_priority)
                .unwrap_or_default(),
            expanded: field_bool(pkg_obj, &["expanded"]).unwrap_or(true),
            enabled: field_bool(pkg_obj, &["enabled"]).unwrap_or(true),
            order: pkg_order,
            sorter_id: field_str(pkg_obj, &["sorterId", "sorter_id"]),
            created,
            modified,
            properties,
        };
        counts.crawled_packages += 1;
        counts.crawled_links += links.len() as u64;
        plan.crawled.push(PlannedCrawledPackage { package, links });
        pkg_order += 1;
    }
}

fn find_account_files(legacy_home: &Path) -> Vec<(String, PathBuf)> {
    let cfg = legacy_home.join("cfg");
    let Ok(read) = fs::read_dir(&cfg) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.contains("accountsettings")
            && (lower.ends_with(".ejs") || lower.ends_with(".json"))
        {
            out.push((name.to_owned(), path));
        }
    }
    out.sort_by(|a, b| {
        let a_ejs = a.0.to_ascii_lowercase().ends_with(".ejs");
        let b_ejs = b.0.to_ascii_lowercase().ends_with(".ejs");
        b_ejs.cmp(&a_ejs).then_with(|| a.0.cmp(&b.0))
    });
    out
}

fn convert_account(obj: &Map<String, Value>, hoster_key: &str, store: &Store) -> AccountRecord {
    let hoster = field_str(obj, &["hoster"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| hoster_key.to_owned());
    let username = field_str(obj, &["user", "username"]).unwrap_or_default();
    let password = field_str(obj, &["password"]).unwrap_or_default();
    let enabled = field_bool(obj, &["enabled"]).unwrap_or(true);
    let properties_map = field_object(obj, &["properties"]);
    let mut properties: BTreeMap<String, Value> = properties_map
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    if let Some(id) = field_i64(obj, &["id"]) {
        properties.insert("legacy.id".to_owned(), Value::from(id));
    }
    let account_type = properties
        .get("ACCOUNT_TYPE")
        .and_then(Value::as_str)
        .map(parse_account_type)
        .unwrap_or(AccountType::Unknown);
    let error = parse_account_error(field_str(obj, &["errorType"]).as_deref());
    let traffic_unlimited = field_bool(obj, &["trafficUnlimited"]).unwrap_or(false);
    let traffic_left = if traffic_unlimited {
        None
    } else {
        Some(field_i64(obj, &["trafficLeft"]).unwrap_or(-1))
    };
    let traffic_max = field_i64(obj, &["trafficMax"]).filter(|v| *v >= 0);
    let traffic_reset = field_i64(obj, &["trafficResetTime"]).filter(|v| *v != -1);
    let valid_until = field(obj, &["validUntil"]).and_then(|v| v.as_i64());
    let tmp_disabled = field_i64(obj, &["tmpDisabledTimeout"]).filter(|v| *v != -1);
    let max_simultaneous = field_i64(obj, &["maxSimultanDownloads"])
        .filter(|v| *v > 0)
        .and_then(|v| u32::try_from(v).ok());
    let supported_hosts = field(obj, &["infoSupportedhostlist"])
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| match item {
                    Value::String(text) => Some(text.clone()),
                    Value::Object(map) => field_str(map, &["host", "hostname"]),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let create_time = field_i64(obj, &["createTime"]).unwrap_or_else(now_ms);
    let id = store.id_gen().next_account();
    let info = AccountInfo {
        hoster: hoster.clone(),
        account_type,
        valid: !matches!(
            error,
            rd_core::AccountError::Invalid | rd_core::AccountError::Expired
        ),
        error,
        error_string: field_str(obj, &["errorString"]),
        status_string: field_str(obj, &["statusString"]),
        traffic_left,
        traffic_max,
        traffic_refill: field_bool(obj, &["trafficRefill"]).unwrap_or(true),
        traffic_reset_time: traffic_reset,
        valid_until,
        tmp_disabled_until: tmp_disabled,
        max_simultaneous_downloads: max_simultaneous,
        concurrent_use_possible: field_bool(obj, &["concurrentUsePossible"]).unwrap_or(true),
        account_balance: field(obj, &["accountBalance"]).and_then(Value::as_f64),
        balance_currency: field_str(obj, &["accountBalanceCurrency"]),
        supported_hosts,
        last_checked: None,
    };
    let account = Account {
        id,
        hoster,
        username,
        enabled,
        info,
        properties,
        created: create_time,
        modified: create_time,
    };
    AccountRecord::new(account, password, None::<String>)
}

fn plan_accounts(
    legacy_home: &Path,
    store: &Store,
    existing: &HashSet<(String, String)>,
    plan: &mut ImportPlan,
    counts: &mut ImportCounts,
    issues: &mut Vec<ImportIssue>,
) {
    let candidates = find_account_files(legacy_home);
    if candidates.is_empty() {
        return;
    }
    let mut loaded: Option<(String, Value)> = None;
    for (name, path) in &candidates {
        let rel = format!("cfg/{name}");
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                issues.push(issue(
                    IssueCode::ConfigParseError,
                    &rel,
                    None,
                    format!("read failed: {err}"),
                    Severity::Warning,
                ));
                continue;
            }
        };
        let text = if name.to_ascii_lowercase().ends_with(".ejs") {
            match decrypt_ejs(&bytes, &ACCOUNT_KEY) {
                Some(text) => text,
                None => {
                    issues.push(issue(
                        IssueCode::AccountDecryptFailed,
                        &rel,
                        None,
                        "account settings decrypt failed",
                        Severity::Warning,
                    ));
                    continue;
                }
            }
        } else {
            match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => {
                    issues.push(issue(
                        IssueCode::ConfigParseError,
                        &rel,
                        None,
                        "account settings is not utf-8",
                        Severity::Warning,
                    ));
                    continue;
                }
            }
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => {
                loaded = Some((rel, value));
                break;
            }
            Err(err) => {
                issues.push(issue(
                    IssueCode::ConfigParseError,
                    &rel,
                    None,
                    format!("json parse failed: {err}"),
                    Severity::Warning,
                ));
            }
        }
    }
    let Some((rel, value)) = loaded else {
        return;
    };
    let Some(root) = value.as_object() else {
        issues.push(issue(
            IssueCode::ConfigParseError,
            &rel,
            None,
            "account settings is not an object",
            Severity::Warning,
        ));
        return;
    };
    let account_map = field_object(root, &["accounts"]).unwrap_or(root);
    let mut seen = existing.clone();
    for (hoster_key, hoster_value) in account_map {
        let items: Vec<&Map<String, Value>> = match hoster_value {
            Value::Array(entries) => entries.iter().filter_map(Value::as_object).collect(),
            Value::Object(_) => vec![hoster_value.as_object().expect("object")],
            _ => continue,
        };
        for item in items {
            let record = convert_account(item, hoster_key, store);
            let key = (
                record.account.hoster.clone(),
                record.account.username.clone(),
            );
            if seen.contains(&key) {
                issues.push(issue(
                    IssueCode::DuplicateSkipped,
                    &rel,
                    None,
                    "account already present",
                    Severity::Warning,
                ));
                continue;
            }
            seen.insert(key);
            counts.accounts += 1;
            plan.accounts.push(record);
        }
    }
}

// ---- fingerprint and existing state ----

fn collect_legacy_files(legacy_home: &Path) -> Vec<(String, PathBuf)> {
    let cfg = legacy_home.join("cfg");
    let Ok(read) = fs::read_dir(&cfg) else {
        return Vec::new();
    };
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let relevant = (lower.starts_with("downloadlist") && lower.ends_with(".zip"))
            || (lower.starts_with("linkcollector") && lower.ends_with(".zip"))
            || (lower.contains("accountsettings")
                && (lower.ends_with(".ejs") || lower.ends_with(".json")));
        if relevant {
            files.push((format!("cfg/{name}"), path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn compute_fingerprint(files: &[(String, PathBuf)]) -> String {
    let mut hasher = Sha256::new();
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        match fs::read(path) {
            Ok(bytes) => {
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
            }
            Err(_) => hasher.update([1u8]),
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn existing_link_keys(store: &Store, crawled_links: bool) -> HashSet<(String, Option<i64>)> {
    if crawled_links {
        store
            .list_crawled_links()
            .unwrap_or_default()
            .into_iter()
            .map(|link| (link.url.clone(), legacy_uid_of_crawled(&link)))
            .collect()
    } else {
        store
            .list_all_links()
            .unwrap_or_default()
            .into_iter()
            .map(|link| (link.url.clone(), legacy_uid_of(&link)))
            .collect()
    }
}

fn existing_account_logins(store: &Store) -> HashSet<(String, String)> {
    store
        .list_accounts()
        .unwrap_or_default()
        .into_iter()
        .map(|record| (record.account.hoster, record.account.username))
        .collect()
}

fn apply_plan(
    store: &Store,
    plan: &ImportPlan,
    fingerprint: &str,
    legacy_home: &Path,
    counts: &ImportCounts,
) -> Result<(), StoreError> {
    let mut guard = store.lock_conn();
    let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for pkg in &plan.packages {
        downloads::upsert_with_properties(&tx, &pkg.package, &pkg.properties)?;
        for (index, record) in pkg.links.iter().enumerate() {
            let mut record = record.clone();
            record.position = u32::try_from(index).unwrap_or(0);
            links::upsert_record(&tx, store.key_store(), &record)?;
        }
    }
    for pkg in &plan.crawled {
        crawled::upsert_package(&tx, &pkg.package)?;
        for (index, link) in pkg.links.iter().enumerate() {
            crawled::upsert_link_at(&tx, link, u32::try_from(index).unwrap_or(0))?;
        }
    }
    for account in &plan.accounts {
        accounts::upsert(&tx, store.key_store(), account)?;
    }
    let last = json!({
        "fingerprint": fingerprint,
        "home": legacy_home.to_string_lossy(),
        "timestamp": now_ms(),
        "counts": counts,
    });
    settings::set(&tx, LAST_IMPORT_SETTING, &last)?;
    tx.commit()?;
    Ok(())
}

fn write_report(store: &Store, report: &ImportReport) {
    let logs = store.paths().logs_dir();
    if let Err(err) = fs::create_dir_all(&logs) {
        tracing::warn!(error = %err, "cannot create logs dir for import report");
        return;
    }
    let mut ts = report.finished.max(0);
    let mut path = logs.join(format!("legacy-import-{ts}.json"));
    while path.exists() {
        ts += 1;
        path = logs.join(format!("legacy-import-{ts}.json"));
    }
    let bytes = match serde_json::to_vec_pretty(report) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(error = %err, "cannot serialize import report");
            return;
        }
    };
    if let Err(err) = crate::atomic_write(&path, &bytes) {
        tracing::warn!(path = %path.display(), error = %err, "cannot write import report");
    }
}

/// Imports a legacy home read-only into `store`.
///
/// With `dry_run` true the database is not modified and no report file is
/// written.
pub fn import_dir(store: &Store, legacy_home: &Path, dry_run: bool) -> ImportReport {
    let started = now_ms();
    let mut issues: Vec<ImportIssue> = Vec::new();
    let mut counts = ImportCounts::default();
    let mut plan = ImportPlan::default();
    let cfg = legacy_home.join("cfg");
    let source_home = legacy_home.to_string_lossy().into_owned();
    let fingerprint = compute_fingerprint(&collect_legacy_files(legacy_home));
    if !cfg.is_dir() {
        issues.push(issue(
            IssueCode::ConfigParseError,
            "cfg",
            None,
            "legacy cfg directory missing",
            Severity::Error,
        ));
        return ImportReport {
            source_home,
            started,
            finished: now_ms(),
            fingerprint,
            counts,
            issues,
        };
    }
    let last = store.get_setting(LAST_IMPORT_SETTING).ok().flatten();
    let already_done = last
        .as_ref()
        .and_then(|value| value.get("fingerprint"))
        .and_then(Value::as_str)
        == Some(fingerprint.as_str());
    if already_done {
        issues.push(issue(
            IssueCode::ImportAlreadyDone,
            "cfg",
            None,
            format!("fingerprint {fingerprint} already imported"),
            Severity::Warning,
        ));
        return ImportReport {
            source_home,
            started,
            finished: now_ms(),
            fingerprint,
            counts,
            issues,
        };
    }
    let now = now_ms();
    let existing_links = existing_link_keys(store, false);
    let existing_crawled = existing_link_keys(store, true);
    let existing_accounts = existing_account_logins(store);
    let mut unmapped: BTreeMap<String, (u64, Option<String>)> = BTreeMap::new();
    if let Some((rel, parsed)) = load_list(&cfg, "downloadlist", &mut issues) {
        plan_download_list(
            &parsed,
            &rel,
            store,
            &existing_links,
            now,
            &mut plan,
            &mut counts,
            &mut issues,
            &mut unmapped,
        );
    }
    if let Some((rel, parsed)) = load_list(&cfg, "linkcollector", &mut issues) {
        plan_crawled_list(
            &parsed,
            &rel,
            store,
            &existing_crawled,
            now,
            &mut plan,
            &mut counts,
            &mut issues,
            &mut unmapped,
        );
    }
    plan_accounts(
        legacy_home,
        store,
        &existing_accounts,
        &mut plan,
        &mut counts,
        &mut issues,
    );
    let mut unmapped_sorted: Vec<(String, (u64, Option<String>))> = unmapped.into_iter().collect();
    unmapped_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (host, (count, sample)) in unmapped_sorted {
        let detail = match sample {
            Some(sample) => format!("host={host} count={count} sample={sample}"),
            None => format!("host={host} count={count}"),
        };
        issues.push(issue(
            IssueCode::PluginUnmapped,
            "cfg",
            None,
            detail,
            Severity::Warning,
        ));
    }
    if !dry_run {
        if let Err(err) = apply_plan(store, &plan, &fingerprint, legacy_home, &counts) {
            tracing::error!(error = %err, "legacy import transaction failed");
            issues.push(issue(
                IssueCode::ListEntryParseError,
                "cfg",
                None,
                format!("import transaction failed: {err}"),
                Severity::Error,
            ));
            counts = ImportCounts::default();
        }
    }
    let report = ImportReport {
        source_home,
        started,
        finished: now_ms(),
        fingerprint,
        counts,
        issues,
    };
    if !dry_run {
        write_report(store, &report);
    }
    report
}
