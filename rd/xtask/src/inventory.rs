//! Legacy Java plugin catalog scanner for `xtask inventory`.
//!
//! Scans `hoster/**/*.java` and `decrypter/**/*.java` without a Java compiler. Annotation literals
//! plus generated metadata (`getPluginDomains`, `getAnnotationNames`, `getAnnotationUrls`,
//! `buildAnnotationUrls` and known family builders) are resolved by [`crate::java_eval`].

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::java_eval::{ClassIndex, ClassKind, SourceClass};

/// Schema version of the generated catalog JSON.
pub const CATALOG_SCHEMA: u32 = 1;

/// Top-level plugin catalog emitted by `xtask inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// Catalog schema version.
    pub schema: u32,
    /// Source pin: relative root, file counts and legacy revision range.
    pub source: SourceInfo,
    /// Number of scanned hoster and decrypter records.
    pub counts: InventoryCounts,
    /// Records from `@HostPlugin` classes.
    pub hosters: Vec<PluginRecord>,
    /// Records from `@DecrypterPlugin` classes.
    pub decrypters: Vec<PluginRecord>,
    /// One record per legacy `LazyCrawlerPlugin` instance (domain group) emitted for a decrypter.
    #[serde(default)]
    pub decrypter_instances: Vec<PluginInstance>,
}

/// Source provenance stored in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Relative legacy plugin root, e.g. `JDownloader/src/jd/plugins`.
    pub root: String,
    /// Number of `.java` files scanned under the plugin root.
    pub file_count: usize,
    /// Number of classes with a `@HostPlugin` or `@DecrypterPlugin` annotation.
    pub plugin_file_count: usize,
    /// Lowest legacy `$Revision: N $` value found in annotations.
    pub revision_min: Option<u64>,
    /// Highest legacy `$Revision: N $` value found in annotations.
    pub revision_max: Option<u64>,
}

/// Record counts per plugin kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryCounts {
    /// Number of hoster records.
    pub hosters: usize,
    /// Number of decrypter records.
    pub decrypters: usize,
    /// Number of emitted legacy `LazyCrawlerPlugin` instances.
    #[serde(default)]
    pub decrypter_instances: usize,
}

/// One annotated legacy plugin class with resolved metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRecord {
    /// Fully qualified class name when a `package` declaration is present.
    pub class: String,
    /// Source path relative to the scanned plugin root, using `/` separators.
    pub file: String,
    /// Plugin display names: annotation literals, or generated names when the annotation is empty.
    pub names: Vec<String>,
    /// Domain strings resolved from `getPluginDomains()` (flattened across groups).
    pub domains: Vec<String>,
    /// `interfaceVersion` annotation argument when present.
    pub interface_version: Option<u32>,
    /// Numeric legacy revision stripped from `$Revision: N $` when present.
    pub revision: Option<u64>,
    /// Direct superclass name from the class declaration when present.
    pub extends: Option<String>,
    /// 1-based line number of the plugin annotation.
    #[serde(default)]
    pub annotation_line: usize,
    /// True when the class is declared `abstract`.
    #[serde(default)]
    pub abstract_class: bool,
    /// Resolved URL patterns in legacy LazyPlugin instance order.
    #[serde(default)]
    pub urls: Vec<String>,
    /// `annotation`, `generated`, or `unresolved`.
    #[serde(default)]
    pub url_source: String,
    /// Builder method used when `url_source` is `generated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_builder: Option<String>,
    /// Class names referenced by `@PluginDependencies`.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Script/crypto indicators found in the class source.
    #[serde(default)]
    pub script_indicators: Vec<String>,
    /// Captcha helper indicators found in the class source.
    #[serde(default)]
    pub captcha_indicators: Vec<String>,
    /// Account/login flow indicators found in the class source.
    #[serde(default)]
    pub login_indicators: Vec<String>,
    /// DRM/livestream retry indicators found in the class source.
    #[serde(default)]
    pub drm_indicators: Vec<String>,
    /// Interactive password/user-input indicators found in the class source.
    #[serde(default)]
    pub password_indicators: Vec<String>,
    /// True when the class source calls `br.getPage`.
    #[serde(default)]
    pub uses_br_get_page: bool,
    /// Number of emitted legacy LazyPlugin instances (names/url pairs).
    #[serde(default)]
    pub instance_count: usize,
    /// Why URL samples could not be generated, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_note: Option<String>,
    /// Legacy family core (`XFileSharingProBasic`, `YetiShareCore`, `KernelVideoSharingComV2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Dialect rewrites applied to resolved URL patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_rewrites: Vec<UrlRewrite>,
}

/// Record of a regex dialect rewrite from legacy pattern to shipped matcher pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlRewrite {
    /// Resolved legacy pattern (normalized only for `\Q...\E` quoting).
    pub legacy: String,
    /// Rust-regex-compatible matcher pattern.
    pub rewritten: String,
    /// Dialect features present in the legacy pattern.
    pub features: Vec<String>,
}

/// One resolved legacy `LazyCrawlerPlugin` instance: a name/domain group plus its URL pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInstance {
    /// Fully qualified class name.
    pub class: String,
    /// Zero-based instance index within the class.
    pub index: usize,
    /// Legacy display name (`LazyPlugin.getClass().getDisplayName()`).
    pub name: String,
    /// Domains of this domain group (`getPluginDomains()` entry) or `[name]` fallback.
    pub domains: Vec<String>,
    /// Resolved URL pattern for this instance.
    pub pattern: String,
    /// `annotation`, `generated`, or `unresolved`.
    pub url_source: String,
}

/// Errors raised while scanning the legacy plugin source.
#[derive(Debug, Error)]
pub enum InventoryError {
    /// Source argument does not point to a directory.
    #[error("source path is not a directory: {0}")]
    SourceNotDir(PathBuf),
    /// Source directory has neither `hoster/` nor `decrypter/`.
    #[error("source has no hoster or decrypter directory: {0}")]
    NoPluginDirs(PathBuf),
    /// File or directory read failure.
    #[error("failed reading {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A Java source file is not valid UTF-8.
    #[error("invalid utf-8 in {path}: {source}")]
    Utf8 {
        /// Path of the invalid file.
        path: PathBuf,
        /// Underlying UTF-8 error.
        #[source]
        source: std::str::Utf8Error,
    },
    /// Failed writing the inventory file.
    #[error("failed writing inventory to {path}: {source}")]
    Write {
        /// Output path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed serializing the inventory.
    #[error("failed serializing inventory: {0}")]
    Json(#[from] serde_json::Error),
}

struct RawClass {
    class_kind: ClassKind,
    source: SourceClass,
    annotation: Option<RawAnnotation>,
}

struct RawAnnotation {
    names: Vec<String>,
    urls: Vec<String>,
    interface_version: Option<u32>,
    revision: Option<u64>,
    dependencies: Vec<String>,
    line: usize,
}

/// Scans a legacy plugins root (`hoster/` and `decrypter/` below it) into a catalog.
pub fn scan(source: &Path) -> Result<Inventory, InventoryError> {
    if !source.is_dir() {
        return Err(InventoryError::SourceNotDir(source.to_path_buf()));
    }
    let hoster_dir = source.join("hoster");
    let decrypter_dir = source.join("decrypter");
    if !hoster_dir.is_dir() && !decrypter_dir.is_dir() {
        return Err(InventoryError::NoPluginDirs(source.to_path_buf()));
    }
    let mut files = Vec::new();
    collect_kind_files(source, &hoster_dir, ClassKind::Hoster, &mut files)?;
    collect_kind_files(source, &decrypter_dir, ClassKind::Decrypter, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut raw_classes = Vec::with_capacity(files.len());
    for (rel, path, kind) in files {
        let bytes = fs::read(&path).map_err(|source| InventoryError::Read {
            path: path.clone(),
            source,
        })?;
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => {
                return Err(InventoryError::Utf8 {
                    path,
                    source: err.utf8_error(),
                });
            }
        };
        let clean = sanitize_comments(&text);
        let (class_name, extends, is_abstract) = parse_class_decl(&clean, &path);
        let package = PACKAGE_RE
            .captures(&clean)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let fqcn = if package.is_empty() {
            class_name.clone()
        } else {
            format!("{package}.{class_name}")
        };
        let annotation_name = match kind {
            ClassKind::Hoster => "@HostPlugin",
            ClassKind::Decrypter => "@DecrypterPlugin",
            ClassKind::Helper => "",
        };
        let annotation = if annotation_name.is_empty() {
            None
        } else {
            parse_annotation(&clean, annotation_name)
        };
        let source_class = SourceClass {
            kind: if annotation.is_some() {
                kind
            } else {
                ClassKind::Helper
            },
            rel: rel.clone(),
            clean,
            class_name,
            fqcn,
            extends,
            is_abstract,
        };
        raw_classes.push(RawClass {
            class_kind: kind,
            source: source_class,
            annotation,
        });
    }

    let index = ClassIndex::new(raw_classes.iter().map(|raw| raw.source.clone()).collect());
    let mut hosters = Vec::new();
    let mut decrypters = Vec::new();
    let mut decrypter_instances = Vec::new();
    let mut revisions = Vec::new();

    for (idx, raw) in raw_classes.iter().enumerate() {
        let Some(annotation) = &raw.annotation else {
            continue;
        };
        let record = build_record(&index, idx, raw, annotation);
        if let Some(revision) = record.revision {
            revisions.push(revision);
        }
        let target = match raw.class_kind {
            ClassKind::Hoster => &mut hosters,
            _ => &mut decrypters,
        };
        if raw.class_kind == ClassKind::Decrypter {
            for (group_index, pattern) in record.urls.iter().enumerate() {
                let (name, domains) = instance_identity(idx, group_index, &record, &index);
                decrypter_instances.push(PluginInstance {
                    class: record.class.clone(),
                    index: group_index,
                    name,
                    domains,
                    pattern: pattern.clone(),
                    url_source: record.url_source.clone(),
                });
            }
        }
        target.push(record);
    }

    let plugin_file_count = hosters.len() + decrypters.len();
    Ok(Inventory {
        schema: CATALOG_SCHEMA,
        source: SourceInfo {
            root: source_label(source),
            file_count: raw_classes.len(),
            plugin_file_count,
            revision_min: revisions.iter().copied().min(),
            revision_max: revisions.iter().copied().max(),
        },
        counts: InventoryCounts {
            hosters: hosters.len(),
            decrypters: decrypters.len(),
            decrypter_instances: decrypter_instances.len(),
        },
        hosters,
        decrypters,
        decrypter_instances,
    })
}

fn instance_identity(
    idx: usize,
    group_index: usize,
    record: &PluginRecord,
    index: &ClassIndex,
) -> (String, Vec<String>) {
    let name = record
        .names
        .get(group_index)
        .cloned()
        .unwrap_or_else(|| format!("{}#{}", record.class, group_index));
    let domains = index
        .resolve_domains(idx)
        .and_then(|groups| groups.get(group_index).cloned())
        .filter(|group| !group.is_empty())
        .unwrap_or_else(|| vec![name.clone()]);
    (name, domains)
}

fn build_record(
    index: &ClassIndex,
    idx: usize,
    raw: &RawClass,
    annotation: &RawAnnotation,
) -> PluginRecord {
    let clean = &raw.source.clean;
    let family = index.family_of(idx);
    let domains_groups = index.resolve_domains(idx).unwrap_or_default();
    let domains: Vec<String> = domains_groups.iter().flatten().cloned().collect();
    let mut fixture_note = None;

    let (names, urls, url_source, url_builder) = if !annotation.names.is_empty() {
        let source = if annotation.urls.is_empty() {
            "unresolved"
        } else {
            "annotation"
        };
        (
            annotation.names.clone(),
            annotation.urls.clone(),
            source.to_string(),
            Some("annotation".to_string()),
        )
    } else {
        let resolved_domains = if domains_groups.is_empty() {
            Vec::new()
        } else {
            domains_groups.clone()
        };
        let mut names = index.resolve_names(idx).unwrap_or_default();
        if names.is_empty() {
            names = resolved_domains
                .iter()
                .filter_map(|group| group.first().cloned())
                .collect();
        }
        let mut urls = index.resolve_urls(idx).unwrap_or_default();
        if urls.is_empty() && !annotation.urls.is_empty() {
            urls = annotation.urls.clone();
        }
        let source = if !urls.is_empty() {
            if !annotation.urls.is_empty() && urls == annotation.urls {
                "annotation"
            } else {
                "generated"
            }
        } else {
            "unresolved"
        };
        let builder = if source == "generated" {
            detect_url_builder(clean)
        } else if source == "annotation" {
            Some("annotation".to_string())
        } else {
            None
        };
        if source == "unresolved" {
            if raw.source.is_abstract {
                fixture_note = Some(
                    "abstract base class: no names/urls and no annotation URL method".to_string(),
                );
            } else {
                fixture_note = Some("no resolvable annotation names/urls".to_string());
            }
        }
        (names, urls, source.to_string(), builder)
    };

    let names = if names.is_empty() {
        domains_groups
            .iter()
            .filter_map(|group| group.first().cloned())
            .collect()
    } else {
        names
    };
    let names_len = names.len();

    let mut url_rewrites = Vec::new();
    let urls: Vec<String> = urls
        .into_iter()
        .map(|pattern| {
            let normalized = normalize_quoted(&pattern);
            let family_lookaround = matches!(
                family.as_deref(),
                Some("XFileSharingProBasic" | "YetiShareCore")
            );
            let needs_rewrite = !normalized.is_empty()
                && (crate::dialect::features_of(&normalized)
                    .iter()
                    .any(|f| *f != "quote-escape")
                    || Regex::new(&normalized).is_err());
            if needs_rewrite && !family_lookaround {
                if let Some(rewritten) = crate::dialect::rewrite_pattern(&normalized) {
                    if Regex::new(&rewritten).is_ok() {
                        let features = crate::dialect::features_of(&normalized)
                            .into_iter()
                            .map(str::to_string)
                            .collect();
                        url_rewrites.push(UrlRewrite {
                            legacy: normalized,
                            rewritten: rewritten.clone(),
                            features,
                        });
                        return rewritten;
                    }
                }
            }
            normalized
        })
        .collect();

    if url_source == "generated" && names.len() != urls.len() && fixture_note.is_none() {
        fixture_note = Some(format!(
            "generated names ({}) and patterns ({}) length mismatch",
            names.len(),
            urls.len()
        ));
    }

    let script_indicators =
        collect_indicators(clean, &["ScriptEngine", "JSContext", "Rhino", "CryptoJS"]);
    let captcha_indicators = collect_indicators(
        clean,
        &[
            "CaptchaHelper",
            "ERROR_CAPTCHA",
            "CloudflareTurnstile",
            "RecaptchaV2",
            "HCaptcha",
        ],
    );
    let login_indicators = collect_indicators(
        clean,
        &[
            "AccountRequiredException",
            "getValidAccount",
            "loginWebsite",
            "AccountController",
            "isLoggedin",
            "AccountInvalidException",
        ],
    );
    let drm_indicators = collect_indicators(clean, &["UNSUPPORTED_DRM", "UNSUPPORTED_LIVESTREAM"]);
    let password_indicators = collect_indicators(
        clean,
        &[
            "getUserInput",
            "getPassword",
            "requestPassword",
            "setPassword",
        ],
    );
    let uses_br_get_page = BR_GET_PAGE_RE.is_match(clean);

    PluginRecord {
        class: raw.source.fqcn.clone(),
        file: raw.source.rel.clone(),
        names,
        domains,
        interface_version: annotation.interface_version,
        revision: annotation.revision,
        extends: raw.source.extends.clone(),
        annotation_line: annotation.line,
        abstract_class: raw.source.is_abstract,
        urls,
        url_source,
        url_builder,
        dependencies: annotation.dependencies.clone(),
        script_indicators,
        captcha_indicators,
        login_indicators,
        drm_indicators,
        password_indicators,
        uses_br_get_page,
        instance_count: names_len,
        fixture_note,
        family,
        url_rewrites,
    }
}

fn collect_indicators(clean: &str, tokens: &[&str]) -> Vec<String> {
    tokens
        .iter()
        .filter(|token| clean.contains(**token))
        .map(|token| (*token).to_string())
        .collect()
}

static PACKAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*package\s+([\w.]+)\s*;").expect("package pattern compiles")
});
static BR_GET_PAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bbr\.getPage\s*\(").expect("br.getPage pattern compiles"));

fn detect_url_builder(clean: &str) -> Option<String> {
    let body = find_method_body(clean, "getAnnotationUrls").unwrap_or_default();
    for (needle, label) in [
        (
            "XFileSharingProBasic.buildAnnotationUrls",
            "XFileSharingProBasic.buildAnnotationUrls",
        ),
        (
            "YetiShareCore.buildAnnotationUrls",
            "YetiShareCore.buildAnnotationUrls",
        ),
        (
            "KernelVideoSharingComV2.buildAnnotationUrls",
            "KernelVideoSharingComV2.buildAnnotationUrls",
        ),
        (
            "EvilangelCore.buildAnnotationUrls",
            "EvilangelCore.buildAnnotationUrls",
        ),
        ("buildAnnotationUrls(", "buildAnnotationUrls"),
        (
            "getDefaultAnnotationPatternPart",
            "getDefaultAnnotationPatternPart",
        ),
    ] {
        if body.contains(needle) {
            return Some(label.to_string());
        }
    }
    if body.contains("getAnnotationNames") {
        return Some("getAnnotationUrls".to_string());
    }
    Some("getAnnotationUrls".to_string())
}

fn find_method_body(clean: &str, name: &str) -> Option<String> {
    let bytes = clean.as_bytes();
    let mut depth = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(clean, pos),
            b'\'' => pos = skip_char(clean, pos),
            b'{' => {
                depth += 1;
                pos += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                pos += 1;
            }
            c if depth == 1 && is_ident_start(c) => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                    pos += 1;
                }
                if &clean[start..pos] != name {
                    continue;
                }
                let cursor = skip_ws(bytes, pos);
                if bytes.get(cursor) != Some(&b'(') {
                    continue;
                }
                let close = matching_delim(clean, cursor, b'(', b')')?;
                let mut after = skip_ws(bytes, close + 1);
                if clean[after..].starts_with("throws") {
                    while after < bytes.len() && bytes[after] != b'{' && bytes[after] != b';' {
                        after += 1;
                    }
                    after = skip_ws(bytes, after);
                }
                if bytes.get(after) == Some(&b'{') {
                    let end = matching_delim(clean, after, b'{', b'}')?;
                    return Some(clean[after + 1..end].to_string());
                }
            }
            _ => pos += 1,
        }
    }
    None
}

fn parse_annotation(clean: &str, name: &str) -> Option<RawAnnotation> {
    let annotation = find_annotation(clean, name)?;
    let body = &clean[annotation.body_start..annotation.body_end];
    let parse_array = |key: &str| -> Vec<String> {
        find_field(body, key)
            .map(|value| {
                crate::java_eval::eval_annotation_string_array(clean, value)
                    .unwrap_or_else(|| parse_string_set(value))
            })
            .unwrap_or_default()
    };
    let names: Vec<String> = parse_array("names")
        .into_iter()
        .filter(|name| !name.is_empty())
        .collect();
    let urls = parse_array("urls");
    let interface_version = find_field(body, "interfaceVersion").and_then(parse_u32_prefix);
    let revision = find_field(body, "revision").and_then(parse_revision);
    let dependencies = find_annotation(clean, "@PluginDependencies")
        .map(|dep| {
            let dep_body = &clean[dep.body_start..dep.body_end];
            CLASS_LITERAL_RE
                .captures_iter(dep_body)
                .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let line = clean[..annotation.start]
        .bytes()
        .filter(|b| *b == b'\n')
        .count()
        + 1;
    Some(RawAnnotation {
        names,
        urls,
        interface_version,
        revision,
        dependencies,
        line,
    })
}

static CLASS_LITERAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$.]*)\.class\b").expect("class literal pattern compiles")
});

pub(crate) fn normalize_quoted(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let bytes = pattern.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'\\' && bytes.get(pos + 1) == Some(&b'Q') {
            if let Some(rel_end) = pattern[pos + 2..].find("\\E") {
                let quoted = &pattern[pos + 2..pos + 2 + rel_end];
                out.push_str(&regex::escape(quoted));
                pos = pos + 2 + rel_end + 2;
                continue;
            }
        }
        let ch = pattern[pos..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

fn source_label(source: &Path) -> String {
    let components: Vec<String> = source
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(idx) = components.iter().position(|c| c == "JDownloader") {
        return components[idx..].join("/");
    }
    source
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("legacy-plugins")
        .to_string()
}

fn collect_kind_files(
    source: &Path,
    dir: &Path,
    kind: ClassKind,
    out: &mut Vec<(String, PathBuf, ClassKind)>,
) -> Result<(), InventoryError> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut paths = Vec::new();
    collect_java_files(dir, &mut paths)?;
    for path in paths {
        let rel = relative_display(source, &path);
        out.push((rel, path, kind));
    }
    Ok(())
}

fn collect_java_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), InventoryError> {
    let entries = fs::read_dir(dir).map_err(|source| InventoryError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| InventoryError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| InventoryError::Read {
            path: entry.path(),
            source,
        })?;
        children.push((entry.path(), file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, file_type) in children {
        if file_type.is_dir() {
            collect_java_files(&path, out)?;
        } else if file_type.is_file() && path.extension() == Some(OsStr::new("java")) {
            out.push(path);
        }
    }
    Ok(())
}

fn parse_class_decl(clean: &str, path: &Path) -> (String, Option<String>, bool) {
    let fallback = path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("Unknown")
        .to_string();
    let bytes = clean.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => pos = skip_string(clean, pos),
            b'\'' => pos = skip_char(clean, pos),
            c if is_ident_start(c) => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                    pos += 1;
                }
                if &clean[start..pos] == "class" {
                    // Skip whitespace, then class name.
                    pos = skip_ws(bytes, pos);
                    let name_start = pos;
                    while pos < bytes.len() && is_ident_byte(bytes[pos]) {
                        pos += 1;
                    }
                    let name = if name_start == pos {
                        fallback.clone()
                    } else {
                        clean[name_start..pos].to_string()
                    };
                    // `extends` before the class body brace.
                    let mut cursor = pos;
                    let mut extends = None;
                    while cursor < bytes.len() && bytes[cursor] != b'{' {
                        if bytes[cursor] == b'"' {
                            cursor = skip_string(clean, cursor);
                            continue;
                        }
                        if clean[cursor..].starts_with("extends") {
                            let after = cursor + "extends".len();
                            if after < bytes.len() && !is_ident_byte(bytes[after]) {
                                let mut k = skip_ws(bytes, after);
                                let ext_start = k;
                                while k < bytes.len()
                                    && (is_ident_byte(bytes[k]) || bytes[k] == b'.')
                                {
                                    k += 1;
                                }
                                if ext_start < k {
                                    extends = Some(clean[ext_start..k].to_string());
                                }
                                cursor = k;
                                continue;
                            }
                        }
                        cursor += 1;
                    }
                    // Look back for `abstract` before the `class` token.
                    let before = clean[..start].trim_end();
                    let is_abstract = before
                        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                        .next()
                        .is_some_and(|word| word == "abstract");
                    return (name, extends, is_abstract);
                }
            }
            _ => pos += 1,
        }
    }
    (fallback, None, false)
}

fn relative_display(source: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(source).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

struct Annotation {
    start: usize,
    body_start: usize,
    body_end: usize,
}

fn find_annotation(clean: &str, name: &str) -> Option<Annotation> {
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(clean, i),
            b'\'' => i = skip_char(clean, i),
            b'@' => {
                if clean[i..].starts_with(name) {
                    let after = i + name.len();
                    if after >= bytes.len() || !is_ident_byte(bytes[after]) {
                        let j = skip_ws(bytes, after);
                        if j < bytes.len() && bytes[j] == b'(' {
                            let close = matching_delim(clean, j, b'(', b')')?;
                            return Some(Annotation {
                                start: i,
                                body_start: j + 1,
                                body_end: close,
                            });
                        }
                        return None;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn find_field<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(src, i),
            b'\'' => i = skip_char(src, i),
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                if &src[start..i] == key {
                    let mut j = skip_ws(bytes, i);
                    if j < bytes.len() && bytes[j] == b'=' {
                        j = skip_ws(bytes, j + 1);
                        return Some(&src[j..]);
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_string_set(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let Some(open) = bytes.iter().position(|b| !b.is_ascii_whitespace()) else {
        return Vec::new();
    };
    if bytes[open] != b'{' {
        return Vec::new();
    }
    let Some(close) = matching_delim(value, open, b'{', b'}') else {
        return Vec::new();
    };
    let inner = &value[open + 1..close];
    let inner_bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < inner_bytes.len() {
        if inner_bytes[i] == b'"' {
            match parse_string_at(inner, i) {
                Some((text, next)) => {
                    out.push(text);
                    i = next;
                }
                None => break,
            }
        } else {
            i += 1;
        }
    }
    out
}

fn parse_u32_prefix(value: &str) -> Option<u32> {
    let trimmed = value.trim_start();
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_revision(value: &str) -> Option<u64> {
    let trimmed = value.trim_start();
    if trimmed.starts_with('"') {
        let (text, _) = parse_string_at(trimmed, 0)?;
        return first_number(&text);
    }
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn first_number(text: &str) -> Option<u64> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Serializes an inventory as pretty JSON with a trailing newline.
pub fn render_json(inventory: &Inventory) -> Result<String, InventoryError> {
    let mut json = serde_json::to_string_pretty(inventory)?;
    json.push('\n');
    Ok(json)
}

/// Renders and writes the inventory JSON, creating parent directories when needed.
pub fn write_inventory(inventory: &Inventory, path: &Path) -> Result<(), InventoryError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| InventoryError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let json = render_json(inventory)?;
    fs::write(path, json).map_err(|source| InventoryError::Write {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn parse_string_at(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        i += 2;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        i += 2;
                    }
                    b'"' | b'\'' | b'\\' | b'/' => {
                        out.push(esc as char);
                        i += 2;
                    }
                    b'u' => {
                        let end = i + 6;
                        let hex_ok = end <= bytes.len()
                            && bytes[i + 2..end].iter().all(u8::is_ascii_hexdigit);
                        if hex_ok {
                            let code = u32::from_str_radix(&src[i + 2..end], 16).unwrap_or(0);
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                            i = end;
                        } else {
                            out.push('u');
                            i += 2;
                        }
                    }
                    other if other.is_ascii() => {
                        out.push(other as char);
                        i += 2;
                    }
                    _ => {
                        out.push('\\');
                        i += 1;
                    }
                }
            }
            _ => {
                let ch = src[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

pub(crate) fn sanitize_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_string(src, i),
            b'\'' => i = skip_char(src, i),
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                let mut j = i;
                while j < bytes.len() && bytes[j] != b'\n' {
                    out[j] = b' ';
                    j += 1;
                }
                i = j;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let mut j = i;
                while j < bytes.len() {
                    if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
                        out[j] = b' ';
                        out[j + 1] = b' ';
                        j += 2;
                        break;
                    }
                    if bytes[j] != b'\n' && bytes[j] != b'\r' {
                        out[j] = b' ';
                    }
                    j += 1;
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("comment blanking keeps valid utf-8")
}

pub(crate) fn skip_string(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

pub(crate) fn skip_char(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\'' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

pub(crate) fn matching_delim(src: &str, open: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i = skip_string(src, i);
                continue;
            }
            b'\'' => {
                i = skip_char(src, i);
                continue;
            }
            ch if ch == open_ch => depth += 1,
            ch if ch == close_ch => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(crate) fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

pub(crate) fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

pub(crate) fn is_ident_byte(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn sample_tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "hoster/SampleHost.java",
            r#"package jd.plugins.hoster;

import jd.plugins.HostPlugin;

@HostPlugin(revision = "$Revision: 12345 $", interfaceVersion = 3, names = { "example.com", "www.example.org" }, urls = { "https?://(?:www\\.)?example\\.com/file/(?:[a-z0-9]{4})", "https?://www\\.example\\.org/file/(?:[a-z0-9]{4})" })
public class SampleHost extends PluginForHost {
    public static final String MAIN_DOMAIN = "example.org";

    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        // comment with ret.add(new String[] { "ignored.example" });
        ret.add(new String[] { "example.com", MAIN_DOMAIN });
        return ret;
    }
}
"#,
        );
        write(
            dir.path(),
            "hoster/nested/NestedHost.java",
            r#"package jd.plugins.hoster;

@HostPlugin(revision = "$Revision: 9 $", names = {}, urls = {})
public class NestedHost extends XFileSharingProBasic {
    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        ret.add(new String[] { "nested.example" });
        return ret;
    }

    public static String[] getAnnotationNames() {
        return buildAnnotationNames(getPluginDomains());
    }

    public static String[] getAnnotationUrls() {
        return buildAnnotationUrls(getPluginDomains());
    }
}
"#,
        );
        write(
            dir.path(),
            "hoster/Helper.java",
            "package jd.plugins.hoster;\nclass Helper {}\n",
        );
        write(
            dir.path(),
            "decrypter/SampleDecrypter.java",
            r#"package jd.plugins.decrypter;

@DecrypterPlugin(
    revision = "$Revision: 77 $",
    interfaceVersion = 2,
    names = {},
    urls = { "https?://(?:www\\.)?example\\.com/folder/([a-z0-9]+)[)]" }
)
@PluginDependencies(dependencies = { SampleHost.class })
public class SampleDecrypter extends PluginForDecrypt implements Runnable {
    private static List<String[]> getPluginDomains() {
        return SampleHost.getPluginDomains();
    }

    public static String[] getAnnotationNames() {
        return buildAnnotationNames(getPluginDomains());
    }

    public static String[] getAnnotationUrls() {
        final List<String> ret = new ArrayList<String>();
        for (final String[] domains : getPluginDomains()) {
            ret.add("https?://(?:www\\.)?" + buildHostsPatternPart(domains) + "/([a-z0-9]+)");
        }
        return ret.toArray(new String[0]);
    }
}
"#,
        );
        dir
    }

    #[test]
    fn scans_annotations_domains_and_metadata() {
        let tree = sample_tree();
        let inventory = scan(tree.path()).unwrap();
        assert_eq!(inventory.schema, CATALOG_SCHEMA);
        assert_eq!(inventory.counts.hosters, 2);
        assert_eq!(inventory.counts.decrypters, 1);
        assert_eq!(inventory.source.file_count, 4);
        assert_eq!(inventory.source.plugin_file_count, 3);
        assert_eq!(inventory.source.revision_min, Some(9));
        assert_eq!(inventory.source.revision_max, Some(12345));

        let sample = inventory
            .hosters
            .iter()
            .find(|r| r.file == "hoster/SampleHost.java")
            .unwrap();
        assert_eq!(sample.class, "jd.plugins.hoster.SampleHost");
        assert_eq!(sample.names, vec!["example.com", "www.example.org"]);
        assert_eq!(sample.domains, vec!["example.com", "example.org"]);
        assert_eq!(sample.interface_version, Some(3));
        assert_eq!(sample.revision, Some(12345));
        assert_eq!(sample.extends.as_deref(), Some("PluginForHost"));
        assert_eq!(sample.url_source, "annotation");
        assert_eq!(sample.urls.len(), 2);

        let nested = inventory
            .hosters
            .iter()
            .find(|r| r.file == "hoster/nested/NestedHost.java")
            .unwrap();
        assert_eq!(nested.class, "jd.plugins.hoster.NestedHost");
        assert_eq!(nested.names, vec!["nested.example"]);
        assert_eq!(nested.domains, vec!["nested.example"]);
        assert_eq!(nested.interface_version, None);
        assert_eq!(nested.revision, Some(9));
        assert_eq!(nested.extends.as_deref(), Some("XFileSharingProBasic"));
        assert_eq!(nested.url_source, "generated");
        assert_eq!(nested.urls.len(), 1);
        assert!(nested.urls[0].starts_with("https?://(?:www\\.)?(?:nested\\.example)"));

        let decrypter = &inventory.decrypters[0];
        assert_eq!(decrypter.class, "jd.plugins.decrypter.SampleDecrypter");
        assert_eq!(decrypter.file, "decrypter/SampleDecrypter.java");
        assert_eq!(decrypter.names, vec!["example.com"]);
        assert_eq!(decrypter.domains, vec!["example.com", "example.org"]);
        assert_eq!(decrypter.interface_version, Some(2));
        assert_eq!(decrypter.revision, Some(77));
        assert_eq!(decrypter.extends.as_deref(), Some("PluginForDecrypt"));
        assert_eq!(decrypter.dependencies, vec!["SampleHost"]);
        assert_eq!(decrypter.url_source, "generated");
        assert_eq!(decrypter.urls.len(), 1);
        assert_eq!(
            decrypter.urls[0],
            "https?://(?:www\\.)?(?:example\\.com|example\\.org)/([a-z0-9]+)"
        );
        assert_eq!(inventory.decrypter_instances.len(), 1);
        assert_eq!(inventory.decrypter_instances[0].name, "example.com");
        assert_eq!(
            inventory.decrypter_instances[0].domains,
            vec!["example.com", "example.org"]
        );

        let json = render_json(&inventory).unwrap();
        let parsed: Inventory = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, inventory);
    }

    #[test]
    fn rejects_missing_source_and_empty_tree() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        assert!(matches!(
            scan(&missing),
            Err(InventoryError::SourceNotDir(_))
        ));
        assert!(matches!(
            scan(dir.path()),
            Err(InventoryError::NoPluginDirs(_))
        ));
    }

    #[test]
    fn parses_escaped_strings_and_unicode_escapes() {
        let (text, next) = parse_string_at(r#""a\"b\\c\u0041""#, 0).unwrap();
        assert_eq!(text, "a\"b\\cA");
        assert_eq!(next, r#""a\"b\\c\u0041""#.len());
        assert_eq!(parse_u32_prefix(" 12 "), Some(12));
        assert_eq!(parse_u32_prefix("x"), None);
        assert_eq!(parse_revision(r#""$Revision: 54289 $""#), Some(54289));
        assert_eq!(parse_revision("42"), Some(42));
    }

    #[test]
    fn normalizes_quoted_host_patterns() {
        assert_eq!(
            normalize_quoted(r"(?:\Qexample.com\E|\Qexample.org\E)/x"),
            r"(?:example\.com|example\.org)/x"
        );
        assert_eq!(normalize_quoted(r"a\.com/x"), r"a\.com/x");
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn resolves_generated_metadata_rewrites_and_families() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "hoster/FamilyHost.java",
            r#"package jd.plugins.hoster;
@HostPlugin(revision = "$Revision: 5 $", names = {}, urls = {})
public class FamilyHost extends XFileSharingProBasic {
    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        ret.add(new String[] { "family.example" });
        return ret;
    }
    public static String[] getAnnotationNames() { return buildAnnotationNames(getPluginDomains()); }
    public static String[] getAnnotationUrls() { return buildAnnotationUrls(getPluginDomains()); }
}
"#,
        );
        write(
            dir.path(),
            "decrypter/LookaroundFolder.java",
            r#"package jd.plugins.decrypter;
@DecrypterPlugin(revision = "$Revision: 7 $", interfaceVersion = 3, names = { "look.example" }, urls = { "https?://look\\.example/(?!bad).+" })
@PluginDependencies(dependencies = { FamilyHost.class })
public class LookaroundFolder extends PornEmbedParser {
    @Override public ArrayList<DownloadLink> decryptIt(CryptedLink p, ProgressController pr) throws Exception {
        br.getPage(p.getCryptedUrl());
        return null;
    }
}
"#,
        );
        write(
            dir.path(),
            "decrypter/TwoGroups.java",
            r#"package jd.plugins.decrypter;
@DecrypterPlugin(revision = "$Revision: 8 $", interfaceVersion: 2, names = {}, urls = {})
public class TwoGroups extends PluginForDecrypt {
    public static String PREFIX = "https?://(?:www\\.)?";
    public static List<String[]> getPluginDomains() {
        final List<String[]> ret = new ArrayList<String[]>();
        ret.add(new String[] { "one.example", "uno.example" });
        ret.add(new String[] { "two.example" });
        return ret;
    }
    public static String[] getAnnotationNames() { return buildAnnotationNames(getPluginDomains()); }
    public static String[] getAnnotationUrls() {
        final List<String> ret = new ArrayList<String>();
        for (final String[] domains : getPluginDomains()) {
            ret.add(PREFIX + buildHostsPatternPart(domains) + "/item/([0-9]+)");
        }
        return ret.toArray(new String[0]);
    }
    @Override public ArrayList<DownloadLink> decryptIt(CryptedLink p, ProgressController pr) { return null; }
}
"#,
        );
        write(
            dir.path(),
            "decrypter/ConstAnn.java",
            r#"package jd.plugins.decrypter;
@DecrypterPlugin(revision = "$Revision: 9 $", interfaceVersion: 2, names = { "const.example" }, urls = { ConstAnn.A + "|" + ConstAnn.B })
public class ConstAnn extends PluginForDecrypt {
    protected static final String A = "https?://a\\.example/([0-9]+)";
    protected static final String B = "https?://b\\.example/([a-z]+)";
}
"#,
        );

        let inventory = scan(dir.path()).unwrap();
        assert_eq!(inventory.counts.hosters, 1);
        assert_eq!(inventory.counts.decrypters, 3);
        assert_eq!(inventory.source.revision_max, Some(9));

        let hoster = &inventory.hosters[0];
        assert_eq!(hoster.family.as_deref(), Some("XFileSharingProBasic"));
        assert!(
            hoster.urls[0].contains("(?!"),
            "family lookaround stays legacy evidence"
        );
        assert!(hoster.url_rewrites.is_empty());

        let look = inventory
            .decrypters
            .iter()
            .find(|record| record.class.ends_with("LookaroundFolder"))
            .unwrap();
        assert_eq!(look.extends.as_deref(), Some("PornEmbedParser"));
        assert_eq!(look.dependencies, vec!["FamilyHost"]);
        assert!(look.uses_br_get_page);
        assert_eq!(look.urls.len(), 1);
        assert!(Regex::new(&look.urls[0]).is_ok(), "{}", look.urls[0]);
        assert!(!look.urls[0].contains("(?!"));
        assert_eq!(look.url_rewrites.len(), 1);
        assert!(look.url_rewrites[0].legacy.contains("(?!"));

        let two = inventory
            .decrypters
            .iter()
            .find(|record| record.class.ends_with("TwoGroups"))
            .unwrap();
        assert_eq!(two.urls.len(), 2);
        assert_eq!(two.instance_count, 2);
        assert_eq!(
            two.urls[0],
            "https?://(?:www\\.)?(?:one\\.example|uno\\.example)/item/([0-9]+)"
        );
        assert_eq!(
            two.urls[1],
            "https?://(?:www\\.)?(?:two\\.example)/item/([0-9]+)"
        );
        let two_instances: Vec<_> = inventory
            .decrypter_instances
            .iter()
            .filter(|instance| instance.class.ends_with("TwoGroups"))
            .collect();
        assert_eq!(two_instances.len(), 2);
        assert_eq!(two_instances[0].name, "one.example");
        assert_eq!(two_instances[0].domains, vec!["one.example", "uno.example"]);
        assert_eq!(two_instances[1].name, "two.example");

        let ann = inventory
            .decrypters
            .iter()
            .find(|record| record.class.ends_with("ConstAnn"))
            .unwrap();
        assert_eq!(ann.urls.len(), 1);
        assert!(ann.urls[0].contains("https?://a\\.example/"));
        assert!(ann.urls[0].contains("https?://b\\.example/"));
    }

    #[test]
    fn blocks_on_non_utf8_and_has_no_plugin_dirs_errors() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("decrypter")).unwrap();
        fs::write(dir.path().join("decrypter/Bad.java"), [0xffu8, 0xfe]).unwrap();
        assert!(matches!(scan(dir.path()), Err(InventoryError::Utf8 { .. })));
    }
}
