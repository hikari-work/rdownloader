//! Shared condition compilation and evaluation for packagizer and link filters.

use rd_core::LinkOrigin;
use rd_core::{Availability, CrawledLink, PackagizerContext};

use crate::packagizer::rule::{
    BooleanMatchType, BooleanStatusFilter, CompiledRegex, FilesizeFilter, FiletypeFilter,
    FilterMatchType, OnlineStatus, OnlineStatusFilter, OriginFilter, PluginStatus,
    PluginStatusFilter, RegexError, RegexFilter, RuleCondition, SizeMatchType, TypeMatchType,
};
use crate::packagizer::tags::file_extension;
use crate::props;

/// Compiled form of a rule's condition set.
pub(crate) struct CompiledConditions {
    match_always: bool,
    filename: Option<CompiledRegex>,
    package_name: Option<CompiledRegex>,
    comment: Option<CompiledRegex>,
    hoster_url: Option<CompiledRegex>,
    source_url: Option<CompiledRegex>,
    filesize: Option<FilesizeFilter>,
    filetype: Option<CompiledFiletype>,
    origin: Option<OriginFilter>,
    online_status: Option<OnlineStatusFilter>,
    plugin_status: Option<PluginStatusFilter>,
    link_enabled: Option<BooleanStatusFilter>,
    dl_dupe: Option<BooleanStatusFilter>,
    lg_dupe: Option<BooleanStatusFilter>,
    /// Hoster-dependent conditions require hoster data (pre-linkcheck skip).
    pub(crate) requires_hoster: bool,
}

struct CompiledFiletype {
    filter: FiletypeFilter,
    custom: Vec<CompiledRegex>,
}

/// Match outcome with captures feeding `<jd:source:N/>`, `<jd:hoster:N/>`, `orgfilename:N`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConditionMatch {
    pub(crate) matched: bool,
    pub(crate) source_captures: Vec<String>,
    pub(crate) hoster_captures: Vec<String>,
    pub(crate) filename_captures: Vec<String>,
    pub(crate) package_captures: Vec<String>,
}

fn compile_enabled(filter: &RegexFilter) -> Result<Option<CompiledRegex>, RegexError> {
    if filter.enabled {
        CompiledRegex::compile(filter).map(Some)
    } else {
        Ok(None)
    }
}

/// Compiles every enabled condition; invalid patterns fail the rule.
pub(crate) fn compile_conditions(cond: &RuleCondition) -> Result<CompiledConditions, RegexError> {
    let filetype = if cond.filetype.enabled {
        let mut custom = Vec::new();
        if !cond.filetype.customs.trim().is_empty() {
            if cond.filetype.use_regex {
                let f = RegexFilter {
                    enabled: true,
                    match_type: crate::packagizer::rule::MatchType::Equals,
                    regex: cond.filetype.customs.clone(),
                    use_regex: true,
                };
                custom.push(CompiledRegex::compile(&f)?);
            } else {
                for part in cond.filetype.customs.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let f = RegexFilter {
                        enabled: true,
                        match_type: crate::packagizer::rule::MatchType::Equals,
                        regex: part.to_owned(),
                        use_regex: false,
                    };
                    custom.push(CompiledRegex::compile(&f)?);
                }
            }
        }
        Some(CompiledFiletype {
            filter: cond.filetype.clone(),
            custom,
        })
    } else {
        None
    };
    Ok(CompiledConditions {
        match_always: cond.match_always.map(|f| f.enabled).unwrap_or(false),
        filename: compile_enabled(&cond.filename)?,
        package_name: compile_enabled(&cond.package_name)?,
        comment: compile_enabled(&cond.comment)?,
        hoster_url: compile_enabled(&cond.hoster_url)?,
        source_url: compile_enabled(&cond.source_url)?,
        filesize: cond.filesize.enabled.then(|| cond.filesize.clone()),
        filetype,
        origin: cond.origin.enabled.then(|| cond.origin.clone()),
        online_status: cond
            .online_status
            .enabled
            .then(|| cond.online_status.clone()),
        plugin_status: cond
            .plugin_status
            .enabled
            .then(|| cond.plugin_status.clone()),
        link_enabled: cond.link_enabled.enabled.then_some(cond.link_enabled),
        dl_dupe: cond.dl_dupe.enabled.then_some(cond.dl_dupe),
        lg_dupe: cond.lg_dupe.enabled.then_some(cond.lg_dupe),
        requires_hoster: cond.hoster_url.enabled || cond.plugin_status.enabled,
    })
}

/// Evaluates all enabled conditions (logical AND); `matchAlways` bypasses them.
pub(crate) fn evaluate_conditions(
    compiled: &CompiledConditions,
    link: &CrawledLink,
    ctx: Option<&PackagizerContext>,
    after_online_check: bool,
) -> ConditionMatch {
    let mut result = ConditionMatch::default();
    if compiled.match_always {
        result.matched = true;
        return result;
    }
    if compiled.requires_hoster && !after_online_check && effective_host(link).is_empty() {
        return result;
    }
    if let Some(f) = &compiled.online_status {
        if !after_online_check || !online_matches(f, link) {
            return result;
        }
    }
    if let Some(f) = &compiled.plugin_status {
        if !after_online_check || !plugin_matches(f, link) {
            return result;
        }
    }
    if let Some(f) = &compiled.link_enabled {
        if !bool_matches(f, link.enabled) {
            return result;
        }
    }
    if let Some(f) = &compiled.origin {
        let origin = link.origin.or_else(|| ctx.and_then(|c| c.origin));
        let Some(origin) = origin else {
            return result;
        };
        if !origin_matches(f, origin) {
            return result;
        }
    }
    if let Some(f) = &compiled.dl_dupe {
        let value = props::bool_prop(link, "dupe.downloadList")
            .or_else(|| props::bool_prop(link, "dupeDownloadList"))
            .or_else(|| props::bool_prop(link, "dlDupe"))
            .unwrap_or(false);
        if !bool_matches(f, value) {
            return result;
        }
    }
    if let Some(f) = &compiled.lg_dupe {
        let value = props::bool_prop(link, "dupe.linkgrabber")
            .or_else(|| props::bool_prop(link, "dupeLinkgrabber"))
            .or_else(|| props::bool_prop(link, "lgDupe"))
            .unwrap_or(false);
        if !bool_matches(f, value) {
            return result;
        }
    }
    if let Some(f) = &compiled.filesize {
        if !after_online_check {
            return result;
        }
        let Some(size) = link.size else {
            return result;
        };
        let between = f.from <= size && size <= f.to;
        let matched = match f.match_type {
            SizeMatchType::Between => between,
            SizeMatchType::NotBetween => !between,
        };
        if !matched {
            return result;
        }
    }
    if let Some(ft) = &compiled.filetype {
        if !after_online_check {
            return result;
        }
        let ext = file_extension(&link.name);
        if ext.is_empty() || !ft.matches(&ext) {
            return result;
        }
    }
    if let Some(f) = &compiled.hoster_url {
        let host = effective_host(link);
        let raw_host = !host.is_empty() && f.raw_is_match(&host);
        let raw_url = f.raw_is_match(&link.url);
        let raw = raw_host || raw_url;
        let matched = if f.match_type().is_inverted() {
            !raw
        } else {
            raw
        };
        if !matched {
            return result;
        }
        if !f.match_type().is_inverted() {
            if raw_host {
                result.hoster_captures = f.captures(&host);
            } else if raw_url {
                result.hoster_captures = f.captures(&link.url);
            }
        }
    }
    if let Some(f) = &compiled.source_url {
        let mut sources: Vec<String> = Vec::new();
        if let Some(ctx) = ctx {
            if let Some(source) = &ctx.source_url {
                if !source.is_empty() {
                    sources.push(source.clone());
                }
            }
        }
        if let Some(origin) = &link.url_origin {
            if !origin.is_empty() && !sources.contains(origin) {
                sources.push(origin.clone());
            }
        }
        if !link.url.is_empty() && !sources.contains(&link.url) {
            sources.push(link.url.clone());
        }
        if sources.is_empty() {
            return result;
        }
        if f.match_type().is_inverted() {
            if sources.iter().any(|s| f.raw_is_match(s)) {
                return result;
            }
        } else {
            let hit = sources.iter().rev().find(|s| f.raw_is_match(s)).cloned();
            let Some(hit) = hit else {
                return result;
            };
            result.source_captures = f.captures(&hit);
        }
    }
    if let Some(f) = &compiled.package_name {
        let package = current_package_name(link, ctx);
        if package.is_empty() || !f.is_match(&package) {
            return result;
        }
        result.package_captures = f.captures(&package);
    }
    if let Some(f) = &compiled.filename {
        if link.name.is_empty() || !f.is_match(&link.name) {
            return result;
        }
        result.filename_captures = f.captures(&link.name);
    }
    if let Some(f) = &compiled.comment {
        let comment = current_comment(link);
        if comment.is_empty() || !f.is_match(&comment) {
            return result;
        }
    }
    result.matched = true;
    result
}

/// Package name currently in effect for filters and tags.
pub(crate) fn current_package_name(link: &CrawledLink, ctx: Option<&PackagizerContext>) -> String {
    if let Some(ctx) = ctx {
        if let Some(name) = &ctx.package_name {
            if !name.is_empty() {
                return name.clone();
            }
        }
    }
    if let Some(name) = props::string_prop(link, props::PACKAGE_NAME) {
        if !name.is_empty() {
            return name;
        }
    }
    props::desired_package_info(link)
        .name
        .filter(|n| !n.is_empty())
        .unwrap_or_default()
}

/// Link comment currently in effect.
pub(crate) fn current_comment(link: &CrawledLink) -> String {
    props::string_prop(link, props::COMMENT).unwrap_or_default()
}

/// Host token (link.hoster or parsed from URL).
pub(crate) fn effective_host(link: &CrawledLink) -> String {
    if !link.hoster.is_empty() {
        return link.hoster.to_ascii_lowercase();
    }
    rd_core::host_from_url(&link.url)
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn online_matches(filter: &OnlineStatusFilter, link: &CrawledLink) -> bool {
    let Some(target) = filter.online_status else {
        return false;
    };
    let Some(state) = (match link.availability {
        Availability::Online => Some(OnlineStatus::Online),
        Availability::Offline => Some(OnlineStatus::Offline),
        Availability::Uncheckable => Some(OnlineStatus::Uncheckable),
        Availability::Unchecked => None,
    }) else {
        return false;
    };
    let eq = state == target;
    match filter.match_type {
        FilterMatchType::Is => eq,
        FilterMatchType::IsNot => !eq,
    }
}

fn bool_matches(filter: &BooleanStatusFilter, value: bool) -> bool {
    match filter.match_type {
        BooleanMatchType::IsTrue => value,
        BooleanMatchType::IsFalse => !value,
    }
}

fn origin_matches(filter: &OriginFilter, origin: LinkOrigin) -> bool {
    let contains = filter.origins.contains(&origin);
    match filter.match_type {
        FilterMatchType::Is => contains,
        FilterMatchType::IsNot => !contains,
    }
}

fn plugin_flag(link: &CrawledLink, keys: &[&str]) -> bool {
    for key in keys {
        if let Some(value) = props::bool_prop(link, key) {
            return value;
        }
    }
    false
}

fn is_direct_http(link: &CrawledLink) -> bool {
    if let Some(value) = props::bool_prop(link, "directHttp")
        .or_else(|| props::bool_prop(link, "plugin.direct_http"))
    {
        return value;
    }
    link.plugin_id.as_str() == "hoster:directhttp"
}

fn plugin_matches(filter: &PluginStatusFilter, link: &CrawledLink) -> bool {
    let Some(target) = filter.plugin_status else {
        return false;
    };
    let value = match target {
        PluginStatus::Premium => plugin_flag(link, &["plugin.premium", "premium"]),
        PluginStatus::Account => plugin_flag(link, &["plugin.account", "account"]),
        PluginStatus::AccountAny => plugin_flag(link, &["plugin.account_any", "accountAny"]),
        PluginStatus::Autocaptcha => plugin_flag(link, &["plugin.autocaptcha", "autocaptcha"]),
        PluginStatus::NoDirectHttp => {
            if let Some(value) = props::bool_prop(link, "plugin.no_direct_http")
                .or_else(|| props::bool_prop(link, "noDirectHttp"))
            {
                value
            } else {
                !is_direct_http(link)
            }
        }
    };
    match filter.match_type {
        FilterMatchType::Is => value,
        FilterMatchType::IsNot => !value,
    }
}

impl CompiledFiletype {
    fn matches(&self, ext: &str) -> bool {
        let ext_lower = ext.to_ascii_lowercase();
        let f = &self.filter;
        let mut matched = false;
        if f.hash && is_hash_extension(&ext_lower) {
            matched = true;
        }
        if !matched && f.video && is_in(&ext_lower, VIDEO_EXTENSIONS) {
            matched = true;
        }
        if !matched && f.archive && is_archive_extension(&ext_lower) {
            matched = true;
        }
        if !matched && f.audio && is_in(&ext_lower, AUDIO_EXTENSIONS) {
            matched = true;
        }
        if !matched && f.image && is_in(&ext_lower, IMAGE_EXTENSIONS) {
            matched = true;
        }
        if !matched && f.doc && is_in(&ext_lower, DOC_EXTENSIONS) {
            matched = true;
        }
        if !matched && f.sub && is_in(&ext_lower, SUB_EXTENSIONS) {
            matched = true;
        }
        if !matched && f.exe && is_in(&ext_lower, EXE_EXTENSIONS) {
            matched = true;
        }
        if !matched {
            for custom in &self.custom {
                if custom.is_match(&ext_lower) {
                    matched = true;
                    break;
                }
            }
        }
        match f.match_type {
            TypeMatchType::Is => matched,
            TypeMatchType::IsNot => !matched,
        }
    }
}

fn is_in(ext: &str, list: &[&str]) -> bool {
    list.contains(&ext)
}

fn is_hash_extension(ext: &str) -> bool {
    if is_in(
        ext,
        &[
            "sfv", "md5", "sha", "sha1", "sha224", "sha256", "sha384", "sha512", "par", "par2",
        ],
    ) {
        return true;
    }
    // PAR / split part patterns from legacy HashExtensions.
    if let Some(rest) = ext.strip_prefix('p') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    ext.starts_with("vol") && ext.ends_with(".par2")
}

fn is_archive_extension(ext: &str) -> bool {
    if is_in(
        ext,
        &[
            "zip", "zipx", "rar", "7z", "ace", "arj", "tar", "gz", "gzip", "bz2", "bzip2", "xz",
            "tgz", "tbz2", "txz", "lz", "lzma", "zst", "cab", "iso", "rev", "jar", "war", "apk",
        ],
    ) {
        return true;
    }
    // Split archives: r00, r01, ..., z01, ..., 001 ...
    if ext.len() == 3 && (ext.starts_with('r') || ext.starts_with('z')) {
        return ext[1..].chars().all(|c| c.is_ascii_digit());
    }
    ext.len() == 3 && ext.chars().all(|c| c.is_ascii_digit())
}

const VIDEO_EXTENSIONS: &[&str] = &[
    "mp4", "m4v", "mkv", "avi", "mov", "wmv", "flv", "webm", "mpg", "mpeg", "ts", "m2ts", "3gp",
    "3g2", "vob", "ogv", "rm", "rmvb", "divx", "asf", "mts", "f4v",
];

const AUDIO_EXTENSIONS: &[&str] = &[
    "mp3", "wav", "flac", "aac", "ogg", "oga", "m4a", "wma", "opus", "mid", "midi", "ape", "alac",
    "aiff", "aif", "amr", "ac3", "dts", "dtshd", "mka", "mo3",
];

const IMAGE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "svg", "ico", "heic", "heif", "raw",
    "psd", "xcf", "jxl", "avif",
];

const DOC_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "ods", "odp", "odg",
    "epub", "mobi", "azw3", "csv", "md", "html", "htm", "xhtml", "xml", "json", "css", "chm",
    "djvu",
];

const SUB_EXTENSIONS: &[&str] = &[
    "srt", "sub", "idx", "ass", "ssa", "ssf", "vtt", "ttxt", "ttml", "smi", "scc", "sup", "dub",
];

const EXE_EXTENSIONS: &[&str] = &[
    "exe", "msi", "bat", "cmd", "com", "dll", "vbs", "ps1", "app", "apk", "bin", "run", "deb",
    "rpm", "dmg", "pkg", "appimage", "sh", "jar",
];
