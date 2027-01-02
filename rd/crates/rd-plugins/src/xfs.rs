//! `XFileSharingProBasic`-style generic host core driven by a per-host config table
//! (docs/rust-gpui/08-plugin-system.md §11, `09-plugin-migration.md` tier 1).
//!
//! The hosts registered here use generic XFS core logic with fixture-tested page parsing; they are
//! NOT claimed to be fully ported legacy plugins. Configs carry the `/file/<id>` and folder URL
//! regexes for each host.

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, PluginId};
use rd_http::{RequestSpec, Response};
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use url::Url;

use crate::html::{self, Form, UNKNOWN_FILENAME};
use crate::http_util::{map_http_error, plugin_profile};

/// Per-host configuration for the generic XFS core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XfsHostConfig {
    /// Canonical host (main domain).
    pub host: &'static str,
    /// Unique plugin name for the manifest.
    pub name: &'static str,
    /// Anchored regex matching file download page URLs.
    pub file_pattern: &'static str,
    /// Anchored regex matching folder page URLs.
    pub folder_pattern: &'static str,
}

/// Config table of real legacy `XFileSharingProBasic` subclasses using the generic core.
pub fn xfs_hosts() -> &'static [XfsHostConfig] {
    static HOSTS: &[XfsHostConfig] = &[
        XfsHostConfig {
            host: "apkadmin.com",
            name: "ApkadminCom",
            file_pattern: r"^https?://(?:www\.)?apkadmin\.com/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?apkadmin\.com/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "anafast.org",
            name: "AnafastOrg",
            file_pattern: r"^https?://(?:www\.)?anafast\.org/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?anafast\.org/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "anonfile.de",
            name: "AnonfileDe",
            file_pattern: r"^https?://(?:www\.)?anonfile\.de/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?anonfile\.de/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "asfile.al",
            name: "AsfileAl",
            file_pattern: r"^https?://(?:www\.)?asfile\.al/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?asfile\.al/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "btafile.com",
            name: "BtafileCom",
            file_pattern: r"^https?://(?:www\.)?btafile\.com/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?btafile\.com/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "cdnplus.org",
            name: "CdnplusOrg",
            file_pattern: r"^https?://(?:www\.)?cdnplus\.org/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?cdnplus\.org/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "cloudhunger.com",
            name: "CloudhungerCom",
            file_pattern: r"^https?://(?:www\.)?cloudhunger\.com/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?cloudhunger\.com/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "dashfile.net",
            name: "DashfileNet",
            file_pattern: r"^https?://(?:www\.)?dashfile\.net/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?dashfile\.net/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "datavaults.co",
            name: "DatavaultsCo",
            file_pattern: r"^https?://(?:www\.)?datavaults\.co/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?datavaults\.co/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "desiupload.co",
            name: "DesiuploadCo",
            file_pattern: r"^https?://(?:www\.)?desiupload\.co/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?desiupload\.co/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "dl-file.com",
            name: "DlFileCom",
            file_pattern: r"^https?://(?:www\.)?dl-file\.com/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?dl-file\.com/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "dosya.co",
            name: "DosyaCo",
            file_pattern: r"^https?://(?:www\.)?dosya\.co/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?dosya\.co/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "downloadwella.com",
            name: "DownloadwellaCom",
            file_pattern: r"^https?://(?:www\.)?downloadwella\.com/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?downloadwella\.com/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "easybytez.org",
            name: "EasybytezOrg",
            file_pattern: r"^https?://(?:www\.)?easybytez\.org/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?easybytez\.org/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "filejoker.net",
            name: "FilejokerNet",
            file_pattern: r"^https?://(?:www\.)?filejoker\.net/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?filejoker\.net/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "katfile.com",
            name: "KatfileCom",
            file_pattern: r"^https?://(?:www\.)?katfile\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?katfile\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "mega4upload.net",
            name: "Mega4upCom",
            file_pattern: r"^https?://(?:www\.)?mega4upload\.net/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?mega4upload\.net/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "megadb.net",
            name: "MegadbNet",
            file_pattern: r"^https?://(?:www\.)?megadb\.net/(?:file/)?([a-z0-9]{6,})/?$",
            folder_pattern: r"^https?://(?:www\.)?megadb\.net/(?:folder|users)/([^/?#]+)/?$",
        },
        XfsHostConfig {
            host: "uptomega.net",
            name: "UptomegaMe",
            file_pattern: r"^https?://(?:www\.)?uptomega\.net/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?uptomega\.net/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "usersdrive.com",
            name: "UsersdriveCom",
            file_pattern: r"^https?://(?:www\.)?usersdrive\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?usersdrive\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "abstream.to",
            name: "AbstreamTo",
            file_pattern: r"^https?://(?:www\.)?abstream\.to/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?abstream\.to/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "ani-stream.com",
            name: "AniStreamCom",
            file_pattern: r"^https?://(?:www\.)?ani-stream\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?ani-stream\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "beatexs.com",
            name: "BeatexsCom",
            file_pattern: r"^https?://(?:www\.)?beatexs\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?beatexs\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "bezsms.org",
            name: "BezsmsOrg",
            file_pattern: r"^https?://(?:www\.)?bezsms\.org/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?bezsms\.org/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "clicknplay.to",
            name: "ClicknplayTo",
            file_pattern: r"^https?://(?:www\.)?clicknplay\.to/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?clicknplay\.to/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "cloubix.com",
            name: "CloubixCom",
            file_pattern: r"^https?://(?:www\.)?cloubix\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?cloubix\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "cloud-share.in",
            name: "CloudShareIn",
            file_pattern: r"^https?://(?:www\.)?cloud-share\.in/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?cloud-share\.in/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "crockdown.com",
            name: "CrockDownCom",
            file_pattern: r"^https?://(?:www\.)?crockdown\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?crockdown\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "deltabit.co",
            name: "DeltabitCo",
            file_pattern: r"^https?://(?:www\.)?deltabit\.co/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?deltabit\.co/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "depic.me",
            name: "DepicMe",
            file_pattern: r"^https?://(?:www\.)?depic\.me/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?depic\.me/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "earnvids.com",
            name: "EarnvidsCom",
            file_pattern: r"^https?://(?:www\.)?earnvids\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?earnvids\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "europeup.com",
            name: "EuropeupCom",
            file_pattern: r"^https?://(?:www\.)?europeup\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?europeup\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fastbit.cc",
            name: "FastbitCc",
            file_pattern: r"^https?://(?:www\.)?fastbit\.cc/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fastbit\.cc/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fastream.to",
            name: "FastreamTo",
            file_pattern: r"^https?://(?:www\.)?fastream\.to/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fastream\.to/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fastt.gg",
            name: "FasttGg",
            file_pattern: r"^https?://(?:www\.)?fastt\.gg/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fastt\.gg/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fileaxa.com",
            name: "FileaxaCom",
            file_pattern: r"^https?://(?:www\.)?fileaxa\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fileaxa\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fileblade.com",
            name: "FilebladeCom",
            file_pattern: r"^https?://(?:www\.)?fileblade\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fileblade\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fileq.net",
            name: "FileqNet",
            file_pattern: r"^https?://(?:www\.)?fileq\.net/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fileq\.net/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fileris.com",
            name: "FilerisCom",
            file_pattern: r"^https?://(?:www\.)?fileris\.com/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fileris\.com/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
        XfsHostConfig {
            host: "fileupload.pw",
            name: "FileuploadPw",
            file_pattern: r"^https?://(?:www\.)?fileupload\.pw/(?:file/([a-z0-9]{6,})|(?:d|e)/([A-Za-z0-9]+)|embed-([a-z0-9]{12})\.html|([a-z0-9]{12}))(?:\.html|/[^/?#]+(?:\.html)?)?/?$",
            folder_pattern: r"^https?://(?:www\.)?fileupload\.pw/(?:(?:folder|users)/[^/?#]+(?:/[^/?#]+)?|f/[a-z0-9]{32})/?$",
        },
    ];
    HOSTS
}

/// Find the configured host whose file URL regex matches `url`.
#[cfg(test)]
pub(crate) fn match_file_url(url: &Url) -> Option<&'static XfsHostConfig> {
    use std::sync::LazyLock;

    use regex::Regex;

    static MATCHERS: LazyLock<Vec<(Regex, &'static XfsHostConfig)>> = LazyLock::new(|| {
        xfs_hosts()
            .iter()
            .filter_map(|config| {
                Regex::new(config.file_pattern)
                    .ok()
                    .map(|regex| (regex, config))
            })
            .collect()
    });
    MATCHERS
        .iter()
        .find(|(regex, _)| regex.is_match(url.as_str()))
        .map(|(_, config)| *config)
}

pub fn manifest(config: &XfsHostConfig) -> PluginManifest {
    PluginManifest {
        id: format!("hoster:{}", config.host),
        kind: PluginKind::Host,
        name: config.name.to_string(),
        display_name: Some(config.host.to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: vec![config.host.to_string(), format!("*.{}", config.host)],
        url_patterns: vec![config.file_pattern.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::PREMIUM,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Generic XFS host plugin bound to one host config.
pub struct XfsPlugin {
    id: PluginId,
    config: &'static XfsHostConfig,
}

impl XfsPlugin {
    pub fn new(config: &'static XfsHostConfig) -> Self {
        Self {
            id: PluginId::hoster(config.host),
            config,
        }
    }

    pub fn config(&self) -> &'static XfsHostConfig {
        self.config
    }
}

fn parse_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn response_size(resp: &Response) -> Option<i64> {
    if let Some(total) = resp.content_range().and_then(|range| range.total) {
        return i64::try_from(total).ok();
    }
    if resp.header("content-range").is_some() {
        return None;
    }
    resp.content_length()
        .and_then(|len| i64::try_from(len).ok())
}

fn range_hint(resp: &Response) -> Option<bool> {
    if resp.status == 206 || resp.accepts_ranges() {
        Some(true)
    } else if resp.header("accept-ranges").is_some() {
        Some(false)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PageInfo {
    filename: Option<String>,
    size: Option<i64>,
}

fn extract_page_info(html: &str) -> PageInfo {
    let filename = html::parse_filename(html)
        .map(|name| html::sanitize_filename(&name))
        .filter(|name| name != UNKNOWN_FILENAME);
    PageInfo {
        filename,
        size: html::parse_file_size(html),
    }
}

fn pick_filename(
    page_name: Option<String>,
    disposition: Option<&str>,
    final_url: &Url,
    fallback: &str,
) -> String {
    let from_disposition = disposition.map(html::sanitize_filename);
    let from_url = crate::direct_http::filename_from_url(final_url);
    for candidate in [page_name, from_disposition, from_url]
        .into_iter()
        .flatten()
    {
        let sanitized = html::sanitize_filename(&candidate);
        if sanitized != UNKNOWN_FILENAME {
            return sanitized;
        }
    }
    let fallback = html::sanitize_filename(fallback);
    if fallback != UNKNOWN_FILENAME {
        fallback
    } else {
        UNKNOWN_FILENAME.to_string()
    }
}

fn extract_direct_link(html: &str, base: &Url) -> Option<String> {
    for anchor in html::extract_anchors(html) {
        let Some(resolved) = html::resolve_url(base, &anchor.href) else {
            continue;
        };
        let attrs_mark_download = anchor.id.to_ascii_lowercase().contains("download")
            || anchor.class.to_ascii_lowercase().contains("download");
        let path = Url::parse(&resolved)
            .map(|url| url.path().to_ascii_lowercase())
            .unwrap_or_default();
        let path_marks_download =
            path.contains("/download/") || path.contains("/d/") || path.contains("/dl/");
        if attrs_mark_download || path_marks_download {
            return Some(resolved);
        }
    }
    None
}

fn form_body(form: &Form, premium: bool) -> String {
    let has_free = form.inputs.iter().any(|(name, _)| name == "method_free");
    let has_premium = form.inputs.iter().any(|(name, _)| name == "method_premium");
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in &form.inputs {
        if name == "method_free" && premium && has_premium {
            continue;
        }
        if name == "method_premium" && !premium && has_free {
            continue;
        }
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

fn finish_spec(
    link: &mut DownloadLink,
    url: String,
    filename: String,
    size: Option<i64>,
    resumeable: bool,
    range_supported: Option<bool>,
) -> DownloadableSpec {
    link.name = filename.clone();
    link.size = size;
    link.resumeable = Some(resumeable);
    link.availability = Availability::Online;
    DownloadableSpec {
        url,
        headers: Vec::new(),
        filename: Some(filename),
        size,
        resumeable,
        max_chunks: 1,
        range_supported,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

impl XfsPlugin {
    async fn resolve(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
        premium: bool,
    ) -> Result<DownloadableSpec, PluginError> {
        let url = parse_url(&link.url).ok_or_else(|| PluginError::defect("xfs: invalid url"))?;
        let mut profile = plugin_profile();
        let resp = cx
            .http
            .request(&mut profile, RequestSpec::get(url))
            .await
            .map_err(map_http_error)?;
        let status = resp.status;
        if matches!(status, 404 | 410) {
            link.availability = Availability::Offline;
            return Err(PluginError::offline("xfs file offline"));
        }
        if !(200..300).contains(&status) {
            return Err(PluginError::temp_unavailable(format!(
                "xfs download page status {status}"
            )));
        }
        let mut current_url = resp.url.clone();
        let page_disposition = resp.content_disposition_filename();
        let page_header_size = if page_disposition.is_some() {
            response_size(&resp)
        } else {
            None
        };
        let mut html = resp.body.text().await.map_err(map_http_error)?;
        let page = extract_page_info(&html);
        let mut filename = pick_filename(
            page.filename,
            page_disposition.as_deref(),
            &current_url,
            &link.name,
        );
        let mut size = page.size.or(page_header_size);

        // XFS download pages chain at most two forms (download1 -> download2) before the final URL.
        for _ in 0..2 {
            if let Some(direct) = extract_direct_link(&html, &current_url) {
                if let Ok(direct_url) = Url::parse(&direct) {
                    filename = pick_filename(Some(filename), None, &direct_url, &link.name);
                    return Ok(finish_spec(link, direct, filename, size, false, None));
                }
            }
            let Some(form) = html::extract_form(&html) else {
                return Err(PluginError::defect(
                    "xfs: download page has no form or direct link",
                ));
            };
            let action = html::resolve_url(&current_url, &form.action)
                .unwrap_or_else(|| current_url.to_string());
            let post_url =
                Url::parse(&action).map_err(|_| PluginError::defect("xfs: invalid form action"))?;
            let body = form_body(&form, premium);
            let request = RequestSpec::post(post_url.clone())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body);
            let resp = cx
                .http
                .request(&mut profile, request)
                .await
                .map_err(map_http_error)?;
            let status = resp.status;
            if matches!(status, 404 | 410) {
                link.availability = Availability::Offline;
                return Err(PluginError::offline("xfs file offline"));
            }
            if !(200..300).contains(&status) {
                return Err(PluginError::temp_unavailable(format!(
                    "xfs form submission status {status}"
                )));
            }
            let final_url = resp.url.clone();
            let disposition = resp.content_disposition_filename();
            let redirected = final_url != post_url;
            if redirected || disposition.is_some() || status == 206 {
                let name = pick_filename(
                    Some(filename),
                    disposition.as_deref(),
                    &final_url,
                    &link.name,
                );
                let hint = range_hint(&resp);
                let resumeable = hint == Some(true);
                let final_size = size.or_else(|| response_size(&resp));
                return Ok(finish_spec(
                    link,
                    final_url.to_string(),
                    name,
                    final_size,
                    resumeable,
                    hint,
                ));
            }
            let text = resp.body.text().await.map_err(map_http_error)?;
            let next = extract_page_info(&text);
            if let Some(name) = next.filename {
                filename = name;
            }
            if size.is_none() {
                size = next.size;
            }
            current_url = final_url;
            html = text;
        }
        Err(PluginError::defect(
            "xfs: download form did not yield a download url",
        ))
    }
}

#[async_trait]
impl HostPlugin for XfsPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::PREMIUM
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(url) = parse_url(&link.url) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut profile = plugin_profile();
        let resp = cx
            .http
            .request(&mut profile, RequestSpec::get(url))
            .await
            .map_err(map_http_error)?;
        match resp.status {
            200..=299 => {
                let final_url = resp.url.clone();
                let disposition = resp.content_disposition_filename();
                let header_size = if disposition.is_some() {
                    response_size(&resp)
                } else {
                    None
                };
                let html = resp.body.text().await.map_err(map_http_error)?;
                let page = extract_page_info(&html);
                if let Some(name) = page.filename {
                    link.name = name;
                } else if let Some(name) = disposition {
                    link.name = html::sanitize_filename(&name);
                } else if let Some(name) = crate::direct_http::filename_from_url(&final_url) {
                    link.name = name;
                }
                if let Some(size) = page.size.or(header_size) {
                    link.size = Some(size);
                }
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            404 | 410 => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            _ => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx, false).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx, true).await
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const APKADMIN_PAGE: &str = r#"<html><head><title>report-final.zip - Apkadmin</title></head><body>
<h1>report-final.zip</h1>
<div class="file_size">File Size: 12.5 MB</div>
<form method="post" action="/download/abc123">
<input type="hidden" name="op" value="download1"/>
<input type="hidden" name="id" value="abc123"/>
<input type="hidden" name="rand" value="987654"/>
<input type="hidden" name="referer" value="https://apkadmin.com/file/abc123"/>
<input type="submit" name="method_free" value="Free Download"/>
<input type="submit" name="method_premium" value="Premium Download"/>
</form></body></html>"#;

    const ANAFAST_PAGE: &str = r#"<html><head><title>anafast archive.7z - Anafast</title></head><body>
<div class="file_size">Size: 3 MB</div>
<form method="POST" action="https://www.anafast.org/download/xyz789">
<input type="hidden" name="op" value="download1"/>
<input type="hidden" name="id" value="xyz789"/>
<input type="submit" name="method_free" value="Free Download"/>
</form></body></html>"#;

    fn config(host: &str) -> &'static XfsHostConfig {
        xfs_hosts()
            .iter()
            .find(|cfg| cfg.host == host)
            .expect("configured host")
    }

    #[tokio::test]
    async fn handle_free_submits_form_and_returns_final_url() {
        let plugin = XfsPlugin::new(config("apkadmin.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://apkadmin.com/file/abc123",
            FixtureResponse::ok().text(APKADMIN_PAGE),
        );
        harness.expect(
            Method::Post,
            "https://apkadmin.com/download/abc123",
            FixtureResponse::new(302).location("https://apkadmin.com/d/final/report-final.zip"),
        );
        harness.expect(
            Method::Get,
            "https://apkadmin.com/d/final/report-final.zip",
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"server-name.zip\"",
                )
                .header("Content-Length", "999")
                .header("Accept-Ranges", "bytes"),
        );
        let mut link = harness.link("https://apkadmin.com/file/abc123");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://apkadmin.com/d/final/report-final.zip");
        assert_eq!(spec.filename.as_deref(), Some("report-final.zip"));
        assert_eq!(spec.size, Some(13_107_200));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(spec.range_supported, Some(true));
        assert_eq!(link.name, "report-final.zip");
        harness.assert_all_consumed();

        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[1].method, Method::Post);
        let body = recorded[1].body.clone().expect("form body").to_vec();
        let body = String::from_utf8(body).expect("utf8 body");
        assert!(body.contains("op=download1"), "body: {body}");
        assert!(body.contains("id=abc123"), "body: {body}");
        assert!(body.contains("rand=987654"), "body: {body}");
        assert!(body.contains("method_free=Free+Download"), "body: {body}");
        assert!(!body.contains("method_premium"), "body: {body}");
    }

    #[tokio::test]
    async fn handle_free_follows_direct_link_with_single_request() {
        let page = r#"<html><body>
<h1>direct-report.pdf</h1>
<div class="file_size">File Size: 2 MB</div>
<a id="download" href="/d/direct-report.pdf">Download</a>
</body></html>"#;
        let plugin = XfsPlugin::new(config("apkadmin.com"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://apkadmin.com/file/abc123",
            FixtureResponse::ok().text(page),
        );
        let mut link = harness.link("https://apkadmin.com/file/abc123");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://apkadmin.com/d/direct-report.pdf");
        assert_eq!(spec.filename.as_deref(), Some("direct-report.pdf"));
        assert_eq!(spec.size, Some(2 * 1024 * 1024));
        assert!(!spec.resumeable);
        assert_eq!(harness.recorded().len(), 1);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn second_config_check_link_parses_title_and_size() {
        let plugin = XfsPlugin::new(config("anafast.org"));
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        harness.expect(
            Method::Get,
            "https://www.anafast.org/file/xyz789",
            FixtureResponse::ok().text(ANAFAST_PAGE),
        );
        let mut link = harness.link("https://www.anafast.org/file/xyz789");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "anafast archive.7z");
        assert_eq!(link.size, Some(3 * 1024 * 1024));
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_and_handle_map_offline_and_uncheckable() {
        let plugin = XfsPlugin::new(config("anafast.org"));
        let check = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        check.expect(
            Method::Get,
            "https://www.anafast.org/file/xyz789",
            FixtureResponse::new(404),
        );
        let mut link = check.link("https://www.anafast.org/file/xyz789");
        let availability = check
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);

        let uncheckable = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::LinkCheck);
        uncheckable.expect(
            Method::Get,
            "https://www.anafast.org/file/xyz789",
            FixtureResponse::new(500),
        );
        let mut link = uncheckable.link("https://www.anafast.org/file/xyz789");
        let availability = uncheckable
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);

        let download = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        download.expect(
            Method::Get,
            "https://www.anafast.org/file/xyz789",
            FixtureResponse::new(410),
        );
        let mut link = download.link("https://www.anafast.org/file/xyz789");
        let err = download
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, PluginErrorKind::Offline);
    }

    #[test]
    fn file_url_matcher_covers_all_configured_hosts() {
        for cfg in xfs_hosts() {
            let url = Url::parse(&format!("https://{}/file/abc123", cfg.host)).expect("url");
            let matched = match_file_url(&url).expect("matched");
            assert_eq!(matched.host, cfg.host);
            let folder = Url::parse(&format!("https://{}/folder/abc123", cfg.host)).expect("url");
            assert!(match_file_url(&folder).is_none());
        }
    }

    #[test]
    fn added_hosts_match_own_urls_and_reject_foreign_urls() {
        use regex::Regex;

        let added = [
            ("asfile.al", "AsfileAl"),
            ("btafile.com", "BtafileCom"),
            ("cdnplus.org", "CdnplusOrg"),
            ("cloudhunger.com", "CloudhungerCom"),
            ("dashfile.net", "DashfileNet"),
            ("datavaults.co", "DatavaultsCo"),
            ("desiupload.co", "DesiuploadCo"),
            ("dl-file.com", "DlFileCom"),
            ("dosya.co", "DosyaCo"),
            ("downloadwella.com", "DownloadwellaCom"),
            ("easybytez.org", "EasybytezOrg"),
            ("megadb.net", "MegadbNet"),
        ];

        for (host, name) in added {
            let cfg = config(host);
            assert_eq!(cfg.name, name);

            for raw in [
                format!("https://{host}/file/abc123"),
                format!("https://www.{host}/abc123def456"),
            ] {
                let url = Url::parse(&raw).expect("url");
                assert_eq!(
                    match_file_url(&url).map(|matched| matched.host),
                    Some(host),
                    "{raw}"
                );
            }

            let file_re = Regex::new(cfg.file_pattern).expect("file regex");
            let folder_re = Regex::new(cfg.folder_pattern).expect("folder regex");
            assert!(
                folder_re.is_match(&format!("https://{host}/folder/abc123")),
                "{host} folder"
            );
            assert!(
                folder_re.is_match(&format!("https://{host}/users/alice")),
                "{host} users"
            );

            let foreign = [
                "https://apkadmin.com/file/abc123".to_string(),
                "https://example.test/file/abc123".to_string(),
                format!("https://{host}.evil.test/file/abc123"),
                format!("https://{host}/other/abc123"),
            ];
            for raw in foreign {
                assert!(!file_re.is_match(&raw), "{host} matched foreign {raw}");
            }
            assert!(
                !folder_re.is_match(&format!("https://{host}/file/abc123")),
                "{host} folder matched file url"
            );
            assert!(
                !folder_re.is_match(&format!("https://example.test/folder/abc123")),
                "{host} folder matched foreign url"
            );

            let folder_url = Url::parse(&format!("https://{host}/folder/abc123")).expect("url");
            assert!(
                match_file_url(&folder_url).is_none_or(|matched| matched.host != host),
                "{host} file matcher matched folder url"
            );
        }
    }

    #[test]
    fn extended_pattern_xfs_hosts_match_own_urls_and_reject_foreign_urls() {
        use regex::Regex;

        let added = [
            ("abstream.to", "AbstreamTo"),
            ("ani-stream.com", "AniStreamCom"),
            ("beatexs.com", "BeatexsCom"),
            ("bezsms.org", "BezsmsOrg"),
            ("clicknplay.to", "ClicknplayTo"),
            ("cloubix.com", "CloubixCom"),
            ("cloud-share.in", "CloudShareIn"),
            ("crockdown.com", "CrockDownCom"),
            ("deltabit.co", "DeltabitCo"),
            ("depic.me", "DepicMe"),
            ("earnvids.com", "EarnvidsCom"),
            ("europeup.com", "EuropeupCom"),
            ("fastbit.cc", "FastbitCc"),
            ("fastream.to", "FastreamTo"),
            ("fastt.gg", "FasttGg"),
            ("fileaxa.com", "FileaxaCom"),
            ("fileblade.com", "FilebladeCom"),
            ("fileq.net", "FileqNet"),
            ("fileris.com", "FilerisCom"),
            ("fileupload.pw", "FileuploadPw"),
            ("filejoker.net", "FilejokerNet"),
            ("katfile.com", "KatfileCom"),
            ("mega4upload.net", "Mega4upCom"),
            ("uptomega.net", "UptomegaMe"),
            ("usersdrive.com", "UsersdriveCom"),
        ];
        const ID_12: &str = "abc123def456";
        const HASH_32: &str = "0123456789abcdef0123456789abcdef";

        for (host, name) in added {
            let cfg = config(host);
            assert_eq!(cfg.name, name);

            for path in [
                "/file/abc123".to_string(),
                format!("/{ID_12}"),
                format!("/{ID_12}.html"),
                format!("/{ID_12}/report.rar.html"),
                "/d/xyz789".to_string(),
                format!("/embed-{ID_12}.html"),
            ] {
                let raw = format!("https://{host}{path}");
                let url = Url::parse(&raw).expect("url");
                assert_eq!(
                    match_file_url(&url).map(|matched| matched.host),
                    Some(host),
                    "{raw}"
                );
            }

            let file_re = Regex::new(cfg.file_pattern).expect("file regex");
            let folder_re = Regex::new(cfg.folder_pattern).expect("folder regex");
            for path in [
                "/folder/abc123".to_string(),
                "/users/alice".to_string(),
                "/folder/abc123/report".to_string(),
                format!("/f/{HASH_32}"),
            ] {
                let raw = format!("https://{host}{path}");
                assert!(folder_re.is_match(&raw), "{host} folder {raw}");
            }

            for path in ["/folder/abc123", "/users/alice", "/other/abc123"] {
                let raw = format!("https://{host}{path}");
                assert!(!file_re.is_match(&raw), "{host} matched {raw}");
                let url = Url::parse(&raw).expect("url");
                assert!(
                    match_file_url(&url).is_none(),
                    "{host} file matcher matched {raw}"
                );
            }
            for raw in [
                "https://example.test/file/abc123".to_string(),
                format!("https://{host}.evil.test/file/abc123"),
            ] {
                assert!(!file_re.is_match(&raw), "{host} matched foreign {raw}");
            }
            assert!(!folder_re.is_match(&format!("https://{host}/file/abc123")));
            assert!(!folder_re.is_match("https://example.test/folder/abc123"));
            assert!(!folder_re.is_match(&format!("https://{host}.evil.test/folder/abc123")));
        }
    }

    #[tokio::test]
    async fn usersdrive_handle_free_resolves_form_and_maps_offline() {
        let plugin = XfsPlugin::new(config("usersdrive.com"));
        let page = r#"<html><head><title>report.zip - Usersdrive</title></head><body>
<h1>report.zip</h1>
<div class="file_size">Size: 2 MB</div>
<form method="post" action="/download/abc123def456">
<input type="hidden" name="op" value="download1"/>
<input type="hidden" name="id" value="abc123def456"/>
<input type="submit" name="method_free" value="Free Download"/>
</form></body></html>"#;
        let harness = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        harness.expect(
            Method::Get,
            "https://usersdrive.com/abc123def456.html",
            FixtureResponse::ok().text(page),
        );
        harness.expect(
            Method::Post,
            "https://usersdrive.com/download/abc123def456",
            FixtureResponse::new(302).location("https://usersdrive.com/d/final/report.zip"),
        );
        harness.expect(
            Method::Get,
            "https://usersdrive.com/d/final/report.zip",
            FixtureResponse::ok()
                .header(
                    "Content-Disposition",
                    "attachment; filename=\"server-name.zip\"",
                )
                .header("Content-Length", "999"),
        );
        let mut link = harness.link("https://usersdrive.com/abc123def456.html");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, "https://usersdrive.com/d/final/report.zip");
        assert_eq!(spec.filename.as_deref(), Some("report.zip"));
        assert_eq!(spec.size, Some(2 * 1024 * 1024));
        assert_eq!(link.name, "report.zip");
        assert_eq!(link.size, Some(2 * 1024 * 1024));
        assert_eq!(link.availability, Availability::Online);
        harness.assert_all_consumed();

        let offline = PluginTestHarness::new(plugin.id().clone(), PluginEnvironment::Download);
        offline.expect(
            Method::Get,
            "https://usersdrive.com/abc123def456.html",
            FixtureResponse::new(404),
        );
        let mut link = offline.link("https://usersdrive.com/abc123def456.html");
        let err = offline
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(err.kind, PluginErrorKind::Offline);
        offline.assert_all_consumed();
    }
}
