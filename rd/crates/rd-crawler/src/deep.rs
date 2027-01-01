//! Deep inspector heuristics (docs/rust-gpui/07-linkgrabber-and-crawler.md §5).

use futures::StreamExt;
use rd_core::url_file_name;
use rd_http::{Response, ResponseBody};
use rd_plugin_decl::{extract_html_links, ExtractedLink};

use crate::error::CrawlerError;

/// Default maximum body size loaded during deep inspection.
pub const DEFAULT_DEEP_DECRYPT_LOAD_LIMIT: usize = 10 * 1024 * 1024;
/// Default file-size threshold above which a response is treated as a file.
pub const DEFAULT_DEEP_DECRYPT_FILE_SIZE_LIMIT: u64 = 2 * 1024 * 1024;
/// File-size threshold for `.epub` responses.
pub const DEFAULT_DEEP_DECRYPT_EPUB_FILE_SIZE_LIMIT: u64 = 1024 * 1024;

/// Media/list manifest kind detected by the deep inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaKind {
    /// HLS playlist.
    M3u8,
    /// MPEG-DASH manifest.
    Dash,
}

impl MediaKind {
    /// Child URL scheme prefix used for virtual media links.
    pub fn child_prefix(self) -> &'static str {
        match self {
            Self::M3u8 => "m3u8://",
            Self::Dash => "dash://",
        }
    }
}

/// Build the virtual child link URL for a media manifest.
pub fn media_child_url(kind: MediaKind, url: &str) -> String {
    format!("{}{}", kind.child_prefix(), url)
}

/// Deep inspection limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeepLimits {
    /// Maximum body bytes buffered while inspecting a page (default 10 MiB).
    pub load_limit: usize,
    /// Content-Length threshold treated as a file (default 2 MiB).
    pub file_size_limit: u64,
    /// Content-Length threshold for `.epub` files (default 1 MiB).
    pub epub_file_size_limit: u64,
}

impl Default for DeepLimits {
    fn default() -> Self {
        Self {
            load_limit: DEFAULT_DEEP_DECRYPT_LOAD_LIMIT,
            file_size_limit: DEFAULT_DEEP_DECRYPT_FILE_SIZE_LIMIT,
            epub_file_size_limit: DEFAULT_DEEP_DECRYPT_EPUB_FILE_SIZE_LIMIT,
        }
    }
}

/// Header-level classification produced by the deep inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeepClass {
    /// Treated as a downloadable file.
    File,
    /// Treated as an HTML page to crawl.
    Page,
    /// Media manifest that produces a virtual child link.
    Media(MediaKind),
}

/// Full result of inspecting an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepOutcome {
    /// Downloadable file; body was not buffered.
    File {
        /// Final URL.
        url: String,
        /// Best filename guess.
        name: String,
        /// Size from Content-Length when known.
        size: Option<i64>,
    },
    /// Crawlable page with extracted links.
    Page {
        /// Final URL.
        url: String,
        /// Links extracted from the HTML.
        links: Vec<ExtractedLink>,
        /// True when the body exceeded `load_limit` and was truncated.
        truncated: bool,
        /// True when the HTML looks like a generic directory listing.
        directory_index: bool,
    },
    /// Media manifest producing a virtual child link (`m3u8://` or `dash://`).
    Media {
        /// Final URL.
        url: String,
        /// Detected media kind.
        kind: MediaKind,
        /// Virtual child link URL.
        child_url: String,
    },
}

/// Deep inspector with configurable limits.
#[derive(Debug, Clone)]
pub struct DeepInspector {
    limits: DeepLimits,
}

impl Default for DeepInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl DeepInspector {
    /// Inspector with default limits.
    pub fn new() -> Self {
        Self {
            limits: DeepLimits::default(),
        }
    }

    /// Inspector with custom limits.
    pub fn with_limits(limits: DeepLimits) -> Self {
        Self { limits }
    }

    /// Configured limits.
    pub fn limits(&self) -> DeepLimits {
        self.limits
    }

    /// Classify a response using headers only (no body reads).
    pub fn classify(&self, resp: &Response, deep_analyse: bool) -> DeepClass {
        let path = resp.url.path().to_ascii_lowercase();
        let content_type = resp
            .header("content-type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if content_type == "application/vnd.apple.mpegurl"
            || content_type == "audio/mpegurl"
            || content_type == "application/x-mpegurl"
            || path.ends_with(".m3u8")
        {
            return DeepClass::Media(MediaKind::M3u8);
        }
        if content_type == "application/dash+xml" || path.ends_with(".mpd") {
            return DeepClass::Media(MediaKind::Dash);
        }

        let disposition = resp
            .header("content-disposition")
            .map(|d| d.to_ascii_lowercase())
            .unwrap_or_default();
        let inline_disposition = disposition.contains("inline");
        let is_html = content_type == "text/html" || content_type == "application/xhtml+xml";
        let is_epub = path.ends_with(".epub") || content_type == "application/epub+zip";
        let size_limit = if is_epub {
            self.limits.epub_file_size_limit
        } else {
            self.limits.file_size_limit
        };
        let big = resp.content_length().is_some_and(|len| len >= size_limit);
        let file_signal = resp.accepts_ranges() || resp.header("etag").is_some();

        if is_html {
            if inline_disposition || deep_analyse {
                return DeepClass::Page;
            }
            if big || file_signal {
                return DeepClass::File;
            }
            return DeepClass::Page;
        }
        if deep_analyse && content_type.starts_with("text/") {
            return DeepClass::Page;
        }
        if big || file_signal {
            return DeepClass::File;
        }
        DeepClass::File
    }

    /// Inspect a response, reading at most `load_limit` body bytes.
    pub async fn inspect(
        &self,
        resp: Response,
        deep_analyse: bool,
    ) -> Result<DeepOutcome, CrawlerError> {
        let class = self.classify(&resp, deep_analyse);
        let final_url = resp.url.clone();
        let content_type = resp
            .header("content-type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let sniffable = content_type.is_empty()
            || content_type == "application/octet-stream"
            || content_type == "binary/octet-stream";
        if deep_analyse
            && class == DeepClass::File
            && sniffable
            && resp.content_length().unwrap_or(0) <= self.limits.file_size_limit
        {
            let disposition_name = resp.content_disposition_filename();
            let size = resp
                .content_length()
                .and_then(|len| i64::try_from(len).ok());
            let (body, truncated) = read_body_limited(resp.body, self.limits.load_limit).await?;
            let html = String::from_utf8_lossy(&body);
            if looks_like_html(&html) {
                let links = extract_html_links(&html, &final_url);
                let directory_index = is_directory_index(&html);
                return Ok(DeepOutcome::Page {
                    url: final_url.to_string(),
                    links,
                    truncated,
                    directory_index,
                });
            }
            let name = disposition_name
                .filter(|name| !name.trim().is_empty())
                .or_else(|| url_file_name(final_url.as_str()))
                .unwrap_or_else(|| "unknownFileName".to_string());
            return Ok(DeepOutcome::File {
                url: final_url.to_string(),
                name,
                size,
            });
        }
        match class {
            DeepClass::Media(kind) => {
                let url = final_url.to_string();
                let child_url = media_child_url(kind, &url);
                Ok(DeepOutcome::Media {
                    url,
                    kind,
                    child_url,
                })
            }
            DeepClass::File => {
                let name = resp
                    .content_disposition_filename()
                    .filter(|name| !name.trim().is_empty())
                    .or_else(|| url_file_name(final_url.as_str()))
                    .unwrap_or_else(|| "unknownFileName".to_string());
                let size = resp
                    .content_length()
                    .and_then(|len| i64::try_from(len).ok());
                Ok(DeepOutcome::File {
                    url: final_url.to_string(),
                    name,
                    size,
                })
            }
            DeepClass::Page => {
                let (body, truncated) =
                    read_body_limited(resp.body, self.limits.load_limit).await?;
                let html = String::from_utf8_lossy(&body);
                let links = extract_html_links(&html, &final_url);
                let directory_index = is_directory_index(&html);
                Ok(DeepOutcome::Page {
                    url: final_url.to_string(),
                    links,
                    truncated,
                    directory_index,
                })
            }
        }
    }
}

/// True when HTML looks like a generic web-server directory listing.
pub fn is_directory_index(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    lower.contains("<title>index of /")
        || lower.contains("<h1>index of /")
        || lower.contains("index of /</")
        || lower.contains("href=\"?c=n;o=d\"")
        || lower.contains("href=\"?c=m;o=a\"")
}

fn looks_like_html(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("<html") || lower.contains("<!doctype html") || lower.contains("<head")
}

/// Read at most `limit` bytes from a response body, never buffering more.
async fn read_body_limited(
    body: ResponseBody,
    limit: usize,
) -> Result<(Vec<u8>, bool), CrawlerError> {
    let mut stream = body.stream();
    let mut out: Vec<u8> = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| CrawlerError::Http(err.to_string()))?;
        let remaining = limit.saturating_sub(out.len());
        if chunk.len() > remaining {
            out.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, truncated))
}
