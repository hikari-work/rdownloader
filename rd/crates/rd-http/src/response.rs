//! Response model: status, ordered headers, streaming body and header helpers
//! (docs/rust-gpui/12-networking-http.md §9).

use std::fmt;
use std::pin::Pin;

use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use url::Url;

use crate::error::HttpError;

/// Boxed chunk stream used for streaming response bodies.
pub type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

/// Response payload: either empty, fully buffered, or streaming without buffering.
pub enum ResponseBody {
    Empty,
    Bytes(Bytes),
    Stream(BodyStream),
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("ResponseBody::Empty"),
            Self::Bytes(b) => write!(f, "ResponseBody::Bytes({} bytes)", b.len()),
            Self::Stream(_) => f.write_str("ResponseBody::Stream(..)"),
        }
    }
}

impl ResponseBody {
    pub fn empty() -> Self {
        Self::Empty
    }

    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Bytes(bytes)
        }
    }

    pub fn from_stream(stream: BodyStream) -> Self {
        Self::Stream(stream)
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Bytes(b) => b.is_empty(),
            Self::Stream(_) => false,
        }
    }

    /// Convert into a chunk stream; buffered bodies become a single-chunk stream.
    pub fn stream(self) -> BodyStream {
        match self {
            Self::Empty => Box::pin(stream::empty()),
            Self::Bytes(b) => {
                if b.is_empty() {
                    Box::pin(stream::empty())
                } else {
                    Box::pin(stream::once(async move { Ok(b) }))
                }
            }
            Self::Stream(s) => s,
        }
    }

    /// Collect the whole body. Only use for small pages; downloads must stream.
    pub async fn bytes(self) -> Result<Bytes, HttpError> {
        match self {
            Self::Empty => Ok(Bytes::new()),
            Self::Bytes(b) => Ok(b),
            Self::Stream(mut s) => {
                let mut out = Vec::new();
                while let Some(chunk) = s.next().await {
                    out.extend_from_slice(&chunk?);
                }
                Ok(Bytes::from(out))
            }
        }
    }

    /// Collect the body and decode it as UTF-8 (lossy).
    pub async fn text(self) -> Result<String, HttpError> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Read at most `max` leading bytes for inspection while keeping the full body intact.
    /// Returns `(snippet, restored_body)`.
    pub async fn peek_prefix(self, max: usize) -> Result<(Bytes, ResponseBody), HttpError> {
        match self {
            Self::Empty => Ok((Bytes::new(), Self::Empty)),
            Self::Bytes(b) => {
                let snippet = b.slice(0..b.len().min(max));
                Ok((snippet, Self::Bytes(b)))
            }
            Self::Stream(mut s) => {
                let mut out: Vec<u8> = Vec::new();
                let mut leftover: Option<Bytes> = None;
                while out.len() < max {
                    let Some(chunk) = s.next().await else {
                        break;
                    };
                    let mut chunk = chunk?;
                    let remaining = max - out.len();
                    if chunk.len() > remaining {
                        let cut = chunk.split_to(remaining);
                        out.extend_from_slice(&cut);
                        leftover = Some(chunk);
                        break;
                    }
                    out.extend_from_slice(&chunk);
                }
                let snippet = Bytes::from(out);
                let mut head: Vec<Bytes> = Vec::new();
                if !snippet.is_empty() {
                    head.push(snippet.clone());
                }
                if let Some(rest) = leftover {
                    head.push(rest);
                }
                let restored = stream::iter(head.into_iter().map(Ok::<Bytes, HttpError>)).chain(s);
                Ok((snippet, Self::Stream(Box::pin(restored))))
            }
        }
    }
}

/// Parsed `Content-Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    pub start: u64,
    pub end: u64,
    pub total: Option<u64>,
}

impl ContentRange {
    /// Parse `bytes 0-99/1000` or `bytes 0-99/*`.
    pub fn parse(value: &str) -> Option<Self> {
        let (unit, rest) = value.trim().split_once(char::is_whitespace)?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return None;
        }
        let (range, total) = rest.trim_start().split_once('/')?;
        let (start, end) = range.split_once('-')?;
        let start = start.trim().parse::<u64>().ok()?;
        let end = end.trim().parse::<u64>().ok()?;
        if end < start {
            return None;
        }
        let total = if total.trim() == "*" {
            None
        } else {
            Some(total.trim().parse::<u64>().ok()?)
        };
        Some(Self { start, end, total })
    }

    /// Number of bytes covered by this range.
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

/// HTTP response returned by the engine.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: ResponseBody,
}

impl Response {
    /// Build a response with an empty body.
    pub fn new(status: u16, url: Url, headers: Vec<(String, String)>) -> Self {
        Self {
            status,
            url,
            headers,
            body: ResponseBody::Empty,
        }
    }

    /// First header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// All header values matching `name` (case-insensitive).
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// `Content-Length` parsed as u64.
    pub fn content_length(&self) -> Option<u64> {
        self.header("content-length")?.trim().parse().ok()
    }

    /// Parsed `Content-Range`, when present.
    pub fn content_range(&self) -> Option<ContentRange> {
        ContentRange::parse(self.header("content-range")?)
    }

    /// True when the server advertises byte range support.
    pub fn accepts_ranges(&self) -> bool {
        self.header("accept-ranges")
            .is_some_and(|v| v.to_ascii_lowercase().contains("bytes"))
    }

    /// Filename from `Content-Disposition` (RFC 6266/5987), including `filename*`.
    pub fn content_disposition_filename(&self) -> Option<String> {
        self.header("content-disposition")
            .and_then(parse_content_disposition_filename)
    }
}

/// Extract a filename from a `Content-Disposition` value.
pub fn parse_content_disposition_filename(value: &str) -> Option<String> {
    let mut plain: Option<String> = None;
    let mut extended: Option<String> = None;
    for part in split_disposition_params(value) {
        let Some((name, val)) = part.split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let val = val.trim();
        if name == "filename*" {
            extended = decode_rfc5987(val);
        } else if name == "filename" {
            let unquoted = val.trim().trim_matches('"').replace("\\\"", "\"");
            if !unquoted.is_empty() {
                plain = Some(unquoted);
            }
        }
    }
    extended.or(plain).filter(|s| !s.is_empty())
}

fn split_disposition_params(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ';' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts.into_iter().skip(1).collect()
}

fn decode_rfc5987(value: &str) -> Option<String> {
    let val = value.trim().trim_matches('"');
    let (charset, encoded) = val.split_once("''")?;
    if !charset.eq_ignore_ascii_case("utf-8") && !charset.eq_ignore_ascii_case("us-ascii") {
        return None;
    }
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&encoded[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Wrap a body so a declared `Content-Length` mismatch surfaces as `IncompleteBody`.
pub fn exact_length_body(body: ResponseBody, expected: u64) -> ResponseBody {
    let stream = body.stream();
    let checked = stream::unfold(
        (stream, 0u64, false),
        move |(mut s, mut got, done)| async move {
            if done {
                return None;
            }
            match s.next().await {
                Some(Ok(chunk)) => {
                    got += chunk.len() as u64;
                    Some((Ok(chunk), (s, got, false)))
                }
                Some(Err(e)) => Some((Err(e), (s, got, true))),
                None => {
                    if got != expected {
                        Some((
                            Err(HttpError::IncompleteBody { expected, got }),
                            (s, got, true),
                        ))
                    } else {
                        None
                    }
                }
            }
        },
    );
    ResponseBody::Stream(Box::pin(checked))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> Response {
        Response::new(
            200,
            Url::parse("https://example.com/").unwrap(),
            headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    #[test]
    fn parses_content_range_and_lengths() {
        let r = resp(&[
            ("Content-Range", "bytes 0-99/1000"),
            ("Content-Length", "100"),
            ("Accept-Ranges", "bytes"),
        ]);
        let cr = r.content_range().unwrap();
        assert_eq!((cr.start, cr.end, cr.total), (0, 99, Some(1000)));
        assert_eq!(cr.len(), 100);
        assert_eq!(r.content_length(), Some(100));
        assert!(r.accepts_ranges());
        let open = ContentRange::parse("bytes 50-99/*").unwrap();
        assert_eq!((open.start, open.end, open.total), (50, 99, None));
        assert!(ContentRange::parse("bytes 9-1/10").is_none());
        assert!(ContentRange::parse("garbage").is_none());
    }

    #[test]
    fn parses_content_disposition_variants() {
        assert_eq!(
            parse_content_disposition_filename("attachment; filename=\"file one.zip\"").as_deref(),
            Some("file one.zip")
        );
        assert_eq!(
            parse_content_disposition_filename(
                "attachment; filename=fallback.zip; filename*=UTF-8''%C3%A9t%C3%A9.zip"
            )
            .as_deref(),
            Some("été.zip")
        );
        assert_eq!(
            parse_content_disposition_filename("inline; filename=plain.bin").as_deref(),
            Some("plain.bin")
        );
        assert!(parse_content_disposition_filename("inline").is_none());
        let r = resp(&[("Content-Disposition", "attachment; filename=\"a.bin\"")]);
        assert_eq!(r.content_disposition_filename().as_deref(), Some("a.bin"));
    }

    #[tokio::test]
    async fn body_variants_collect_and_stream() {
        assert_eq!(ResponseBody::empty().bytes().await.unwrap().len(), 0);
        assert_eq!(ResponseBody::from_bytes("hi").text().await.unwrap(), "hi");
        let chunks = vec![
            Ok::<Bytes, HttpError>(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ];
        let body = ResponseBody::from_stream(Box::pin(stream::iter(chunks)));
        assert_eq!(body.text().await.unwrap(), "abcd");
    }

    #[tokio::test]
    async fn peek_prefix_restores_body_for_buffered_and_streamed() {
        let body = ResponseBody::from_bytes("hello world");
        let (snip, restored) = body.peek_prefix(5).await.unwrap();
        assert_eq!(&snip[..], b"hello");
        assert_eq!(
            restored.bytes().await.unwrap(),
            Bytes::from_static(b"hello world")
        );

        let chunks = vec![
            Ok::<Bytes, HttpError>(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ];
        let body = ResponseBody::from_stream(Box::pin(stream::iter(chunks)));
        let (snip, restored) = body.peek_prefix(8).await.unwrap();
        assert_eq!(&snip[..], b"hello wo");
        assert_eq!(
            restored.bytes().await.unwrap(),
            Bytes::from_static(b"hello world")
        );
    }

    #[tokio::test]
    async fn exact_length_detects_truncation_and_passes_complete_body() {
        let ok = exact_length_body(ResponseBody::from_bytes("abcd"), 4);
        assert_eq!(ok.bytes().await.unwrap(), Bytes::from_static(b"abcd"));
        let short = exact_length_body(ResponseBody::from_bytes("abc"), 5);
        let err = short.bytes().await.unwrap_err();
        assert!(matches!(
            err,
            HttpError::IncompleteBody {
                expected: 5,
                got: 3
            }
        ));
    }
}
