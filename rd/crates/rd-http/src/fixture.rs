//! Scripted offline HTTP transport for tests and fixtures.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream;
use url::Url;

use crate::error::HttpError;
use crate::profile::BrowserProfile;
use crate::request::{Method, RequestSpec};
use crate::response::{Response, ResponseBody};
use crate::transport::HttpTransport;

/// Request captured by [`FixtureTransport`], with headers already prepared by the engine.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
    pub range: Option<(u64, Option<u64>)>,
}

impl RecordedRequest {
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

    /// Value of the `Range` header, when sent.
    pub fn range_header(&self) -> Option<&str> {
        self.header("range")
    }
}

/// Scripted response template. Bodies are stored as chunks so repeated fixtures can clone them.
#[derive(Debug, Clone)]
pub struct FixtureResponse {
    status: u16,
    headers: Vec<(String, String)>,
    chunks: Vec<Bytes>,
}

impl FixtureResponse {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            chunks: Vec::new(),
        }
    }

    pub fn ok() -> Self {
        Self::new(200)
    }

    /// Add or replace a header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        if let Some(existing) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&name))
        {
            existing.1 = value;
        } else {
            self.headers.push((name, value));
        }
        self
    }

    /// Add a `Set-Cookie` header.
    pub fn set_cookie(self, value: impl Into<String>) -> Self {
        self.header("Set-Cookie", value)
    }

    /// Add a `Location` header.
    pub fn location(self, value: impl Into<String>) -> Self {
        self.header("Location", value)
    }

    /// Replace the body with a single chunk.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        let body = body.into();
        self.chunks = if body.is_empty() {
            Vec::new()
        } else {
            vec![body]
        };
        self
    }

    /// Replace the body with UTF-8 text.
    pub fn text(self, text: &str) -> Self {
        self.body(Bytes::copy_from_slice(text.as_bytes()))
    }

    /// Replace the body with a multi-chunk stream.
    pub fn chunks(mut self, chunks: Vec<Vec<u8>>) -> Self {
        self.chunks = chunks
            .into_iter()
            .filter(|c| !c.is_empty())
            .map(Bytes::from)
            .collect();
        self
    }

    /// Gzip-compress `data` as the body and set `Content-Encoding: gzip`.
    pub fn gzip_body(self, data: impl AsRef<[u8]>) -> Self {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data.as_ref())
            .expect("gzip encoder writes to Vec");
        let compressed = enc.finish().expect("gzip encoder finishes into Vec");
        self.header("Content-Encoding", "gzip")
            .body(Bytes::from(compressed))
    }

    /// Gzip-compress `text` as the body.
    pub fn gzip_text(self, text: &str) -> Self {
        self.gzip_body(text.as_bytes())
    }

    /// Brotli-compress `data` as the body and set `Content-Encoding: br`.
    pub fn brotli_body(self, data: impl AsRef<[u8]>) -> Self {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            enc.write_all(data.as_ref())
                .expect("brotli encoder writes to Vec");
        }
        self.header("Content-Encoding", "br").body(Bytes::from(out))
    }

    /// Zlib-compress `data` as the body and set `Content-Encoding: deflate`.
    pub fn deflate_body(self, data: impl AsRef<[u8]>) -> Self {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data.as_ref())
            .expect("deflate encoder writes to Vec");
        let compressed = enc.finish().expect("deflate encoder finishes into Vec");
        self.header("Content-Encoding", "deflate")
            .body(Bytes::from(compressed))
    }

    fn into_response(self, url: &Url) -> Response {
        let body = match self.chunks.len() {
            0 => ResponseBody::Empty,
            1 => ResponseBody::from_bytes(self.chunks[0].clone()),
            _ => {
                let stream = stream::iter(self.chunks.into_iter().map(Ok::<Bytes, HttpError>));
                ResponseBody::from_stream(Box::pin(stream))
            }
        };
        Response {
            status: self.status,
            url: url.clone(),
            headers: self.headers,
            body,
        }
    }
}

struct Expectation {
    method: Method,
    url_pattern: String,
    response: FixtureResponse,
    repeat: bool,
}

struct FixtureState {
    expectations: VecDeque<Expectation>,
    recorded: Vec<RecordedRequest>,
}

/// Scripted queue transport: matches `(method, url glob)`, records every request.
/// Never touches the network.
pub struct FixtureTransport {
    state: Mutex<FixtureState>,
}

impl std::fmt::Debug for FixtureTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().expect("fixture transport lock poisoned");
        f.debug_struct("FixtureTransport")
            .field("expectations", &state.expectations.len())
            .field("recorded", &state.recorded.len())
            .finish()
    }
}

impl Default for FixtureTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl FixtureTransport {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FixtureState {
                expectations: VecDeque::new(),
                recorded: Vec::new(),
            }),
        }
    }

    /// Queue a one-shot response for `method` and URL glob (`*` and `?` wildcards allowed).
    pub fn expect(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.push(method, url_pattern, response, false)
    }

    /// Queue a response that matches any number of requests.
    pub fn always(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
    ) -> &Self {
        self.push(method, url_pattern, response, true)
    }

    fn push(
        &self,
        method: impl Into<Method>,
        url_pattern: impl Into<String>,
        response: FixtureResponse,
        repeat: bool,
    ) -> &Self {
        self.state
            .lock()
            .expect("fixture transport lock poisoned")
            .expectations
            .push_back(Expectation {
                method: method.into(),
                url_pattern: url_pattern.into(),
                response,
                repeat,
            });
        self
    }

    /// Snapshot of all requests sent so far.
    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .expect("fixture transport lock poisoned")
            .recorded
            .clone()
    }

    /// Alias for [`FixtureTransport::recorded`].
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.recorded()
    }

    /// Number of requests received.
    pub fn request_count(&self) -> usize {
        self.state
            .lock()
            .expect("fixture transport lock poisoned")
            .recorded
            .len()
    }

    /// Number of unconsumed one-shot expectations remaining.
    pub fn remaining(&self) -> usize {
        self.state
            .lock()
            .expect("fixture transport lock poisoned")
            .expectations
            .iter()
            .filter(|e| !e.repeat)
            .count()
    }

    /// Drop all queued expectations and recorded requests.
    pub fn clear(&self) {
        let mut state = self.state.lock().expect("fixture transport lock poisoned");
        state.expectations.clear();
        state.recorded.clear();
    }
}

#[async_trait]
impl HttpTransport for FixtureTransport {
    async fn send(
        &self,
        _profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError> {
        let mut state = self.state.lock().expect("fixture transport lock poisoned");
        state.recorded.push(RecordedRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
            range: req.range,
        });
        let Some(pos) = state
            .expectations
            .iter()
            .position(|e| e.method == req.method && glob_match(&e.url_pattern, req.url.as_str()))
        else {
            return Err(HttpError::Protocol(format!(
                "fixture transport has no scripted response for {} {}",
                req.method, req.url
            )));
        };
        let response = if state.expectations[pos].repeat {
            state.expectations[pos].response.clone()
        } else {
            state
                .expectations
                .remove(pos)
                .expect("expectation index came from position")
                .response
        };
        Ok(response.into_response(&req.url))
    }
}

/// Minimal glob matcher supporting `*` (any run) and `?` (single char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Convenience helper: an `Arc` fixture transport and an engine wired to it.
pub fn fixture_engine(transport: &Arc<FixtureTransport>) -> crate::client::HttpEngine {
    crate::client::HttpEngine::new(transport.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matcher_handles_exact_wildcards_and_query() {
        assert!(glob_match("https://a.test/x", "https://a.test/x"));
        assert!(!glob_match("https://a.test/x", "https://a.test/y"));
        assert!(glob_match(
            "https://a.test/*",
            "https://a.test/anything/else?q=1"
        ));
        assert!(glob_match("https://a.test/f?le", "https://a.test/file"));
        assert!(!glob_match("https://a.test/f?le", "https://a.test/foo"));
        assert!(glob_match("*/download/*", "http://h.test/download/abc"));
        assert!(glob_match("*", "anything"));
    }
}
