//! Request model and builders (docs/rust-gpui/12-networking-http.md §8).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use url::Url;

/// HTTP method, including WebDAV/UPnP extension tokens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Head,
    Patch,
    Options,
    Connect,
    Custom(String),
}

impl Method {
    /// Uppercase wire token.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Patch => "PATCH",
            Self::Options => "OPTIONS",
            Self::Connect => "CONNECT",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// True for methods that never carry a request body by convention.
    pub fn is_bodyless(&self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Delete | Self::Options)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for Method {
    fn from(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "HEAD" => Self::Head,
            "PATCH" => Self::Patch,
            "OPTIONS" => Self::Options,
            "CONNECT" => Self::Connect,
            other => Self::Custom(other.to_string()),
        }
    }
}

impl From<String> for Method {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

impl FromStr for Method {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

/// Single HTTP request description handed to the engine.
#[derive(Debug, Clone)]
pub struct RequestSpec {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
    pub range: Option<(u64, Option<u64>)>,
    pub follow_redirects: bool,
    pub timeout: Option<Duration>,
}

impl RequestSpec {
    /// Build a request; redirects follow by default.
    pub fn new(method: impl Into<Method>, url: Url) -> Self {
        Self {
            method: method.into(),
            url,
            headers: Vec::new(),
            body: None,
            range: None,
            follow_redirects: true,
            timeout: None,
        }
    }

    pub fn get(url: Url) -> Self {
        Self::new(Method::Get, url)
    }

    pub fn head(url: Url) -> Self {
        Self::new(Method::Head, url)
    }

    pub fn post(url: Url) -> Self {
        Self::new(Method::Post, url)
    }

    pub fn put(url: Url) -> Self {
        Self::new(Method::Put, url)
    }

    pub fn delete(url: Url) -> Self {
        Self::new(Method::Delete, url)
    }

    /// Append or replace a header (case-insensitive name match).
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

    /// Set the request body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Set an inclusive byte range; `end = None` means open-ended.
    pub fn range(mut self, start: u64, end: Option<u64>) -> Self {
        if end.is_none_or(|end| end >= start) {
            self.range = Some((start, end));
        }
        self
    }

    /// Control redirect following for this request.
    pub fn follow_redirects(mut self, follow: bool) -> Self {
        self.follow_redirects = follow;
        self
    }

    /// Whole-request timeout override.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// `Range` header value for the configured byte range.
    pub fn range_header_value(&self) -> Option<String> {
        self.range.map(|(start, end)| match end {
            Some(end) => format!("bytes={start}-{end}"),
            None => format!("bytes={start}-"),
        })
    }

    /// First header value matching `name` (case-insensitive).
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_round_trips_custom_tokens() {
        assert_eq!(Method::from("get"), Method::Get);
        assert_eq!(Method::from("PROPFIND").as_str(), "PROPFIND");
        assert_eq!(Method::from("M-SEARCH").to_string(), "M-SEARCH");
        assert_eq!(Method::Post.as_str(), "POST");
        assert!(Method::Head.is_bodyless());
    }

    #[test]
    fn builders_set_range_and_headers() {
        let url = Url::parse("https://example.com/file").unwrap();
        let req = RequestSpec::get(url)
            .range(10, Some(19))
            .header("X-Test", "1")
            .header("x-test", "2");
        assert_eq!(req.range_header_value().as_deref(), Some("bytes=10-19"));
        assert_eq!(req.headers, vec![("X-Test".to_string(), "2".to_string())]);
        assert_eq!(req.header_value("x-test"), Some("2"));
        let open = RequestSpec::get(Url::parse("https://example.com/").unwrap()).range(5, None);
        assert_eq!(open.range_header_value().as_deref(), Some("bytes=5-"));
    }
}
