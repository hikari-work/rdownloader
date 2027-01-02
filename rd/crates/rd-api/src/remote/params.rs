//! Query/form parsing and named-parameter access for RemoteAPI and CNL2.

use serde_json::Value;

use crate::backend::{AddLinksRequest, ConfirmRequest, ListKind, QueryOptions};
use crate::error::ApiError;

/// Percent-decodes an `application/x-www-form-urlencoded` component.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = hex_val(bytes[i + 1]);
                let lo = hex_val(bytes[i + 2]);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h << 4) | l);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an ordered `key=value&...` string (query or form body).
#[must_use]
pub fn parse_urlencoded(input: &str) -> Vec<(String, String)> {
    let trimmed = input.trim_start_matches('?');
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

/// Parsed request parameters: ordered query/form pairs plus an optional JSON body.
#[derive(Debug, Clone, Default)]
pub struct Params {
    /// Ordered key/value pairs from query string and form body.
    pub pairs: Vec<(String, String)>,
    /// Parsed JSON body object, when the body was JSON.
    pub body: Option<Value>,
}

impl Params {
    #[must_use]
    pub fn new(pairs: Vec<(String, String)>, body: Option<Value>) -> Self {
        Self { pairs, body }
    }

    /// First value for a key (query/form first, then JSON body stringified).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<String> {
        if let Some((_, v)) = self.pairs.iter().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
        self.body
            .as_ref()
            .and_then(|b| b.get(key))
            .and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Null => None,
                other => Some(other.to_string()),
            })
    }

    /// All values for a key in order.
    #[must_use]
    pub fn get_all(&self, key: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// JSON value for a key: body value if present, otherwise the string parsed as
    /// JSON when possible, else a string value.
    #[must_use]
    pub fn json_value(&self, key: &str) -> Option<Value> {
        if let Some(v) = self.body.as_ref().and_then(|b| b.get(key)) {
            return Some(v.clone());
        }
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| {
            serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.clone()))
        })
    }

    /// Boolean flag; accepts `true`/`1`/`yes` as true.
    #[must_use]
    pub fn bool_flag(&self, key: &str) -> Option<bool> {
        self.get(key).map(|v| {
            let lower = v.to_ascii_lowercase();
            matches!(lower.as_str(), "true" | "1" | "yes" | "on")
        })
    }

    /// Parses a comma-separated or repeated u64 list.
    #[must_use]
    pub fn u64_list(&self, key: &str) -> Vec<u64> {
        let mut values = self.get_all(key);
        if values.is_empty() {
            if let Some(Value::Array(items)) = self.body.as_ref().and_then(|b| b.get(key)).cloned()
            {
                return items
                    .iter()
                    .filter_map(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                    .collect();
            }
        }
        values
            .drain(..)
            .flat_map(|v| {
                v.split(',')
                    .filter_map(|s| s.trim().parse::<u64>().ok())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Parses query options for queryLinks/queryPackages.
    #[must_use]
    pub fn query_options(&self) -> QueryOptions {
        let num = |k: &str| self.get(k).and_then(|v| v.parse::<u32>().ok());
        QueryOptions {
            start_at: num("startAt"),
            max_results: num("maxResults"),
            package_ids: self.u64_list("packageIds"),
            link_ids: self.u64_list("linkIds"),
            url: self.bool_flag("url"),
            bytes_loaded: self.bool_flag("bytesLoaded"),
            size: self.bool_flag("size"),
            speed: self.bool_flag("speed"),
            status: self.bool_flag("status"),
            enabled: self.bool_flag("enabled"),
            finished: self.bool_flag("finished"),
            availability: self.bool_flag("availability"),
            extract_status: self.bool_flag("extractStatus"),
        }
    }

    /// Builds an add-links request from query/form/body parameters.
    ///
    /// # Errors
    /// Returns 400 when neither plain urls nor a crypted payload are present.
    pub fn add_links_request(
        &self,
        source: &str,
        destination: ListKind,
    ) -> Result<AddLinksRequest, ApiError> {
        let mut urls: Vec<String> = Vec::new();
        for key in ["url", "link", "links"] {
            for raw in self.get_all(key) {
                urls.extend(
                    raw.split(['\n', '\r', ','])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                );
            }
        }
        if let Some(Value::Array(items)) = self.body.as_ref().and_then(|b| b.get("urls")) {
            urls.extend(
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned)),
            );
        }
        let crypted = self.get("crypted");
        if urls.is_empty() && crypted.is_none() {
            return Err(ApiError::bad_request("no links supplied"));
        }
        Ok(AddLinksRequest {
            urls,
            package_name: self.get("packageName").or_else(|| self.get("package")),
            comment: self.get("comment"),
            autostart: self.bool_flag("autostart").unwrap_or(false),
            source: source.to_owned(),
            destination,
            crypted,
        })
    }

    /// Builds a confirm request from linkIds/packageIds parameters.
    #[must_use]
    pub fn confirm_request(&self) -> ConfirmRequest {
        ConfirmRequest {
            link_ids: self.u64_list("linkIds"),
            package_ids: self.u64_list("packageIds"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_decodes_urlencoded_pairs() {
        let pairs = parse_urlencoded("url=http%3A%2F%2Fa%2Fb%3Fx%3D1&name=a+b%20c&flag");
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[0].1, "http://a/b?x=1");
        assert_eq!(pairs[1].1, "a b c");
        assert_eq!(pairs[2], ("flag".to_owned(), String::new()));
    }

    #[test]
    fn query_options_parse_flags_and_ids() {
        let pairs = parse_urlencoded("startAt=2&maxResults=5&packageIds=1,2&url=false&size=true");
        let params = Params::new(pairs, None);
        let q = params.query_options();
        assert_eq!(q.start_at, Some(2));
        assert_eq!(q.max_results, Some(5));
        assert_eq!(q.package_ids, vec![1, 2]);
        assert_eq!(q.url, Some(false));
        assert_eq!(q.size, Some(true));
        assert_eq!(q.speed, None);
    }

    #[test]
    fn add_links_request_rejects_empty() {
        let params = Params::default();
        assert!(params
            .add_links_request("api", ListKind::LinkGrabber)
            .is_err());
    }
}
