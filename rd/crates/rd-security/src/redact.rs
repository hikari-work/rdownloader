//! Log redaction for headers, URL userinfo, and secret query parameters.

const REDACTED: &str = "[redacted]";

const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

const SECRET_QUERY_KEYS: &[&str] = &[
    "password",
    "pass",
    "pw",
    "token",
    "session",
    "auth",
    "key",
    "signature",
    "jk",
    "crypted",
];

/// Scrubs secret-bearing headers, URL userinfo, `Bearer` tokens, and query
/// parameter values from `input`. Safe to call on any log text.
#[must_use]
pub fn redact(input: &str) -> String {
    let mut text = redact_headers(input);
    text = redact_bearer(&text);
    redact_urls(&text)
}

fn redact_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (line_index, line) in input.split('\n').enumerate() {
        if line_index > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        let colon = trimmed.find(':');
        let is_secret_header = colon.is_some_and(|idx| {
            let name = trimmed[..idx].trim();
            SECRET_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))
        });
        if is_secret_header {
            let idx = trimmed.find(':').unwrap_or(0);
            let indent_len = line.len() - trimmed.len();
            out.push_str(&line[..indent_len]);
            out.push_str(&trimmed[..=idx]);
            out.push(' ');
            out.push_str(REDACTED);
            // Preserve trailing '\r' from CRLF input.
            if line.ends_with('\r') {
                out.push('\r');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

fn redact_bearer(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some((_start, token_start)) = find_bearer(input, cursor) {
        let token_end = input[token_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
            .map_or(input.len(), |rel| token_start + rel);
        if token_end == token_start {
            out.push_str(&input[cursor..token_start]);
            cursor = token_start;
            continue;
        }
        out.push_str(&input[cursor..token_start]);
        out.push_str(REDACTED);
        cursor = token_end;
    }
    out.push_str(&input[cursor..]);
    out
}

/// Finds `bearer` case-insensitively followed by whitespace, returning
/// `(match_start, token_start)`.
fn find_bearer(haystack: &str, from: usize) -> Option<(usize, usize)> {
    let slice = &haystack[from..];
    let mut search_from = 0usize;
    while let Some(rel) = slice[search_from..].to_ascii_lowercase().find("bearer") {
        let start = search_from + rel;
        let after = start + "bearer".len();
        let rest = &slice[after..];
        if let Some(ws) = rest.chars().next().filter(|c| c.is_whitespace()) {
            let token_start = after + ws.len_utf8();
            // Only redact when a token follows.
            if token_start < slice.len() {
                return Some((from + start, from + token_start));
            }
        }
        search_from = after;
        if search_from >= slice.len() {
            break;
        }
    }
    None
}

fn redact_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let Some(rel) = input[cursor..].find("://") else {
            out.push_str(&input[cursor..]);
            break;
        };
        let scheme_end = cursor + rel;
        let authority_start = scheme_end + 3;
        out.push_str(&input[cursor..authority_start]);
        let url_end = input[authority_start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ')' | ']' | '}')
            })
            .map_or(bytes.len(), |r| authority_start + r);
        let authority_end = input[authority_start..url_end]
            .find(['/', '?', '#'])
            .map_or(url_end, |r| authority_start + r);
        let authority = &input[authority_start..authority_end];
        if let Some(at) = authority.rfind('@') {
            out.push_str(REDACTED);
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        let rest = &input[authority_end..url_end];
        if let Some(query_idx) = rest.find('?') {
            let (path, after_query) = rest.split_at(query_idx);
            out.push_str(path);
            let after_mark = after_query.strip_prefix('?').unwrap_or(after_query);
            let (query, fragment) = match after_mark.find('#') {
                Some(hash) => after_mark.split_at(hash),
                None => (after_mark, ""),
            };
            out.push('?');
            out.push_str(&redact_query(query));
            out.push_str(fragment);
        } else {
            out.push_str(rest);
        }
        cursor = url_end;
    }
    out
}

fn redact_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for (index, part) in query.split('&').enumerate() {
        if index > 0 {
            out.push('&');
        }
        match part.split_once('=') {
            Some((key, _value)) if is_secret_query_key(key) => {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED);
            }
            _ => out.push_str(part),
        }
    }
    out
}

fn is_secret_query_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    SECRET_QUERY_KEYS.contains(&normalized.as_str())
}
