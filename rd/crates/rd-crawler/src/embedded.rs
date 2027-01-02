//! Embedded link extraction from query parameters and base64 payloads
//! (legacy `LinkCrawler.distributeEmbeddedLink`).

use std::collections::BTreeSet;

/// Extract URLs embedded in `raw`: query-string parameters and base64-encoded links.
pub fn extract_embedded_urls(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some((_, query)) = raw.split_once('?') {
        let query = query.split('#').next().unwrap_or(query);
        for parameter in query.split('&') {
            if parameter.is_empty() {
                continue;
            }
            let value = parameter
                .split_once('=')
                .map_or(parameter, |(_, value)| value);
            let decoded = percent_decode(value);
            let candidates: Vec<String> =
                if decoded.starts_with("aHR0c") || decoded.starts_with("ZnRwOi") {
                    decode_base64_url(&decoded).into_iter().collect()
                } else {
                    let unescaped = if decoded.contains("%3") {
                        percent_decode(&decoded)
                    } else {
                        decoded
                    };
                    let trimmed = strip_leading_delimiters(&unescaped);
                    normalize_embedded_candidate(&trimmed).into_iter().collect()
                };
            for candidate in candidates {
                if !seen.contains(&candidate) {
                    seen.insert(candidate.clone());
                    out.push(candidate);
                }
            }
        }
    }
    for marker in ["aHR0c", "ZnRwOi"] {
        if let Some(candidate) = extract_base64_candidate(raw, marker) {
            if let Some(url) = decode_base64_url(&candidate) {
                if !seen.contains(&url) {
                    seen.insert(url.clone());
                    out.push(url);
                }
            }
        }
    }
    out
}

fn strip_leading_delimiters(value: &str) -> String {
    let value = value.strip_prefix(':').unwrap_or(value);
    let mut rest = value;
    for _ in 0..2 {
        if let Some(stripped) = rest.strip_prefix('/') {
            rest = stripped;
        } else {
            break;
        }
    }
    rest.to_string()
}

fn normalize_embedded_candidate(candidate: &str) -> Option<String> {
    if candidate.is_empty() {
        return None;
    }
    let (guessed, parsed) = if candidate.contains("://") {
        (false, url::Url::parse(candidate).ok()?)
    } else {
        (true, url::Url::parse(&format!("http://{candidate}")).ok()?)
    };
    if !matches!(parsed.scheme(), "http" | "https" | "ftp") {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.contains('.') {
        return None;
    }
    let has_file = parsed.path().len() > 1 || parsed.query().is_some();
    if guessed && !has_file {
        return None;
    }
    if !guessed && !has_file && parsed.fragment().is_none() {
        return None;
    }
    Some(parsed.to_string())
}

fn decode_base64_url(candidate: &str) -> Option<String> {
    let mut padded = candidate.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    let decoded = base64_decode(&padded)?;
    let text = String::from_utf8(decoded).ok()?;
    if url::Url::parse(&text).is_ok() {
        return Some(text);
    }
    let unescaped = percent_decode(&text);
    url::Url::parse(&unescaped).ok().map(|url| url.to_string())
}

fn extract_base64_candidate(source: &str, marker: &str) -> Option<String> {
    let start = source.find(marker)?;
    let rest = &source[start..];
    let bytes = rest.as_bytes();
    let mut end = 0;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'+' | b'/'))
    {
        end += 1;
    }
    let mut candidate = rest[..end].to_string();
    let mut tail = &rest[end..];
    for _ in 0..2 {
        if let Some(remainder) = tail.strip_prefix('=') {
            candidate.push('=');
            tail = remainder;
        } else if tail.len() >= 3 && tail.as_bytes()[..3].eq_ignore_ascii_case(b"%3D") {
            candidate.push('=');
            tail = &tail[3..];
        } else {
            break;
        }
    }
    (candidate != marker).then_some(candidate)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for byte in input.bytes() {
        if byte == b'=' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = ((buffer << 6) | u32::from(value)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (bits < 6).then_some(out)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                    out.push(high * 16 + low);
                    index += 3;
                    continue;
                }
                out.push(b'%');
                index += 1;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_query_urls_base64_and_whole_url_candidates() {
        assert_eq!(
            extract_embedded_urls("https://site.test/go?url=https%3A%2F%2Ffiles.test%2Fa.bin"),
            vec!["https://files.test/a.bin".to_string()]
        );
        assert_eq!(
            extract_embedded_urls("https://site.test/go?x=aHR0cHM6Ly9maWxlcy50ZXN0L2IuYmlu"),
            vec!["https://files.test/b.bin".to_string()]
        );
        assert_eq!(
            extract_embedded_urls("https://site.test/aHR0cHM6Ly9maWxlcy50ZXN0L2IuYmlu"),
            vec!["https://files.test/b.bin".to_string()]
        );
        assert_eq!(
            extract_embedded_urls("https://site.test/go?u=:https://files.test/c.bin"),
            vec!["https://files.test/c.bin".to_string()]
        );
    }

    #[test]
    fn ignores_plain_query_values() {
        assert!(extract_embedded_urls("https://site.test/page?ref=home").is_empty());
        assert!(extract_embedded_urls("https://site.test/page?id=abc").is_empty());
        assert!(extract_embedded_urls("https://site.test/page?v=1.2.3").is_empty());
        assert!(extract_embedded_urls("https://site.test/page?u=:?/not a url").is_empty());
    }
}
