//! Minimal HTML helpers shared by the fixture-driven hoster and decrypter plugins.

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

/// Filename used when neither headers nor URL yield a usable name.
pub(crate) const UNKNOWN_FILENAME: &str = "unknownFileName";

/// Parsed HTML form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Form {
    pub action: String,
    pub method: String,
    pub inputs: Vec<(String, String)>,
}

/// Parsed `<a>` attribute subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub href: String,
    pub id: String,
    pub class: String,
}

/// Decode the common named and numeric HTML entities.
pub(crate) fn html_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let Some(semi) = after.find(';').filter(|&i| i <= 10) else {
            out.push('&');
            rest = &after[1..];
            continue;
        };
        let entity = &after[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some(' '),
            _ => {
                if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Percent-decode a URL path segment (plus signs stay literal).
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(high * 16 + low);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Reduce arbitrary header or page text to a safe single path segment.
pub(crate) fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        let ch = if ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        {
            '_'
        } else {
            ch
        };
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    let mut limited = String::new();
    for ch in trimmed.chars() {
        if limited.len() + ch.len_utf8() > 240 {
            break;
        }
        limited.push(ch);
    }
    let limited = limited.trim_end_matches(['.', ' ']);
    if limited.is_empty() || limited == "." || limited == ".." {
        UNKNOWN_FILENAME.to_string()
    } else {
        limited.to_string()
    }
}

/// Resolve `href` against `base`, rejecting non-navigational schemes.
pub(crate) fn resolve_url(base: &Url, href: &str) -> Option<String> {
    let decoded = html_unescape(href);
    let href = decoded.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("mailto:")
    {
        return None;
    }
    base.join(href).ok().map(|u| u.to_string())
}

/// Strip tags, decode entities and collapse whitespace.
pub(crate) fn strip_tags(input: &str) -> String {
    static TAGS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<[^>]*>").expect("tag regex is valid"));
    let stripped = TAGS.replace_all(input, "");
    let decoded = html_unescape(&stripped);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_attrs(input: &str) -> Vec<(String, String)> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let name = input[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let value = html_unescape(&input[vstart..i]);
                if i < bytes.len() {
                    i += 1;
                }
                value
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                html_unescape(&input[vstart..i])
            }
        } else {
            String::new()
        };
        out.push((name, value));
    }
    out
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Extract the first `<form>` with its action, method and named inputs.
pub(crate) fn extract_form(html: &str) -> Option<Form> {
    static FORM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex is valid")
    });
    let caps = FORM.captures(html)?;
    let attrs = parse_attrs(&caps[1]);
    let action = attr(&attrs, "action").unwrap_or("").to_string();
    let method = attr(&attrs, "method").unwrap_or("get").to_ascii_lowercase();
    let inputs = extract_inputs(&caps[2]);
    Some(Form {
        action,
        method,
        inputs,
    })
}

/// Extract named `<input>` fields from a form body; submit buttons are kept only
/// for `method_*` switches (`method_free`, `method_premium`).
pub(crate) fn extract_inputs(html: &str) -> Vec<(String, String)> {
    static INPUT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<input\b([^>]*)>").expect("input regex is valid"));
    let mut out = Vec::new();
    for caps in INPUT.captures_iter(html) {
        let attrs = parse_attrs(&caps[1]);
        let Some(name) = attr(&attrs, "name") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let kind = attr(&attrs, "type").unwrap_or("text").to_ascii_lowercase();
        let skipped = matches!(kind.as_str(), "reset" | "image" | "file")
            || (matches!(kind.as_str(), "submit" | "button") && !name.starts_with("method_"));
        if skipped {
            continue;
        }
        let value = attr(&attrs, "value").unwrap_or("").to_string();
        out.push((name.to_string(), value));
    }
    out
}

fn is_generic_heading(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "download" | "free download" | "file not found"
    )
}

/// Filename from page markers: `<h1>`, a filename `class`, or `<title>`.
pub(crate) fn parse_filename(html: &str) -> Option<String> {
    static H1: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<h1\b[^>]*>(.*?)</h1>").expect("h1 regex is valid"));
    static FILEDIV: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)<div\b[^>]*class\s*=\s*["'][^"']*(?:filename|file-name|file_name|filetitle|file-title|file_title)[^"']*["'][^>]*>(.*?)</div>"#,
        )
        .expect("file div regex is valid")
    });
    static TITLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<title\b[^>]*>(.*?)</title>").expect("title regex is valid")
    });
    for caps in H1.captures_iter(html) {
        let text = strip_tags(&caps[1]);
        if !text.is_empty() && !is_generic_heading(&text) {
            return Some(text);
        }
    }
    for caps in FILEDIV.captures_iter(html) {
        let text = strip_tags(&caps[1]);
        if !text.is_empty() {
            return Some(text);
        }
    }
    let caps = TITLE.captures(html)?;
    let title = strip_tags(&caps[1]);
    let first = title.split(" - ").next().unwrap_or("").trim();
    let first = if first
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("download "))
    {
        first[9..].trim()
    } else {
        first
    };
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

/// Parse a `File Size: 12.5 MB` style marker into bytes (binary multiples).
pub(crate) fn parse_file_size(html: &str) -> Option<i64> {
    static SIZE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)(?:file\s*size|filesize|file-size|size)\s*:?\s*(?:<[^>]*>\s*)*(\d+(?:[.,]\d+)?)\s*(bytes?|[kmgt]i?b)\b",
        )
        .expect("size regex is valid")
    });
    let caps = SIZE.captures(html)?;
    parse_size_parts(&caps[1], &caps[2])
}

fn parse_size_parts(number: &str, unit: &str) -> Option<i64> {
    let value: f64 = number.replace(',', ".").parse().ok()?;
    let unit = unit.to_ascii_lowercase();
    let multiplier = match unit.as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0_f64.powi(4),
        _ => return None,
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    Some(bytes.round() as i64)
}

/// All anchors in the document with their raw href/id/class attributes.
pub(crate) fn extract_anchors(html: &str) -> Vec<Anchor> {
    static ANCHOR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>").expect("anchor regex is valid"));
    let mut out = Vec::new();
    for caps in ANCHOR.captures_iter(html) {
        let attrs = parse_attrs(&caps[1]);
        let Some(href) = attr(&attrs, "href") else {
            continue;
        };
        if href.is_empty() {
            continue;
        }
        out.push(Anchor {
            href: href.to_string(),
            id: attr(&attrs, "id").unwrap_or("").to_string(),
            class: attr(&attrs, "class").unwrap_or("").to_string(),
        });
    }
    out
}

/// Redirect target from a meta refresh or a JS location assignment.
pub(crate) fn extract_redirect_target(html: &str, base: &Url) -> Option<String> {
    if let Some(target) = meta_refresh_target(html, base) {
        return Some(target);
    }
    js_location_target(html, base)
}

fn meta_refresh_target(html: &str, base: &Url) -> Option<String> {
    static META: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<meta\b([^>]*)>").expect("meta regex is valid"));
    for caps in META.captures_iter(html) {
        let attrs = parse_attrs(&caps[1]);
        let equiv = attr(&attrs, "http-equiv").unwrap_or("");
        if !equiv.eq_ignore_ascii_case("refresh") {
            continue;
        }
        let Some(content) = attr(&attrs, "content") else {
            continue;
        };
        let Some(target) = refresh_content_url(content) else {
            continue;
        };
        if let Some(resolved) = resolve_url(base, &target) {
            return Some(resolved);
        }
    }
    None
}

fn refresh_content_url(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url")?;
    let rest = content[idx + 3..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let value = rest.split(';').next().unwrap_or(rest).trim();
    let value = value.trim_matches(|c| c == '"' || c == '\'');
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn js_location_target(html: &str, base: &Url) -> Option<String> {
    static JS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?is)(?:window\.|document\.)?location(?:\.href)?\s*(?:=|\.replace\s*\(|\.assign\s*\()\s*['"]([^'"]+)['"]"#,
        )
        .expect("js location regex is valid")
    });
    let caps = JS.captures(html)?;
    let raw = caps[1].replace("\\/", "/");
    resolve_url(base, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("valid test url")
    }

    #[test]
    fn form_and_inputs_keep_download_fields_only() {
        let html = r#"
            <form action="/download/abc123" method="POST">
              <input type="hidden" name="op" value="download1">
              <input type="hidden" name="id" value="abc123"/>
              <input type="text" name="rand" value="42">
              <input type="submit" name="method_free" value="Free Download">
              <input type="submit" name="method_premium" value="Premium Download">
              <input type="submit" value="Ignored">
              <input type="reset" name="reset" value="Reset">
            </form>"#;
        let form = extract_form(html).expect("form");
        assert_eq!(form.action, "/download/abc123");
        assert_eq!(form.method, "post");
        assert_eq!(
            form.inputs,
            vec![
                ("op".to_string(), "download1".to_string()),
                ("id".to_string(), "abc123".to_string()),
                ("rand".to_string(), "42".to_string()),
                ("method_free".to_string(), "Free Download".to_string()),
                ("method_premium".to_string(), "Premium Download".to_string()),
            ]
        );
    }

    #[test]
    fn filename_prefers_h1_then_file_div_then_title() {
        assert_eq!(
            parse_filename("<h1>report.zip</h1>").as_deref(),
            Some("report.zip")
        );
        assert_eq!(
            parse_filename("<h1>Free Download</h1><div class=\"file-name\">from-div.rar</div>")
                .as_deref(),
            Some("from-div.rar")
        );
        assert_eq!(
            parse_filename("<title>Download title-file.iso - Hoster</title>").as_deref(),
            Some("title-file.iso")
        );
        assert_eq!(parse_filename("<p>nothing</p>"), None);
    }

    #[test]
    fn size_parser_handles_units_and_html_between_label_and_value() {
        assert_eq!(parse_file_size("File Size: 12.5 MB"), Some(13_107_200));
        assert_eq!(
            parse_file_size("<span>Size:</span> <b>512 KB</b>"),
            Some(524_288)
        );
        assert_eq!(parse_file_size("Size: 2 GB"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_file_size("no size here"), None);
    }

    #[test]
    fn url_resolution_handles_relative_and_rejects_script_schemes() {
        let base = url("https://host.test/file/abc");
        assert_eq!(
            resolve_url(&base, "/download/1?a=1&amp;b=2").as_deref(),
            Some("https://host.test/download/1?a=1&b=2")
        );
        assert_eq!(
            resolve_url(&base, "//cdn.test/x.zip").as_deref(),
            Some("https://cdn.test/x.zip")
        );
        assert_eq!(resolve_url(&base, "javascript:void(0)"), None);
        assert_eq!(resolve_url(&base, "#top"), None);
    }

    #[test]
    fn redirect_extraction_reads_meta_refresh_and_js_location() {
        let base = url("https://bit.ly/probe");
        let meta = r#"<meta http-equiv="Refresh" content="0; URL='https://target.test/meta.zip'">"#;
        assert_eq!(
            extract_redirect_target(meta, &base).as_deref(),
            Some("https://target.test/meta.zip")
        );
        let js = r#"<script>window.location.href = "https:\/\/target.test\/js.iso";</script>"#;
        assert_eq!(
            extract_redirect_target(js, &base).as_deref(),
            Some("https://target.test/js.iso")
        );
        let relative = r#"<script>location.replace('/relative.bin');</script>"#;
        assert_eq!(
            extract_redirect_target(relative, &base).as_deref(),
            Some("https://bit.ly/relative.bin")
        );
        assert_eq!(extract_redirect_target("<p>no redirect</p>", &base), None);
    }

    #[test]
    fn sanitize_strips_paths_and_illegal_chars() {
        assert_eq!(sanitize_filename("../../evil/name.bin"), "name.bin");
        assert_eq!(sanitize_filename("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_filename("   "), UNKNOWN_FILENAME);
        assert_eq!(percent_decode("caf%C3%A9.txt"), "café.txt");
    }
}
