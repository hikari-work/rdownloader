//! Cookie helpers: pasted-cookie parsing, anti-DDoS exclusion, encrypted cookie storage
//! (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §5).

use std::sync::LazyLock;

use rd_http::cookie::{Cookie, CookieJar, CookieSource, SameSite};
use rd_security::{MasterKey, SecurityError};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::account::Account;

/// Property prefix for sealed cookie lists.
pub const COOKIE_STORAGE_PREFIX: &str = "COOKIE_STORAGE:";
/// Property prefix for cookie storage timestamps.
pub const COOKIE_STORAGE_TS_PREFIX: &str = "COOKIE_STORAGE:TS:";

/// Cookie helper failure.
#[derive(Debug, thiserror::Error)]
pub enum CookiesError {
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("invalid cookie data: {0}")]
    Invalid(String),
}

impl From<SecurityError> for CookiesError {
    fn from(e: SecurityError) -> Self {
        Self::Crypto(e.to_string())
    }
}

static ANTIDDOS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\A(?:__cfduid|cf_clearance|visid_incap_\d+|incap_ses_\d+_\d+|sucuri_cloudproxy_uuid_[a-f0-9]+|rcksid|BLAZINGFAST-WEB-PROTECT|BlazingWebCookie|BlazingPuzzleCookie)\z",
    )
    .expect("anti-ddos cookie regex is valid")
});

/// True when a cookie key matches the anti-DDoS pattern that must never be stored per account.
pub fn is_antiddos_cookie(key: &str) -> bool {
    ANTIDDOS_RE.is_match(key)
}

fn valid_cookie(cookie: &Cookie, now_ms: i64) -> bool {
    !cookie.is_expired(now_ms)
        && !cookie.key.is_empty()
        && cookie.key != "deleted"
        && cookie.value != "deleted"
}

fn storage_key(storage_id: &str) -> String {
    format!("{COOKIE_STORAGE_PREFIX}{storage_id}")
}

fn timestamp_key(storage_id: &str) -> String {
    format!("{COOKIE_STORAGE_TS_PREFIX}{storage_id}")
}

fn storage_aad(storage_id: &str) -> String {
    format!("rd-accounts:cookie-storage:{storage_id}")
}

fn import_cookie(key: &str, value: &str, host: &str, now_ms: i64) -> Cookie {
    let mut c = Cookie::new(key, value, host);
    c.created_ms = now_ms;
    c.source = CookieSource::Import;
    c.persistent = true;
    c.same_site = SameSite::Unset;
    c
}

fn parse_cookie_array(items: &[Value], host: &str, now_ms: i64) -> CookieJar {
    let mut jar = CookieJar::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let key = obj
            .get("name")
            .or_else(|| obj.get("key"))
            .or_else(|| obj.get("Name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|k| !k.is_empty());
        let value = obj
            .get("value")
            .or_else(|| obj.get("Value"))
            .and_then(|v| v.as_str());
        let (Some(key), Some(value)) = (key, value) else {
            continue;
        };
        let domain = obj
            .get("domain")
            .or_else(|| obj.get("Domain"))
            .and_then(|v| v.as_str())
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        let cookie_host = domain.clone().unwrap_or_else(|| host.to_ascii_lowercase());
        let mut c = import_cookie(key, value, &cookie_host, now_ms);
        c.domain = cookie_host;
        c.host_only = domain.is_none();
        if let Some(path) = obj
            .get("path")
            .or_else(|| obj.get("Path"))
            .and_then(|v| v.as_str())
        {
            if path.starts_with('/') {
                c.path = path.to_string();
            }
        }
        if let Some(secure) = obj
            .get("secure")
            .or_else(|| obj.get("Secure"))
            .and_then(|v| v.as_bool())
        {
            c.secure = secure;
        }
        if let Some(http_only) = obj
            .get("httpOnly")
            .or_else(|| obj.get("HttpOnly"))
            .and_then(|v| v.as_bool())
        {
            c.http_only = http_only;
        }
        if let Some(exp) = obj
            .get("expirationDate")
            .or_else(|| obj.get("expires"))
            .and_then(|v| v.as_f64())
        {
            if exp > 0.0 {
                // FlagCookies exports seconds; tolerate milliseconds.
                let ms = if exp > 1e12 {
                    exp as i64
                } else {
                    (exp * 1000.0) as i64
                };
                c.expires_ms = Some(ms);
                c.persistent = true;
            }
        }
        if valid_cookie(&c, now_ms) {
            jar.store(c);
        }
    }
    jar
}

/// Parses user-pasted cookies: a JSON object map, a browser-extension cookie array
/// (FlagCookies style), or `name=value; ...` pairs. Returns `None` when nothing parses.
pub fn parse_user_cookies(input: &str, host: &str, now_ms: i64) -> Option<CookieJar> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
            return None;
        };
        let mut jar = CookieJar::new();
        for (key, value) in map {
            if let Some(value) = value.as_str() {
                let c = import_cookie(key.trim(), value, host, now_ms);
                if valid_cookie(&c, now_ms) {
                    jar.store(c);
                }
            }
        }
        return (!jar.is_empty()).then_some(jar);
    }
    if trimmed.starts_with('[') {
        let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) else {
            return None;
        };
        let jar = parse_cookie_array(&items, host, now_ms);
        return (!jar.is_empty()).then_some(jar);
    }
    let mut jar = CookieJar::new();
    for part in trimmed.split([';', '\n']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let c = import_cookie(key, value.trim(), host, now_ms);
        if valid_cookie(&c, now_ms) {
            jar.store(c);
        }
    }
    (!jar.is_empty()).then_some(jar)
}

/// Seals a cookie jar into an `rdsec1:` envelope.
pub fn seal_cookie_jar(
    master: &MasterKey,
    aad: &[u8],
    jar: &CookieJar,
) -> Result<String, CookiesError> {
    master
        .seal(jar.to_json().as_bytes(), aad)
        .map_err(CookiesError::from)
}

/// Opens an `rdsec1:` envelope produced by `seal_cookie_jar`.
pub fn open_cookie_jar(
    master: &MasterKey,
    aad: &[u8],
    envelope: &str,
) -> Result<CookieJar, CookiesError> {
    let plaintext = master.open(envelope, aad)?;
    let text = std::str::from_utf8(&plaintext).map_err(|e| CookiesError::Invalid(e.to_string()))?;
    CookieJar::from_json(text).map_err(|e| CookiesError::Invalid(e.to_string()))
}

/// Export cookies as a sealed string.
pub fn export_cookies(
    master: &MasterKey,
    aad: &[u8],
    jar: &CookieJar,
) -> Result<String, CookiesError> {
    seal_cookie_jar(master, aad, jar)
}

/// Import cookies from a sealed string.
pub fn import_cookies(
    master: &MasterKey,
    aad: &[u8],
    envelope: &str,
) -> Result<CookieJar, CookiesError> {
    open_cookie_jar(master, aad, envelope)
}

#[derive(Serialize, Deserialize)]
struct StoredCookies {
    footprint: String,
    cookies: Vec<Cookie>,
}

fn account_footprint(account: &Account) -> String {
    let mut hasher = Sha256::new();
    hasher.update(account.user.as_bytes());
    hasher.update(b":");
    hasher.update(account.pass.expose_secret().as_bytes());
    hex::encode(hasher.finalize())
}

fn filter_for_storage(jar: &CookieJar, now_ms: i64) -> Vec<Cookie> {
    jar.cookies()
        .iter()
        .filter(|c| valid_cookie(c, now_ms) && c.persistent && !is_antiddos_cookie(&c.key))
        .cloned()
        .collect()
}

fn seal_stored(
    master: &MasterKey,
    storage_id: &str,
    account: &Account,
    cookies: Vec<Cookie>,
) -> Result<String, CookiesError> {
    let stored = StoredCookies {
        footprint: account_footprint(account),
        cookies,
    };
    let json = serde_json::to_vec(&stored).map_err(|e| CookiesError::Invalid(e.to_string()))?;
    master
        .seal(&json, storage_aad(storage_id).as_bytes())
        .map_err(CookiesError::from)
}

/// Saves persistent cookies for `storage_id` sealed with `master`; returns saved count.
/// Expired, non-persistent, invalid and anti-DDoS cookies are excluded.
pub fn save_account_cookies(
    account: &mut Account,
    master: &MasterKey,
    storage_id: &str,
    jar: &CookieJar,
    now_ms: i64,
) -> Result<usize, CookiesError> {
    let cookies = filter_for_storage(jar, now_ms);
    let count = cookies.len();
    let envelope = seal_stored(master, storage_id, account, cookies)?;
    account
        .properties
        .insert(storage_key(storage_id), Value::String(envelope));
    account
        .properties
        .insert(timestamp_key(storage_id), Value::from(now_ms));
    Ok(count)
}

fn clear_props(account: &mut Account, storage_id: &str) {
    account.properties.remove(&storage_key(storage_id));
    account.properties.remove(&timestamp_key(storage_id));
}

/// Loads saved cookies after verifying the credential footprint. A mismatch or any
/// decryption/parse error clears the stored entry and returns `None`.
pub fn load_account_cookies(
    account: &mut Account,
    master: &MasterKey,
    storage_id: &str,
    now_ms: i64,
) -> Option<CookieJar> {
    let envelope = account
        .properties
        .get(&storage_key(storage_id))?
        .as_str()?
        .to_string();
    let parsed = (|| -> Result<StoredCookies, CookiesError> {
        let plaintext = master.open(&envelope, storage_aad(storage_id).as_bytes())?;
        serde_json::from_slice::<StoredCookies>(&plaintext)
            .map_err(|e| CookiesError::Invalid(e.to_string()))
    })();
    let stored = match parsed {
        Ok(s) => s,
        Err(_) => {
            clear_props(account, storage_id);
            return None;
        }
    };
    if stored.footprint != account_footprint(account) {
        clear_props(account, storage_id);
        return None;
    }
    let mut jar = CookieJar::new();
    for c in stored.cookies {
        if valid_cookie(&c, now_ms) {
            jar.store(c);
        }
    }
    Some(jar)
}

/// Removes stored cookies and timestamp for `storage_id`.
pub fn clear_account_cookies(account: &mut Account, storage_id: &str) {
    clear_props(account, storage_id);
}

/// Last save timestamp for `storage_id`, `-1` when none.
pub fn cookies_timestamp(account: &Account, storage_id: &str) -> i64 {
    account
        .properties
        .get(&timestamp_key(storage_id))
        .and_then(|v| v.as_i64())
        .unwrap_or(-1)
}

/// Latest cookie save timestamp across all storage IDs, `-1` when none.
pub fn latest_cookies_timestamp(account: &Account) -> i64 {
    account
        .properties
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix(COOKIE_STORAGE_TS_PREFIX)
                .and_then(|_| v.as_i64())
        })
        .max()
        .unwrap_or(-1)
}

/// Exports the sealed cookie envelope stored for `storage_id` (never plaintext).
pub fn export_account_cookies(account: &Account, storage_id: &str) -> Option<String> {
    account
        .properties
        .get(&storage_key(storage_id))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Imports a sealed cookie envelope for `storage_id`, re-sealing with the current account
/// footprint, and stores it; returns the number of usable cookies.
pub fn import_account_cookies(
    account: &mut Account,
    master: &MasterKey,
    storage_id: &str,
    envelope: &str,
    now_ms: i64,
) -> Result<usize, CookiesError> {
    let plaintext = master.open(envelope, storage_aad(storage_id).as_bytes())?;
    let stored: StoredCookies =
        serde_json::from_slice(&plaintext).map_err(|e| CookiesError::Invalid(e.to_string()))?;
    let cookies: Vec<Cookie> = stored
        .cookies
        .into_iter()
        .filter(|c| valid_cookie(c, now_ms) && c.persistent && !is_antiddos_cookie(&c.key))
        .collect();
    let count = cookies.len();
    let envelope = seal_stored(master, storage_id, account, cookies)?;
    account
        .properties
        .insert(storage_key(storage_id), Value::String(envelope));
    account
        .properties
        .insert(timestamp_key(storage_id), Value::from(now_ms));
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;

    fn persistent(key: &str, value: &str) -> Cookie {
        let mut c = Cookie::new(key, value, "host.test");
        c.persistent = true;
        c.created_ms = 100;
        c
    }

    #[test]
    fn parse_json_map_and_pairs() {
        let now = 1_000;
        let jar = parse_user_cookies(r#"{"a":"1","b":"two"}"#, "host.test", now).unwrap();
        assert_eq!(jar.len(), 2);
        assert_eq!(jar.cookies()[0].key, "a");
        assert_eq!(jar.cookies()[0].value, "1");
        assert_eq!(jar.cookies()[1].key, "b");
        assert_eq!(jar.cookies()[1].value, "two");

        let jar = parse_user_cookies("sid=abc; theme=dark", "Host.Test", now).unwrap();
        assert_eq!(jar.len(), 2);
        assert_eq!(jar.cookies()[0].domain, "host.test");

        assert!(parse_user_cookies("", "host.test", now).is_none());
        assert!(parse_user_cookies("garbage", "host.test", now).is_none());
    }

    #[test]
    fn parse_flagcookies_array_skips_expired() {
        let now = 1_000_000;
        let json = r#"[
            {"name":"live","value":"v","domain":".Example.com","path":"/app","secure":true,"expirationDate":9000},
            {"name":"dead","value":"v","domain":"example.com","expirationDate":1},
            {"name":"session","value":"v"},
            {"value":"missing-name"}
        ]"#;
        let jar = parse_user_cookies(json, "host.test", now).unwrap();
        // "live" is expired (9000s -> 9_000_000 ms? no: 9000 seconds -> 9_000_000 ms > now)
        // Recompute: expirationDate 9000 is seconds => 9_000_000 ms which is > now=1_000_000 -> live.
        // "dead" => 1000 ms < now -> skipped. "session" has no expiry -> kept.
        assert_eq!(jar.len(), 2);
        let live = jar.cookies().iter().find(|c| c.key == "live").unwrap();
        assert_eq!(live.domain, "example.com");
        assert!(live.secure);
        assert_eq!(live.path, "/app");
        assert!(!live.host_only);
        assert_eq!(live.expires_ms, Some(9_000_000));
    }

    #[test]
    fn anti_ddos_pattern() {
        assert!(is_antiddos_cookie("__cfduid"));
        assert!(is_antiddos_cookie("cf_clearance"));
        assert!(is_antiddos_cookie("visid_incap_1234"));
        assert!(is_antiddos_cookie("incap_ses_1_2"));
        assert!(is_antiddos_cookie("sucuri_cloudproxy_uuid_abcdef"));
        assert!(is_antiddos_cookie("rcksid"));
        assert!(is_antiddos_cookie("BLAZINGFAST-WEB-PROTECT"));
        assert!(is_antiddos_cookie("BlazingWebCookie"));
        assert!(is_antiddos_cookie("BlazingPuzzleCookie"));
        assert!(!is_antiddos_cookie("sid"));
        assert!(!is_antiddos_cookie("__cfduid_extra"));
    }

    #[test]
    fn save_filters_and_load_roundtrip_encrypted() {
        let master = MasterKey::generate().unwrap();
        let mut account = Account::new(AccountId(1), "host.test", "user", "pass", 0);
        let now = 10_000;
        let mut jar = CookieJar::new();
        jar.store(persistent("sid", "secret"));
        jar.store(persistent("cf_clearance", "drop"));
        let mut session = Cookie::new("sess", "drop", "host.test");
        session.persistent = false;
        jar.store(session);
        let mut expired = persistent("old", "drop");
        expired.expires_ms = Some(5_000);
        jar.store(expired);

        let count = save_account_cookies(&mut account, &master, "hoster:sid", &jar, now).unwrap();
        assert_eq!(count, 1);
        let stored = account
            .properties
            .get("COOKIE_STORAGE:hoster:sid")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert!(stored.starts_with("rdsec1:"));
        assert!(!stored.contains("secret"));
        assert_eq!(cookies_timestamp(&account, "hoster:sid"), now);
        assert_eq!(latest_cookies_timestamp(&account), now);
        assert!(!format!("{account:?}").contains("secret"));

        let loaded = load_account_cookies(&mut account, &master, "hoster:sid", now).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.cookies()[0].key, "sid");
        assert_eq!(loaded.cookies()[0].value, "secret");

        // Wrong key fails and clears the entry.
        let wrong = MasterKey::generate().unwrap();
        assert!(load_account_cookies(&mut account, &wrong, "hoster:sid", now).is_none());
        assert!(!account.properties.contains_key("COOKIE_STORAGE:hoster:sid"));
        assert_eq!(cookies_timestamp(&account, "hoster:sid"), -1);
    }

    #[test]
    fn footprint_mismatch_discards_cookies() {
        let master = MasterKey::generate().unwrap();
        let mut account = Account::new(AccountId(1), "host.test", "user", "pass", 0);
        let now = 10_000;
        let mut jar = CookieJar::new();
        jar.store(persistent("sid", "secret"));
        save_account_cookies(&mut account, &master, "s", &jar, now).unwrap();
        account.user = "other".into();
        assert!(load_account_cookies(&mut account, &master, "s", now).is_none());
        assert!(!account.properties.contains_key("COOKIE_STORAGE:s"));
    }

    #[test]
    fn export_import_sealed_strings() {
        let master = MasterKey::generate().unwrap();
        let aad = b"cookies:aad";
        let mut jar = CookieJar::new();
        jar.store(persistent("sid", "v"));
        let envelope = export_cookies(&master, aad, &jar).unwrap();
        assert!(envelope.starts_with("rdsec1:"));
        assert!(!envelope.contains("sid"));
        let opened = import_cookies(&master, aad, &envelope).unwrap();
        assert_eq!(opened.len(), 1);
        assert!(import_cookies(&master, b"other", &envelope).is_err());

        // Account-level export/import.
        let mut a = Account::new(AccountId(1), "host.test", "user", "pass", 0);
        save_account_cookies(&mut a, &master, "s", &jar, 1_000).unwrap();
        let exported = export_account_cookies(&a, "s").unwrap();
        let mut b = Account::new(AccountId(2), "host.test", "user2", "pass2", 0);
        assert_eq!(
            import_account_cookies(&mut b, &master, "s", &exported, 2_000).unwrap(),
            1
        );
        let loaded = load_account_cookies(&mut b, &master, "s", 2_000).unwrap();
        assert_eq!(loaded.cookies()[0].key, "sid");

        clear_account_cookies(&mut a, "s");
        assert!(export_account_cookies(&a, "s").is_none());
    }
}
