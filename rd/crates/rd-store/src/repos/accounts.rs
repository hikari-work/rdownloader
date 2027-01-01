//! `accounts` repository.

use rd_core::{Account, AccountError, AccountId, AccountInfo, AccountType};
use rd_security::{KeyStore, SecretString};
use rusqlite::{params, Connection, Row};
use serde_json::{Map, Value};

use crate::error::StoreError;
use crate::repos::util;

const PASSWORD_AAD: &[u8] = b"accounts.password";
const COOKIES_AAD: &[u8] = b"accounts.cookies";

/// Stored account with sealed secret fields opened for the caller.
#[derive(Debug)]
pub struct AccountRecord {
    /// Domain account row.
    pub account: Account,
    /// Account password (plaintext in memory, sealed at rest).
    pub password: SecretString,
    /// Optional cookies (plaintext in memory, sealed at rest).
    pub cookies: Option<SecretString>,
}

impl AccountRecord {
    /// Builds a record from domain data and plaintext secrets.
    #[must_use]
    pub fn new(
        account: Account,
        password: impl Into<String>,
        cookies: Option<impl Into<String>>,
    ) -> Self {
        Self {
            account,
            password: SecretString::new(password.into()),
            cookies: cookies.map(|c| SecretString::new(c.into())),
        }
    }
}

const SELECT_ACCOUNTS: &str = "SELECT id, hoster, username, password, account_type, enabled, valid, error_type, \
    error_string, status_string, traffic_left, traffic_max, traffic_refill, traffic_unlimited, \
    traffic_reset_time, valid_until, tmp_disabled_until, max_simultaneous_downloads, \
    concurrent_use_possible, account_balance, balance_currency, cookies, properties, info_properties, \
    created, modified, last_checked FROM accounts";

struct RawAccount {
    id: i64,
    hoster: String,
    username: String,
    password: String,
    account_type: String,
    enabled: i64,
    valid: i64,
    error_type: Option<String>,
    error_string: Option<String>,
    status_string: Option<String>,
    traffic_left: i64,
    traffic_max: i64,
    traffic_refill: i64,
    traffic_unlimited: i64,
    traffic_reset_time: Option<i64>,
    valid_until: Option<i64>,
    tmp_disabled_until: Option<i64>,
    max_simultaneous_downloads: Option<i64>,
    concurrent_use_possible: i64,
    account_balance: Option<f64>,
    balance_currency: Option<String>,
    cookies: Option<String>,
    properties: String,
    info_properties: String,
    created: i64,
    modified: i64,
    last_checked: Option<i64>,
}

fn read_raw(row: &Row<'_>) -> rusqlite::Result<RawAccount> {
    Ok(RawAccount {
        id: row.get(0)?,
        hoster: row.get(1)?,
        username: row.get(2)?,
        password: row.get(3)?,
        account_type: row.get(4)?,
        enabled: row.get(5)?,
        valid: row.get(6)?,
        error_type: row.get(7)?,
        error_string: row.get(8)?,
        status_string: row.get(9)?,
        traffic_left: row.get(10)?,
        traffic_max: row.get(11)?,
        traffic_refill: row.get(12)?,
        traffic_unlimited: row.get(13)?,
        traffic_reset_time: row.get(14)?,
        valid_until: row.get(15)?,
        tmp_disabled_until: row.get(16)?,
        max_simultaneous_downloads: row.get(17)?,
        concurrent_use_possible: row.get(18)?,
        account_balance: row.get(19)?,
        balance_currency: row.get(20)?,
        cookies: row.get(21)?,
        properties: row.get(22)?,
        info_properties: row.get(23)?,
        created: row.get(24)?,
        modified: row.get(25)?,
        last_checked: row.get(26)?,
    })
}

/// Storage string for an account type.
pub(crate) fn account_type_db(kind: AccountType) -> &'static str {
    match kind {
        AccountType::Free => "free",
        AccountType::Premium => "premium",
        AccountType::Lifetime => "lifetime",
        AccountType::Unknown => "unknown",
    }
}

/// Parses an account type from case-insensitive storage/legacy names.
pub(crate) fn parse_account_type(text: &str) -> AccountType {
    match text.trim().to_ascii_uppercase().as_str() {
        "FREE" => AccountType::Free,
        "PREMIUM" => AccountType::Premium,
        "LIFETIME" => AccountType::Lifetime,
        _ => AccountType::Unknown,
    }
}

/// Storage string for an account error.
pub(crate) fn account_error_db(error: AccountError) -> Option<&'static str> {
    match error {
        AccountError::None => None,
        AccountError::Invalid => Some("INVALID"),
        AccountError::Expired => Some("EXPIRED"),
        AccountError::TempDisabled => Some("TEMP_DISABLED"),
        AccountError::PluginError => Some("PLUGIN_ERROR"),
    }
}

/// Parses an account error from case-insensitive storage/legacy names.
pub(crate) fn parse_account_error(text: Option<&str>) -> AccountError {
    match text.unwrap_or("").trim().to_ascii_uppercase().as_str() {
        "INVALID" => AccountError::Invalid,
        "EXPIRED" => AccountError::Expired,
        "TEMP_DISABLED" => AccountError::TempDisabled,
        "PLUGIN_ERROR" => AccountError::PluginError,
        _ => AccountError::None,
    }
}

fn decode(raw: RawAccount, key: &KeyStore) -> Result<AccountRecord, StoreError> {
    let properties = util::map_to_properties(util::decode_map(&raw.properties)?);
    let info_map: Map<String, Value> = util::decode_map(&raw.info_properties)?;
    let supported_hosts = info_map
        .get("supported_hosts")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let info = AccountInfo {
        hoster: raw.hoster.clone(),
        account_type: parse_account_type(&raw.account_type),
        valid: raw.valid != 0,
        error: parse_account_error(raw.error_type.as_deref()),
        error_string: raw.error_string,
        status_string: raw.status_string,
        traffic_left: if raw.traffic_unlimited != 0 {
            None
        } else {
            Some(raw.traffic_left)
        },
        traffic_max: if raw.traffic_max < 0 {
            None
        } else {
            Some(raw.traffic_max)
        },
        traffic_refill: raw.traffic_refill != 0,
        traffic_reset_time: raw.traffic_reset_time,
        valid_until: raw.valid_until,
        tmp_disabled_until: raw.tmp_disabled_until,
        max_simultaneous_downloads: raw
            .max_simultaneous_downloads
            .and_then(|v| u32::try_from(v).ok()),
        concurrent_use_possible: raw.concurrent_use_possible != 0,
        account_balance: raw.account_balance,
        balance_currency: raw.balance_currency,
        supported_hosts,
        last_checked: raw.last_checked,
    };
    let account = Account {
        id: AccountId(raw.id as u64),
        hoster: raw.hoster,
        username: raw.username,
        enabled: raw.enabled != 0,
        info,
        properties,
        created: raw.created,
        modified: raw.modified,
    };
    let password = SecretString::new(util::open_optional(key, &raw.password, PASSWORD_AAD));
    let cookies = raw
        .cookies
        .map(|stored| SecretString::new(util::open_optional(key, &stored, COOKIES_AAD)));
    Ok(AccountRecord {
        account,
        password,
        cookies,
    })
}

/// Upserts an account, sealing password and cookies.
pub(crate) fn upsert(
    conn: &Connection,
    key: &KeyStore,
    record: &AccountRecord,
) -> Result<(), StoreError> {
    let account = &record.account;
    let info = &account.info;
    let sealed_password = util::seal_required(key, record.password.expose_secret(), PASSWORD_AAD)?;
    let sealed_cookies = match &record.cookies {
        Some(cookies) => Some(util::seal_required(
            key,
            cookies.expose_secret(),
            COOKIES_AAD,
        )?),
        None => None,
    };
    let properties = util::encode_map(&util::properties_to_map(&account.properties))?;
    let mut info_map = Map::new();
    if !info.supported_hosts.is_empty() {
        info_map.insert(
            "supported_hosts".to_owned(),
            Value::Array(
                info.supported_hosts
                    .iter()
                    .map(|h| Value::String(h.clone()))
                    .collect(),
            ),
        );
    }
    let info_properties = util::encode_map(&info_map)?;
    conn.execute(
        "INSERT INTO accounts (id, hoster, username, password, account_type, enabled, valid, error_type, \
         error_string, status_string, traffic_left, traffic_max, traffic_refill, traffic_unlimited, \
         traffic_reset_time, valid_until, tmp_disabled_until, max_simultaneous_downloads, \
         concurrent_use_possible, account_balance, balance_currency, cookies, properties, info_properties, \
         created, modified, last_checked) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27) \
         ON CONFLICT(id) DO UPDATE SET hoster=excluded.hoster, username=excluded.username, \
         password=excluded.password, account_type=excluded.account_type, enabled=excluded.enabled, \
         valid=excluded.valid, error_type=excluded.error_type, error_string=excluded.error_string, \
         status_string=excluded.status_string, traffic_left=excluded.traffic_left, \
         traffic_max=excluded.traffic_max, traffic_refill=excluded.traffic_refill, \
         traffic_unlimited=excluded.traffic_unlimited, traffic_reset_time=excluded.traffic_reset_time, \
         valid_until=excluded.valid_until, tmp_disabled_until=excluded.tmp_disabled_until, \
         max_simultaneous_downloads=excluded.max_simultaneous_downloads, \
         concurrent_use_possible=excluded.concurrent_use_possible, account_balance=excluded.account_balance, \
         balance_currency=excluded.balance_currency, cookies=excluded.cookies, \
         properties=excluded.properties, info_properties=excluded.info_properties, \
         created=excluded.created, modified=excluded.modified, last_checked=excluded.last_checked",
        params![
            account.id.0 as i64,
            account.hoster,
            account.username,
            sealed_password,
            account_type_db(info.account_type),
            i64::from(account.enabled),
            i64::from(info.valid),
            account_error_db(info.error),
            info.error_string,
            info.status_string,
            info.traffic_left.unwrap_or(-1),
            info.traffic_max.unwrap_or(-1),
            i64::from(info.traffic_refill),
            i64::from(info.traffic_left.is_none()),
            info.traffic_reset_time,
            info.valid_until,
            info.tmp_disabled_until,
            info.max_simultaneous_downloads.map(i64::from),
            i64::from(info.concurrent_use_possible),
            info.account_balance,
            info.balance_currency,
            sealed_cookies,
            properties,
            info_properties,
            account.created,
            account.modified,
            info.last_checked,
        ],
    )?;
    Ok(())
}

fn query_records(
    conn: &Connection,
    key: &KeyStore,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<AccountRecord>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, read_raw)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode(row?, key)?);
    }
    Ok(out)
}

/// Reads one account by id.
pub(crate) fn get(
    conn: &Connection,
    key: &KeyStore,
    id: AccountId,
) -> Result<Option<AccountRecord>, StoreError> {
    let mut records = query_records(
        conn,
        key,
        &format!("{SELECT_ACCOUNTS} WHERE id = ?1"),
        params![id.0 as i64],
    )?;
    Ok(records.pop())
}

/// Finds an account by `(hoster, username)`.
pub(crate) fn find_by_login(
    conn: &Connection,
    key: &KeyStore,
    hoster: &str,
    username: &str,
) -> Result<Option<AccountRecord>, StoreError> {
    let mut records = query_records(
        conn,
        key,
        &format!("{SELECT_ACCOUNTS} WHERE hoster = ?1 AND username = ?2"),
        params![hoster, username],
    )?;
    Ok(records.pop())
}

/// Lists accounts ordered by hoster and username.
pub(crate) fn list(conn: &Connection, key: &KeyStore) -> Result<Vec<AccountRecord>, StoreError> {
    query_records(
        conn,
        key,
        &format!("{SELECT_ACCOUNTS} ORDER BY hoster ASC, username ASC, id ASC"),
        [],
    )
}

/// Deletes an account row.
pub(crate) fn delete(conn: &Connection, id: AccountId) -> Result<(), StoreError> {
    conn.execute("DELETE FROM accounts WHERE id = ?1", params![id.0 as i64])?;
    Ok(())
}
