//! `MegaNz` hoster login port (`jd/plugins/hoster/MegaNz.java`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;
use std::time::Duration;

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use rd_core::{AccountType, Availability, DownloadLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};
use sha2::Sha512;
use url::Url;

use crate::hosters::common::{body_text, hoster_manifest, send, value_as_i64};
use crate::http_util::plugin_profile;

const HOST: &str = "mega.nz";
const API: &str = "https://g.api.mega.co.nz/cs";

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha512 = Hmac<Sha512>;

static REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static FILE_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https?://(?:www\.)?mega\.(?:nz|co\.nz)/file/([A-Za-z0-9_-]+)")
        .expect("mega file url regex valid")
});

fn features() -> PluginFeatures {
    PluginFeatures::PREMIUM
}

pub fn mega_nz_manifest() -> PluginManifest {
    hoster_manifest(
        "hoster:mega.nz",
        "MegaNz",
        &["mega.nz", "*.mega.nz", "mega.co.nz", "*.mega.co.nz"],
        &[r"^https?://(?:www\.)?mega\.(?:nz|co\.nz)/file/([A-Za-z0-9_-]+)"],
        features(),
    )
}

pub struct MegaNzHostPlugin {
    id: PluginId,
}

impl MegaNzHostPlugin {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(HOST),
        }
    }
}

impl Default for MegaNzHostPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn mega_b64decode(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|&ch| ch != ',').collect();
    let translated = cleaned.replace('-', "+").replace('_', "/");
    let mut padded = translated.trim_end_matches('=').to_string();
    let pad = (4 - padded.len() % 4) % 4;
    for _ in 0..pad {
        padded.push('=');
    }
    BASE64_STANDARD.decode(padded).ok()
}

fn aes_encrypt_blocks(key: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let zero_iv = [0u8; 16];
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        let mut buf = block.to_vec();
        let len = buf.len();
        let plain = Aes128CbcEnc::new_from_slices(key, &zero_iv)
            .ok()?
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .ok()?;
        out.extend_from_slice(plain);
    }
    Some(out)
}

fn aes_decrypt_blocks(key: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let zero_iv = [0u8; 16];
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        let mut buf = block.to_vec();
        let plain = Aes128CbcDec::new_from_slices(key, &zero_iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .ok()?;
        out.extend_from_slice(plain);
    }
    Some(out)
}

fn password_bytes(password: &str) -> Vec<u8> {
    password
        .chars()
        .map(|ch| if (ch as u32) <= 0xFF { ch as u8 } else { b'?' })
        .collect()
}

fn bytes_to_u32_be(bytes: &[u8]) -> Vec<u32> {
    let mut padded = bytes.to_vec();
    while padded.len() % 4 != 0 {
        padded.push(0);
    }
    padded
        .chunks(4)
        .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect()
}

fn u32_to_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for word in words {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

fn prepare_key(password: &str) -> [u8; 16] {
    let salt: [u8; 16] = [
        0x93, 0xC4, 0x67, 0xE3, 0x7D, 0xB0, 0xC7, 0xA4, 0xD1, 0xBE, 0x3F, 0x81, 0x01, 0x52, 0xCB,
        0x56,
    ];
    let password_longs = bytes_to_u32_be(&password_bytes(password));
    let mut result = salt;
    for _ in 0..0x10000 {
        for chunk in password_longs.chunks(4) {
            let mut words = [0u32; 4];
            words[..chunk.len()].copy_from_slice(chunk);
            let key_vec = u32_to_bytes(&words);
            let key: [u8; 16] = key_vec.try_into().expect("key is 16 bytes");
            result = aes_encrypt_blocks(&key, &result)
                .expect("AES block encrypt succeeds")
                .try_into()
                .expect("result is 16 bytes");
        }
    }
    result
}

fn calculate_login_hash(email: &str, key: &[u8; 16]) -> String {
    let email_longs = bytes_to_u32_be(email.as_bytes());
    let mut hash_bytes = [0u8; 16];
    for (index, word) in email_longs.iter().enumerate() {
        let offset = (index % 4) * 4;
        let current = u32::from_be_bytes([
            hash_bytes[offset],
            hash_bytes[offset + 1],
            hash_bytes[offset + 2],
            hash_bytes[offset + 3],
        ]);
        hash_bytes[offset..offset + 4].copy_from_slice(&(current ^ *word).to_be_bytes());
    }
    for _ in 0..0x4000 {
        hash_bytes = aes_encrypt_blocks(key, &hash_bytes)
            .expect("AES block encrypt succeeds")
            .try_into()
            .expect("hash is 16 bytes");
    }
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&hash_bytes[0..4]);
    out.extend_from_slice(&hash_bytes[8..12]);
    BASE64_STANDARD.encode(out)
}

fn pbkdf2_sha512_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac = HmacSha512::new_from_slice(password).expect("hmac accepts any key");
    mac.update(salt);
    mac.update(&[0, 0, 0, 1]);
    let mut u: [u8; 64] = mac.finalize().into_bytes().into();
    let mut t = u;
    for _ in 1..iterations {
        let mut mac = HmacSha512::new_from_slice(password).expect("hmac accepts any key");
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for index in 0..64 {
            t[index] ^= u[index];
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&t[..32]);
    out
}

fn parse_mpis(bytes: &[u8]) -> Option<Vec<BigUint>> {
    let mut index = 0usize;
    let mut out = Vec::with_capacity(4);
    for _ in 0..4 {
        if index + 2 > bytes.len() {
            return None;
        }
        let bits = ((bytes[index] as usize) << 8) | bytes[index + 1] as usize;
        let length = bits.div_ceil(8);
        index += 2;
        if index + length > bytes.len() {
            return None;
        }
        out.push(BigUint::from_bytes_be(&bytes[index..index + length]));
        index += length;
    }
    Some(out)
}

fn derive_sid(password_key: &[u8; 16], response: &Map<String, Value>) -> Option<String> {
    let k = response.get("k").and_then(Value::as_str)?;
    let privk = response.get("privk").and_then(Value::as_str)?;
    let csid = response.get("csid").and_then(Value::as_str)?;
    let k_enc = mega_b64decode(k)?;
    let master_key_vec = aes_decrypt_blocks(password_key, &k_enc)?;
    let master_key: [u8; 16] = master_key_vec.try_into().ok()?;
    let privk_enc = mega_b64decode(privk)?;
    let privk_plain = aes_decrypt_blocks(&master_key, &privk_enc)?;
    let mpis = parse_mpis(&privk_plain)?;
    if mpis.len() != 4 {
        return None;
    }
    let modulus = &mpis[0] * &mpis[1];
    let d = &mpis[2];
    let csid_bytes = mega_b64decode(csid)?;
    if csid_bytes.len() <= 2 {
        return None;
    }
    let c = BigUint::from_bytes_be(&csid_bytes[2..]);
    let decrypted = c.modpow(d, &modulus).to_bytes_be();
    let mut sid_bytes = decrypted;
    if sid_bytes.first() == Some(&0) {
        sid_bytes.remove(0);
    }
    if sid_bytes.len() < 43 {
        return None;
    }
    sid_bytes.truncate(43);
    Some(URL_SAFE_NO_PAD.encode(sid_bytes))
}

enum MegaResp {
    Map(Map<String, Value>),
    Code(i64),
}

async fn api_request(
    cx: &PluginContext,
    url_sid: Option<&str>,
    mut params: Map<String, Value>,
) -> Result<MegaResp, PluginError> {
    let mut url = Url::parse(API).map_err(|_| PluginError::defect("mega: invalid api url"))?;
    let id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("id", &id.to_string());
        if let Some(sid) = url_sid {
            query.append_pair("sid", sid);
        }
    }
    let action = params
        .get("a")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !params.contains_key("a") {
        return Err(PluginError::defect("mega: missing api action"));
    }
    let body = serde_json::to_string(&vec![Value::Object(std::mem::take(&mut params))])
        .map_err(|_| PluginError::defect("mega: invalid request json"))?;
    let spec = RequestSpec::post(url)
        .header("APPID", "JDownloader")
        .header("Content-Type", "text/plain;charset=UTF-8")
        .body(body);
    let mut profile = plugin_profile();
    let response = send(cx, &mut profile, spec).await?;
    let status = response.status;
    let text = body_text(cx, response).await?;
    if status == 402 {
        return Err(PluginError::account_invalid(
            "Mega error 402 API denied login; logout and login via browser once",
        ));
    }
    let trimmed = text.trim();
    if let Ok(code) = trimmed.parse::<i64>() {
        return Ok(MegaResp::Code(code));
    }
    let value: Value =
        serde_json::from_str(trimmed).map_err(|_| PluginError::defect("mega: invalid api json"))?;
    match value {
        Value::Array(mut array) if array.len() == 1 => match array.remove(0) {
            Value::Object(map) => Ok(MegaResp::Map(map)),
            Value::Number(number) => number
                .as_i64()
                .map(MegaResp::Code)
                .ok_or_else(|| PluginError::defect("mega: invalid api error code")),
            _ => Err(PluginError::defect("mega: unexpected api element")),
        },
        Value::Object(map) => Ok(MegaResp::Map(map)),
        _ => {
            let _ = action;
            Err(PluginError::defect("mega: unexpected api response"))
        }
    }
}

fn map_code(code: i64, action: &str) -> PluginError {
    match (code, action) {
        (-26, "us") => PluginError::account_required("Mega 2FA required"),
        (-16, "us") | (-16, "uq") => PluginError::account_invalid("Mega user blocked"),
        (-9, "us") => PluginError::account_invalid("Mega user not found"),
        (-15, _) => PluginError::account_invalid("Mega session invalid or expired"),
        (-3, _) | (-4, _) => PluginError::temp_unavailable("Mega temporarily unavailable")
            .with_wait(Duration::from_secs(300)),
        _ => PluginError::account_invalid(format!("Mega API error {code}")),
    }
}

async fn login_mega(
    login: &AccountLogin,
    cx: &PluginContext,
) -> Result<(String, BTreeMap<String, Value>), PluginError> {
    let mut properties = BTreeMap::new();
    let email = login.account.username.trim().to_ascii_lowercase();
    if let Some(cached_sid) = login
        .account
        .properties
        .get("sid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        let mut params = Map::new();
        params.insert("a".to_string(), Value::String("us".to_string()));
        match api_request(cx, Some(cached_sid), params).await {
            Ok(MegaResp::Map(map)) if map.contains_key("privk") => {
                properties.insert("sid".to_string(), Value::String(cached_sid.to_string()));
                return Ok((cached_sid.to_string(), properties));
            }
            Ok(_) => {}
            Err(err) if err.kind == PluginErrorKind::Stopped => return Err(err),
            Err(_) => {}
        }
    }
    let mut params = Map::new();
    params.insert("a".to_string(), Value::String("us0".to_string()));
    params.insert("user".to_string(), Value::String(email.clone()));
    let prelogin = match api_request(cx, None, params).await? {
        MegaResp::Map(map) => map,
        MegaResp::Code(code) => return Err(map_code(code, "us0")),
    };
    let version = prelogin.get("v").and_then(value_as_i64).unwrap_or(0);
    let (password_key, uh) = match version {
        1 => {
            let key = prepare_key(login.password.expose_secret());
            let uh = calculate_login_hash(&email, &key);
            (key, uh)
        }
        2 => {
            let salt_raw = prelogin
                .get("s")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| PluginError::defect("mega: missing login salt"))?;
            let salt = mega_b64decode(salt_raw)
                .ok_or_else(|| PluginError::defect("mega: invalid login salt"))?;
            let data = pbkdf2_sha512_32(login.password.expose_secret().as_bytes(), &salt, 100_000);
            let mut key = [0u8; 16];
            key.copy_from_slice(&data[..16]);
            let uh = BASE64_STANDARD.encode(&data[16..32]);
            (key, uh)
        }
        _ => return Err(PluginError::defect("mega: unsupported login version")),
    };
    let mut params = Map::new();
    params.insert("a".to_string(), Value::String("us".to_string()));
    params.insert("user".to_string(), Value::String(email));
    params.insert("uh".to_string(), Value::String(uh));
    let response = match api_request(cx, None, params).await? {
        MegaResp::Map(map) => map,
        MegaResp::Code(code) => return Err(map_code(code, "us")),
    };
    if !(response.contains_key("k")
        && response.contains_key("privk")
        && response.contains_key("csid"))
    {
        return Err(PluginError::account_invalid(
            "Mega login response missing key material",
        ));
    }
    let sid = derive_sid(&password_key, &response)
        .ok_or_else(|| PluginError::defect("mega: failed to derive session id"))?;
    properties.insert("sid".to_string(), Value::String(sid.clone()));
    Ok((sid, properties))
}

fn status_for_type(utype: i64, cycle: Option<&str>) -> (String, bool) {
    let (name, pro) = match utype {
        -1 => ("Unknown Account type", false),
        0 => ("Free Account", false),
        1 => ("Pro I Account", true),
        2 => ("Pro II Account", true),
        3 => ("Pro III Account", true),
        4 => ("Lite Account", true),
        11 => ("Starter Account", true),
        12 => ("Basic Account", true),
        13 => ("Essential Account", true),
        100 => ("Business Account", true),
        101 => ("Pro Flexi Account", true),
        other => return (format!("Unknown Account type: {other}"), false),
    };
    let status = match cycle {
        Some(cycle) => format!("{name} (Subscription cycle: {cycle})"),
        None => name.to_string(),
    };
    (status, pro)
}

fn quota_info(quota: &Map<String, Value>) -> Result<rd_core::AccountInfo, PluginError> {
    let utype = quota
        .get("utype")
        .and_then(value_as_i64)
        .ok_or_else(|| PluginError::defect("mega: missing utype"))?;
    if quota.get("srvratio").and_then(value_as_i64) == Some(100) {
        return Err(PluginError::account_invalid(
            "Mega account is set to use 100% of available traffic for others",
        ));
    }
    let cycle = quota
        .get("scycle")
        .and_then(Value::as_str)
        .map(str::to_string);
    let (mut status, mut is_pro) = status_for_type(utype, cycle.as_deref());
    let valid_until = if is_pro {
        quota
            .get("suntil")
            .and_then(value_as_i64)
            .map(|secs| secs * 1000)
    } else {
        None
    };
    let mut traffic_left = None;
    let mut traffic_max = None;
    if let Some(max) = quota.get("mxfer").and_then(value_as_i64) {
        let own_used = quota.get("caxfer").and_then(value_as_i64).unwrap_or(0)
            + quota.get("tuo").and_then(value_as_i64).unwrap_or(0);
        let served_used = quota.get("csxfer").and_then(value_as_i64).unwrap_or(0)
            + quota.get("tua").and_then(value_as_i64).unwrap_or(0);
        let left = max.saturating_sub(own_used.saturating_add(served_used));
        traffic_max = Some(max);
        traffic_left = Some(left);
        if left > 0 && !is_pro {
            status.push_str("(but still premium?)");
            is_pro = true;
        }
    }
    Ok(rd_core::AccountInfo {
        hoster: HOST.to_string(),
        account_type: if is_pro {
            AccountType::Premium
        } else {
            AccountType::Free
        },
        valid: true,
        traffic_left,
        traffic_max,
        valid_until,
        status_string: Some(status),
        ..Default::default()
    })
}

#[async_trait]
impl HostPlugin for MegaNzHostPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        features()
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(fid) = FILE_URL_RE
            .captures(&link.url)
            .map(|caps| caps[1].to_string())
        else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let mut params = Map::new();
        params.insert("a".to_string(), Value::String("g".to_string()));
        params.insert("g".to_string(), Value::from(1));
        params.insert("p".to_string(), Value::String(fid));
        match api_request(cx, None, params).await? {
            MegaResp::Map(_) => {
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            MegaResp::Code(-16) | MegaResp::Code(-9) => {
                link.availability = Availability::Offline;
                Ok(Availability::Offline)
            }
            MegaResp::Code(_) => {
                link.availability = Availability::Uncheckable;
                Ok(Availability::Uncheckable)
            }
        }
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        let (sid, properties) = login_mega(&login, cx).await?;
        let mut params = Map::new();
        params.insert("a".to_string(), Value::String("uq".to_string()));
        params.insert("xfer".to_string(), Value::from(1));
        params.insert("pro".to_string(), Value::from(1));
        let quota = match api_request(cx, Some(&sid), params).await? {
            MegaResp::Map(map) => map,
            MegaResp::Code(code) => return Err(map_code(code, "uq")),
        };
        if quota.is_empty() {
            return Err(PluginError::defect("mega: empty quota response"));
        }
        Ok(AccountLoginResult {
            info: quota_info(&quota)?,
            cookies: None,
            properties,
        })
    }

    async fn handle_free(
        &self,
        _link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::account_required(
            "Mega download resolution needs file-key decryption not ported in this login slice",
        ))
    }

    async fn handle_premium(
        &self,
        _link: &mut DownloadLink,
        account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if account
            .properties
            .get("sid")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(PluginError::account_required(
                "Mega account has no stored sid",
            ));
        }
        Err(PluginError::account_required(
            "Mega download resolution needs file-key decryption not ported in this login slice",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::AccountId;
    use rd_http::CookieJar;
    use rd_plugin_api::testkit::{FixtureResponse, MockPluginContext};
    use rd_plugin_api::{PluginEnvironment, SecretString};

    fn plugin() -> MegaNzHostPlugin {
        MegaNzHostPlugin::new()
    }

    fn login(pass: &str, properties: BTreeMap<String, Value>) -> AccountLogin {
        let mut handle =
            AccountHandle::new(AccountId(1), HOST, "User@Example.com", AccountType::Unknown);
        handle.properties = properties;
        AccountLogin {
            account: handle,
            password: SecretString::new(pass.to_string()),
            cookies: CookieJar::new(),
        }
    }

    fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
        let bits = (bytes.len() * 8) as u16;
        let mut out = bits.to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn build_login_fixture(password_key: &[u8; 16]) -> (Vec<u8>, Map<String, Value>) {
        let master_key = *b"0123456789abcdef";
        let k_enc = aes_encrypt_blocks(password_key, &master_key).expect("encrypt k");
        let p = BigUint::from_bytes_be(&[0x01; 32]);
        let q = BigUint::from_bytes_be(&[0x03; 32]);
        let d = BigUint::from(1u32);
        let u = BigUint::from(0u32);
        let mut privk_plain = Vec::new();
        for mpi in [&p, &q, &d, &u] {
            privk_plain.extend_from_slice(&encode_mpi(&mpi.to_bytes_be()));
        }
        while privk_plain.len() % 16 != 0 {
            privk_plain.push(0);
        }
        let privk_enc = aes_encrypt_blocks(&master_key, &privk_plain).expect("encrypt privk");
        let sid_payload: Vec<u8> = std::iter::once(0x01u8)
            .chain((0u8..42).map(|i| i.wrapping_add(7)))
            .collect();
        let mut csid_bytes = vec![0x00, 0x02];
        csid_bytes.extend_from_slice(&sid_payload);
        let expected_sid = URL_SAFE_NO_PAD.encode(&sid_payload);
        let mut response = Map::new();
        response.insert(
            "k".to_string(),
            Value::String(BASE64_STANDARD.encode(k_enc)),
        );
        response.insert(
            "privk".to_string(),
            Value::String(BASE64_STANDARD.encode(privk_enc)),
        );
        response.insert(
            "csid".to_string(),
            Value::String(BASE64_STANDARD.encode(&csid_bytes)),
        );
        (expected_sid.into_bytes(), response)
    }

    #[tokio::test]
    async fn v1_login_derives_sid_and_parses_quota() {
        let password = "pw";
        let key = prepare_key(password);
        let email = "user@example.com";
        let expected_uh = calculate_login_hash(email, &key);
        let (expected_sid, login_response) = build_login_fixture(&key);
        let expected_sid = String::from_utf8(expected_sid).unwrap();
        let us0 = serde_json::json!([{"v": 1}]);
        let us = Value::Array(vec![Value::Object(login_response)]);
        let uq = serde_json::json!([{
            "utype": 1,
            "suntil": 1_800_000_000u64,
            "mxfer": 1000,
            "caxfer": 100,
            "tuo": 10,
            "csxfer": 20,
            "tua": 5,
            "srvratio": 0
        }]);

        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Post,
            "https://g.api.mega.co.nz/cs*",
            FixtureResponse::ok().text(&us0.to_string()),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://g.api.mega.co.nz/cs*",
            FixtureResponse::ok().text(&us.to_string()),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://g.api.mega.co.nz/cs*",
            FixtureResponse::ok().text(&uq.to_string()),
        );
        let result = plugin()
            .fetch_account_info(login(password, BTreeMap::new()), &mock.context())
            .await
            .expect("mega login");
        assert_eq!(result.info.account_type, AccountType::Premium);
        assert_eq!(result.info.traffic_left, Some(865));
        assert_eq!(result.info.traffic_max, Some(1000));
        assert_eq!(result.info.valid_until, Some(1_800_000_000_000));
        assert_eq!(result.info.status_string.as_deref(), Some("Pro I Account"));
        assert_eq!(
            result.properties.get("sid"),
            Some(&Value::String(expected_sid.clone()))
        );
        let recorded = mock.mock_http().recorded();
        assert_eq!(recorded.len(), 3);
        let first = String::from_utf8_lossy(recorded[0].body.as_deref().unwrap_or_default());
        assert!(first.contains("us0"));
        assert!(first.contains(email));
        let second = String::from_utf8_lossy(recorded[1].body.as_deref().unwrap_or_default());
        assert!(second.contains(&expected_uh));
        let third = String::from_utf8_lossy(recorded[2].body.as_deref().unwrap_or_default());
        assert!(third.contains("uq"));
        assert!(recorded[2]
            .url
            .query()
            .unwrap_or_default()
            .contains(&format!("sid={expected_sid}")));
        mock.mock_http().assert_all_consumed();
    }

    #[tokio::test]
    async fn blocked_account_code_maps_to_account_invalid() {
        let mock =
            MockPluginContext::new(plugin().id().clone()).env(PluginEnvironment::AccountCheck);
        mock.expect(
            rd_http::Method::Post,
            "https://g.api.mega.co.nz/cs*",
            FixtureResponse::ok().text(r#"[{"privk":"cached"}]"#),
        );
        mock.expect(
            rd_http::Method::Post,
            "https://g.api.mega.co.nz/cs*",
            FixtureResponse::ok().text("[-16]"),
        );
        let mut props = BTreeMap::new();
        props.insert("sid".to_string(), Value::String("cached-sid".to_string()));
        let err = plugin()
            .fetch_account_info(login("pw", props), &mock.context())
            .await
            .expect_err("blocked account");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        mock.mock_http().assert_all_consumed();
    }
}
