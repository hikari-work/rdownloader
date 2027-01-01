//! `MegaNzFolder` and `MegaEncDecrypter` ports
//! (`jd/plugins/decrypter/MegaNzFolder.java`, `MegaEncDecrypter.java`).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rd_core::{Availability, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::{Map, Value};

use super::{
    body_text, check_cancel, decrypter_error, decrypter_manifest, fetch, next_link,
    password_candidates, value_as_i64, value_as_string,
};
use crate::html;
use crate::http_util::plugin_profile;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

const MEGAENC_LEGACY_PATTERN: &str = r"mega://f?enc\d*\?[a-zA-Z0-9-_]+";
const MEGANZ_FOLDER_PATTERN: &str = r"(https?://(?:www\.)?(?:mega\.nz|mega\.co\.nz)/|chrome://mega/content/secure\.html|mega:/*)((?:#|%23)F!([a-zA-Z0-9]+)(!([a-zA-Z0-9_-]+))?(!([a-zA-Z0-9]+))?|folder/([a-zA-Z0-9]+)((?:#|%23)([a-zA-Z0-9_-]+))?(/(file|folder)/([a-zA-Z0-9]+))?)";

const MEGAENC_KEY: &str = "6B316F36416C2D316B7A3F217A30357958585858585858585858585858585858";
const MEGAENC_KEY2: &str = "ED1F4C200B35139806B260563B3D3876F011B4750F3A1A4A5EFD0BBE67554B44";
const MEGAENC_IV: &str = "79F10A01844A0B27FF5B2D4E0ED3163E";

/// Manifest for `MegaEncDecrypter`.
pub fn mega_enc_manifest() -> PluginManifest {
    decrypter_manifest("decrypter:MegaEncDecrypter", &[MEGAENC_LEGACY_PATTERN])
}

/// Manifest for `MegaNzFolder`.
pub fn mega_nz_folder_manifest() -> PluginManifest {
    decrypter_manifest("decrypter:MegaNzFolder", &[MEGANZ_FOLDER_PATTERN])
}

fn hex_key(raw: &str) -> Vec<u8> {
    hex::decode(raw).expect("legacy mega key hex is valid")
}

fn base64url_decode_padded(raw: &str) -> Option<Vec<u8>> {
    let translated = raw.replace('_', "/").replace('-', "+");
    let mut padded = translated.trim_end_matches('=').to_string();
    let pad = (4 - padded.len() % 4) % 4;
    for _ in 0..pad {
        padded.push('=');
    }
    BASE64_STANDARD.decode(padded).ok()
}

/// Decode MEGA base64 (URL-safe or standard, padding optional, commas stripped).
fn mega_b64decode(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|&ch| ch != ',').collect();
    base64url_decode_padded(&cleaned)
}

fn decode_mega_enc(parameter: &str) -> Result<String, PluginError> {
    let key_hex = if is_enc2_url(parameter) {
        MEGAENC_KEY2
    } else {
        MEGAENC_KEY
    };
    static ENC_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"enc\d*\?(.+)").expect("mega enc regex is valid"));
    let Some(caps) = ENC_RE.captures(parameter) else {
        return Err(decrypter_error(
            DecrypterRetryReason::PluginDefect,
            "missing encrypted payload",
        ));
    };
    let encoded = caps[1].replace('_', "/").replace('-', "+");
    let mut padded = encoded;
    if padded.len() % 4 != 0 {
        let pad = 4 - padded.len() % 4;
        for _ in 0..pad {
            padded.push('=');
        }
    }
    let cipher = BASE64_STANDARD.decode(padded).map_err(|_| {
        decrypter_error(DecrypterRetryReason::PluginDefect, "invalid base64 payload")
    })?;
    let key = hex_key(key_hex);
    let iv = hex_key(MEGAENC_IV);
    let mut buf = cipher;
    let plain = Aes256CbcDec::new_from_slices(&key, &iv)
        .map_err(|_| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid aes key material",
            )
        })?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| decrypter_error(DecrypterRetryReason::PluginDefect, "invalid aes padding"))?;
    Ok(String::from_utf8_lossy(plain).into_owned())
}

fn is_enc2_url(parameter: &str) -> bool {
    let Some(rest) = parameter.strip_prefix("mega://") else {
        return false;
    };
    let rest = rest.strip_prefix('f').unwrap_or(rest);
    rest.starts_with("enc2?") && rest.len() > "enc2?".len()
}

/// Decrypts `mega://[f]enc[N]?<payload>` links into MEGA folder/file URLs.
pub struct MegaEncDecrypter {
    id: PluginId,
}

impl Default for MegaEncDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl MegaEncDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("MegaEncDecrypter"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for MegaEncDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let parameter = input.url.trim();
        let is_folder = parameter.contains("/fenc");
        let decrypted = decode_mega_enc(parameter)?;
        let target = if is_folder {
            format!("https://mega.co.nz/#F{decrypted}")
        } else {
            format!("https://mega.co.nz/#{decrypted}")
        };
        check_cancel(cx)?;
        let mut next_id = 1;
        let mut link = next_link(cx, &mut next_id, target, PluginId::hoster("mega.co.nz"));
        link.url_origin = Some(input.url.clone());
        cx.distribute(vec![link]);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// MegaNzFolder crypto
// ---------------------------------------------------------------------------

fn decrypt_aes128_cbc_nopadding(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut buf = data.to_vec();
    let plain = Aes128CbcDec::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .ok()?;
    Some(plain.to_vec())
}

/// Decrypt one 32-byte MEGA node key: each 16-byte block uses AES-128-CBC with a zero IV.
fn decrypt_node_key(encrypted_node_key: &str, master_key: &str) -> Option<Vec<u8>> {
    let master = mega_b64decode(master_key)?;
    if master.len() != 16 {
        return None;
    }
    let encrypted = mega_b64decode(encrypted_node_key)?;
    if encrypted.is_empty() || encrypted.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(encrypted.len());
    for block in encrypted.chunks(16) {
        let plain = decrypt_aes128_cbc_nopadding(&master, &[0u8; 16], block)?;
        out.extend_from_slice(&plain);
    }
    Some(out)
}

/// Decrypt a MEGA node attribute payload and return the JSON body after `MEGA`.
fn decrypt_mega_attr(input: &str, key_string: &str) -> Option<String> {
    static MEGA_JSON_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"MEGA(\{.+\})").expect("mega json regex is valid"));
    let decoded_key = mega_b64decode(key_string)?;
    let key = if decoded_key.len() == 16 {
        decoded_key
    } else if decoded_key.len() >= 32 {
        let mut derived = [0u8; 16];
        for index in 0..16 {
            derived[index] = decoded_key[index] ^ decoded_key[index + 16];
        }
        derived.to_vec()
    } else {
        return None;
    };
    let mut un_padded = mega_b64decode(input)?;
    if un_padded.is_empty() {
        return None;
    }
    let remainder = un_padded.len() % 16;
    if remainder != 0 {
        un_padded.resize(un_padded.len() + (16 - remainder), 0);
    }
    let plain = decrypt_aes128_cbc_nopadding(&key, &[0u8; 16], &un_padded)?;
    let text = String::from_utf8_lossy(&plain);
    MEGA_JSON_RE.captures(&text).map(|caps| caps[1].to_string())
}

// ---------------------------------------------------------------------------
// MegaNzFolder URL parsing
// ---------------------------------------------------------------------------

static FOLDER_NEW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)folder/([a-zA-Z0-9]+)((?:#|%23)([a-zA-Z0-9_-]+))?(/(file|folder)/([a-zA-Z0-9]+))?",
    )
    .expect("mega folder new url regex is valid")
});
static FOLDER_OLD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:#|%23)F!([a-zA-Z0-9]+)(!([a-zA-Z0-9_-]+))?(!([a-zA-Z0-9]+))?")
        .expect("mega folder old url regex is valid")
});
static NODE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z0-9]{8}").expect("mega node id regex is valid"));
static FOLDER_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-zA-Z0-9+/_-]{22})").expect("mega folder key regex is valid"));
static NODE_KEY_FIELD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":([^:]+)(?:$|/)").expect("mega node key field regex is valid"));

#[derive(Debug, Clone)]
struct MegaFolderTarget {
    folder_id: String,
    master_key: Option<String>,
    preferred_node_id: Option<String>,
    preferred_node_type: Option<String>,
}

fn parse_folder_target(raw_url: &str) -> Result<MegaFolderTarget, PluginError> {
    let decoded = html::percent_decode(raw_url.trim());
    let new_caps = FOLDER_NEW_RE.captures(&decoded);
    let old_caps = FOLDER_OLD_RE.captures(&decoded);
    let folder_id = new_caps
        .as_ref()
        .and_then(|caps| caps.get(1))
        .or_else(|| old_caps.as_ref().and_then(|caps| caps.get(1)))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| {
            decrypter_error(DecrypterRetryReason::PluginDefect, "missing mega folder id")
        })?;
    if !NODE_ID_RE.is_match(&folder_id) {
        return Err(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "Invalid folderID",
        ));
    }
    let raw_key = new_caps
        .as_ref()
        .and_then(|caps| caps.get(3))
        .or_else(|| old_caps.as_ref().and_then(|caps| caps.get(3)))
        .map(|m| m.as_str().to_string());
    let master_key = raw_key.map(|key| {
        if key.len() > 22 {
            key[..22].to_string()
        } else {
            key
        }
    });
    let raw_preferred = new_caps
        .as_ref()
        .and_then(|caps| caps.get(6))
        .or_else(|| old_caps.as_ref().and_then(|caps| caps.get(5)))
        .map(|m| m.as_str().to_string());
    let preferred_node_id = raw_preferred.filter(|id| NODE_ID_RE.is_match(id));
    let preferred_node_type = preferred_node_id.as_ref().and_then(|_| {
        new_caps
            .as_ref()
            .and_then(|caps| caps.get(5))
            .map(|m| m.as_str().to_string())
    });
    Ok(MegaFolderTarget {
        folder_id,
        master_key,
        preferred_node_id,
        preferred_node_type,
    })
}

fn is_valid_folder_key(key: &str) -> bool {
    FOLDER_KEY_RE.is_match(key)
}

fn to_url_safe_key(key: &str) -> String {
    key.trim()
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "")
}

// ---------------------------------------------------------------------------
// MegaNzFolder API
// ---------------------------------------------------------------------------

static CS_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_cs() -> u64 {
    CS_COUNTER.fetch_add(1, Ordering::Relaxed) + 1
}

#[derive(Debug, Clone)]
struct NodeUpdate {
    node_id: String,
    action: String,
    is_dir_move: bool,
    file_attrs: Option<Value>,
}

#[derive(Debug, Clone)]
struct RawNodesPage {
    nodes: Vec<Map<String, Value>>,
    updates: Vec<NodeUpdate>,
}

fn node_list_from_page(page: &Value) -> Option<Vec<Map<String, Value>>> {
    if let Some(files) = page.get("f").and_then(Value::as_array) {
        return Some(files.iter().filter_map(Value::as_object).cloned().collect());
    }
    let events = page.get("a")?.as_array()?;
    let tree = events.first()?.get("t")?.get("f")?.as_array()?;
    Some(tree.iter().filter_map(Value::as_object).cloned().collect())
}

async fn post_mega_json(
    cx: &CrawlContext,
    profile: &mut rd_http::BrowserProfile,
    url: String,
    body: String,
) -> Result<Value, PluginError> {
    let spec = RequestSpec::post(url::Url::parse(&url).map_err(|_| {
        decrypter_error(DecrypterRetryReason::PluginDefect, "invalid mega api url")
    })?)
    .header("APPID", "JDownloader")
    .header("Content-Type", "application/json")
    .body(body);
    let response = fetch(cx, profile, spec).await?;
    match response.status {
        500..=599 => Err(decrypter_error(
            DecrypterRetryReason::Host,
            format!("mega api status {}", response.status),
        )),
        404 | 410 => Err(decrypter_error(
            DecrypterRetryReason::FileNotFound,
            "mega folder not found",
        )),
        200..=299 => {
            let text = body_text(cx, response).await?;
            serde_json::from_str(&text).map_err(|_| {
                decrypter_error(DecrypterRetryReason::PluginDefect, "invalid mega api json")
            })
        }
        status => Err(decrypter_error(
            DecrypterRetryReason::Host,
            format!("mega api status {status}"),
        )),
    }
}

async fn fetch_folder_nodes(
    cx: &CrawlContext,
    folder_id: &str,
) -> Result<RawNodesPage, PluginError> {
    let mut profile = plugin_profile();
    let mut nodes: Vec<Map<String, Value>> = Vec::new();
    let mut updates: Vec<NodeUpdate> = Vec::new();
    let mut sn: Option<String> = None;
    let mut pages = 0usize;
    loop {
        check_cancel(cx)?;
        pages += 1;
        if pages > 500 {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "mega folder pagination limit reached",
            ));
        }
        let id = next_cs();
        let (url, body) = match &sn {
            None => (
                format!("https://g.api.mega.co.nz/cs?id={id}&n={folder_id}"),
                r#"[{"a":"f","c":"1","r":"1","ca":1}]"#.to_string(),
            ),
            Some(sn) => (
                format!("https://g.api.mega.co.nz/sc?id={id}&n={folder_id}&sn={sn}"),
                String::new(),
            ),
        };
        let response = post_mega_json(cx, &mut profile, url, body).await?;
        let response = match response {
            Value::Array(mut items)
                if items.len() == 1
                    && items
                        .first()
                        .is_some_and(|item| item.is_number() || item.is_string()) =>
            {
                items.remove(0)
            }
            other => other,
        };
        match response {
            Value::Number(number) => {
                let code = number.as_i64().unwrap_or(0);
                if code == -3 {
                    return Err(decrypter_error(
                        DecrypterRetryReason::Host,
                        "mega api temporarily congested",
                    ));
                }
                // Legacy treats -9 and all other error codes as offline.
                let _ = code;
                return Err(decrypter_error(
                    DecrypterRetryReason::FileNotFound,
                    "mega folder not found",
                ));
            }
            Value::Array(items) if sn.is_none() => {
                let Some(first) = items.first() else {
                    break;
                };
                let Some(page_nodes) = node_list_from_page(first) else {
                    break;
                };
                let before = nodes.len();
                nodes.extend(page_nodes);
                if nodes.len() == before {
                    break;
                }
                let next_sn = first.get("sn").and_then(value_as_string);
                match next_sn {
                    None => break,
                    Some(next) if next.is_empty() => break,
                    Some(next) if sn.as_deref() == Some(next.as_str()) => break,
                    Some(next) => sn = Some(next),
                }
            }
            Value::Object(map) if sn.is_some() => {
                let before = nodes.len();
                if let Some(events) = map.get("a").and_then(Value::as_array) {
                    for event in events {
                        let Some(event) = event.as_object() else {
                            continue;
                        };
                        let action = event.get("a").and_then(value_as_string).unwrap_or_default();
                        match action.as_str() {
                            "t" => {
                                if let Some(files) = event
                                    .get("t")
                                    .and_then(|tree| tree.get("f"))
                                    .and_then(Value::as_array)
                                {
                                    nodes
                                        .extend(files.iter().filter_map(Value::as_object).cloned());
                                }
                            }
                            "fa" | "d" | "u" => {
                                let node_id =
                                    event.get("n").and_then(value_as_string).unwrap_or_default();
                                if node_id.is_empty() {
                                    continue;
                                }
                                let is_dir_move = event
                                    .get("a")
                                    .and_then(value_as_string)
                                    .is_some_and(|a| a == "d")
                                    && event.get("m").and_then(value_as_string).as_deref()
                                        == Some("1");
                                updates.push(NodeUpdate {
                                    node_id,
                                    action: action.clone(),
                                    is_dir_move,
                                    file_attrs: event.get("fa").cloned(),
                                });
                            }
                            _ => {}
                        }
                    }
                } else {
                    break;
                }
                if nodes.len() == before {
                    break;
                }
                let next_sn = map.get("sn").and_then(value_as_string);
                match next_sn {
                    None => break,
                    Some(next) if next.is_empty() => break,
                    Some(next) if sn.as_deref() == Some(next.as_str()) => break,
                    Some(next) => sn = Some(next),
                }
            }
            _ => {
                return Err(decrypter_error(
                    DecrypterRetryReason::PluginDefect,
                    "unexpected mega api response",
                ));
            }
        }
    }
    Ok(RawNodesPage { nodes, updates })
}

fn extract_node_keys(node: &Map<String, Value>) -> Option<Vec<String>> {
    let key_field = node.get("k").and_then(value_as_string)?;
    let keys: Vec<String> = NODE_KEY_FIELD_RE
        .captures_iter(&key_field)
        .map(|caps| caps[1].to_string())
        .collect();
    if keys.is_empty() {
        None
    } else {
        Some(keys)
    }
}

#[derive(Debug, Clone)]
struct ParsedFolder {
    id: String,
    parent: Option<String>,
    name: String,
}

struct ParsedFile {
    id: String,
    parent: Option<String>,
    size: i64,
    name: Option<String>,
    node_key: String,
    file_attrs: Option<Value>,
}

struct ParsedNodes {
    folders: Vec<ParsedFolder>,
    files: Vec<ParsedFile>,
    any_tried: bool,
    any_decrypted: bool,
}

fn parse_nodes_with_key(
    nodes: &[Map<String, Value>],
    updates: &[NodeUpdate],
    master_key: &str,
) -> Result<ParsedNodes, PluginError> {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    let mut any_tried = false;
    let mut any_decrypted = false;
    for node in nodes {
        let Some(encrypted_keys) = extract_node_keys(node) else {
            continue;
        };
        any_tried = true;
        let Some(encrypted_attr) = node.get("a").and_then(value_as_string) else {
            continue;
        };
        let mut decrypted_attr: Option<String> = None;
        let mut used_node_key: Option<String> = None;
        for encrypted_key in &encrypted_keys {
            let Some(raw_key) = decrypt_node_key(encrypted_key, master_key) else {
                continue;
            };
            let node_key = BASE64_STANDARD.encode(&raw_key);
            if let Some(attr_json) = decrypt_mega_attr(&encrypted_attr, &node_key) {
                decrypted_attr = Some(attr_json);
                used_node_key = Some(node_key);
                break;
            }
        }
        let (Some(attr_json), Some(node_key)) = (decrypted_attr, used_node_key) else {
            continue;
        };
        any_decrypted = true;
        let attr_value: Value = serde_json::from_str(&attr_json).map_err(|_| {
            decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid mega node attributes",
            )
        })?;
        let Some(attr_map) = attr_value.as_object() else {
            return Err(decrypter_error(
                DecrypterRetryReason::PluginDefect,
                "invalid mega node attributes",
            ));
        };
        let node_name = attr_map
            .get("n")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        let node_type = node.get("t").and_then(value_as_string).unwrap_or_default();
        let Some(node_id) = node.get("h").and_then(value_as_string) else {
            continue;
        };
        let parent = node
            .get("p")
            .and_then(value_as_string)
            .filter(|parent| !parent.is_empty());
        let mut removed = false;
        let mut updated_fa: Option<Value> = None;
        for update in updates.iter().filter(|u| u.node_id == node_id) {
            if update.action == "d" && update.is_dir_move {
                removed = true;
                break;
            }
            if update.action == "fa" && update.file_attrs.is_some() {
                updated_fa = update.file_attrs.clone();
            }
        }
        if removed {
            continue;
        }
        let file_attrs = updated_fa.or_else(|| node.get("fa").cloned());
        match node_type.as_str() {
            "1" => folders.push(ParsedFolder {
                id: node_id,
                parent,
                name: node_name.unwrap_or_default(),
            }),
            "0" => {
                let Some(size) = node.get("s").and_then(value_as_i64).filter(|s| *s >= 0) else {
                    continue;
                };
                files.push(ParsedFile {
                    id: node_id,
                    parent,
                    size,
                    name: node_name,
                    node_key,
                    file_attrs,
                });
            }
            _ => continue,
        }
    }
    Ok(ParsedNodes {
        folders,
        files,
        any_tried,
        any_decrypted,
    })
}

struct TreeFolder {
    parent: Option<String>,
    name: String,
}

fn relative_tree_path(id: &str, folders: &HashMap<String, TreeFolder>) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut current_id = Some(id.to_string());
    while let Some(folder_id) = current_id {
        if !visited.insert(folder_id.clone()) {
            break;
        }
        let Some(folder) = folders.get(&folder_id) else {
            break;
        };
        names.push(folder.name.clone());
        current_id = folder.parent.clone().filter(|parent| *parent != folder_id);
    }
    names.reverse();
    names.join("/")
}

fn build_mega_file_url(folder_id: &str, master_key: &str, node_id: &str) -> String {
    let key = to_url_safe_key(master_key);
    if key.is_empty() {
        format!("https://mega.nz/folder/{folder_id}/file/{node_id}")
    } else {
        format!("https://mega.nz/folder/{folder_id}#{key}/file/{node_id}")
    }
}

fn build_container_url(
    folder_id: &str,
    master_key: &str,
    preferred_id: Option<&str>,
    preferred_type: Option<&str>,
) -> String {
    let mut url = format!(
        "https://mega.nz/folder/{folder_id}#{}",
        to_url_safe_key(master_key)
    );
    if let (Some(id), Some(kind)) = (preferred_id, preferred_type) {
        url.push('/');
        url.push_str(kind);
        url.push('/');
        url.push_str(id);
    }
    url
}

/// Crawls a MEGA folder link into member file links.
pub struct MegaNzFolder {
    id: PluginId,
}

impl Default for MegaNzFolder {
    fn default() -> Self {
        Self::new()
    }
}

impl MegaNzFolder {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("MegaNzFolder"),
        }
    }
}

#[async_trait]
impl DecrypterPlugin for MegaNzFolder {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let target = parse_folder_target(&input.url)?;
        let mut keys: Vec<String> = Vec::new();
        if let Some(raw_key) = &target.master_key {
            if is_valid_folder_key(raw_key) {
                keys.push(to_url_safe_key(raw_key));
            }
        }
        for candidate in password_candidates(&input, self.pre_set_passwords()) {
            let key = to_url_safe_key(&candidate);
            if is_valid_folder_key(&key) && !keys.contains(&key) {
                keys.push(key);
            }
        }

        let api = fetch_folder_nodes(cx, &target.folder_id).await?;
        let has_keyed_nodes = api
            .nodes
            .iter()
            .any(|node| extract_node_keys(node).is_some());
        if keys.is_empty() {
            if has_keyed_nodes {
                return Err(decrypter_error(
                    DecrypterRetryReason::Password,
                    "missing folder decryption key",
                ));
            }
            return Err(decrypter_error(
                DecrypterRetryReason::EmptyFolder,
                "folder contains no files",
            ));
        }

        let mut parsed: Option<(String, ParsedNodes)> = None;
        let mut any_tried_overall = false;
        for key in &keys {
            check_cancel(cx)?;
            let nodes = parse_nodes_with_key(&api.nodes, &api.updates, key)?;
            any_tried_overall |= nodes.any_tried;
            if nodes.any_decrypted {
                parsed = Some((key.clone(), nodes));
                break;
            }
        }
        let Some((master_key, nodes)) = parsed else {
            if any_tried_overall {
                return Err(decrypter_error(
                    DecrypterRetryReason::Password,
                    "wrong folder decryption key",
                ));
            }
            return Err(decrypter_error(
                DecrypterRetryReason::EmptyFolder,
                "folder contains no files",
            ));
        };

        // Build the folder tree first so arbitrary API node order still resolves parents.
        let mut folders: HashMap<String, TreeFolder> = HashMap::new();
        for folder in &nodes.folders {
            folders.insert(
                folder.id.clone(),
                TreeFolder {
                    parent: folder.parent.clone(),
                    name: folder.name.clone(),
                },
            );
        }

        let mut next_id = 1u64;
        let mut all_links = Vec::new();
        let mut desired_links = Vec::new();
        let mut preferred_type = target.preferred_node_type.clone();
        let mut matched_preferred_file = false;
        for file in &nodes.files {
            let mut part_of_preferred = false;
            if let Some(preferred) = &target.preferred_node_id {
                if preferred == &file.id {
                    part_of_preferred = true;
                    preferred_type = Some("file".to_string());
                    matched_preferred_file = true;
                } else if let Some(parent) = &file.parent {
                    let mut current_id = Some(parent.clone());
                    while let Some(folder_id) = current_id {
                        if preferred == &folder_id {
                            part_of_preferred = true;
                            preferred_type = Some("folder".to_string());
                            break;
                        }
                        current_id = folders
                            .get(&folder_id)
                            .and_then(|folder| folder.parent.clone());
                    }
                }
            }
            let path = file
                .parent
                .as_deref()
                .filter(|parent| folders.contains_key(*parent))
                .map(|parent| relative_tree_path(parent, &folders));
            let root_dir = path
                .as_deref()
                .and_then(|p| p.split('/').next().filter(|s| !s.is_empty()))
                .map(str::to_string);
            let url = build_mega_file_url(&target.folder_id, &master_key, &file.id);
            let mut link = next_link(cx, &mut next_id, url, PluginId::hoster("mega.nz"));
            if let Some(name) = &file.name {
                link.name = name.clone();
            }
            link.size = Some(file.size);
            link.availability = Availability::Online;
            link.url_origin = Some(input.url.clone());
            link.properties
                .insert("public".to_string(), Value::Bool(false));
            link.properties
                .insert("pn".to_string(), Value::String(target.folder_id.clone()));
            link.properties
                .insert("mk".to_string(), Value::String(master_key.clone()));
            link.properties
                .insert("fk".to_string(), Value::String(file.node_key.clone()));
            if let Some(fa) = &file.file_attrs {
                link.properties.insert("fa".to_string(), fa.clone());
            }
            if let Some(path) = &path {
                link.properties
                    .insert("destinationFolder".to_string(), Value::String(path.clone()));
                link.properties
                    .insert("packageName".to_string(), Value::String(path.clone()));
            }
            if let Some(root) = root_dir {
                link.properties
                    .insert("root_dir".to_string(), Value::String(root));
            }
            if part_of_preferred {
                desired_links.push(link);
                if matched_preferred_file {
                    break;
                }
            } else {
                all_links.push(link);
            }
        }
        let mut links = if !desired_links.is_empty() {
            desired_links
        } else {
            all_links
        };
        if links.is_empty() {
            let empty_folder_id = target
                .preferred_node_id
                .as_deref()
                .filter(|id| folders.contains_key(*id))
                .map(str::to_string)
                .or_else(|| folders.keys().next().cloned());
            let folder_name = empty_folder_id.map(|id| {
                let path = relative_tree_path(&id, &folders);
                if path.is_empty() {
                    id
                } else {
                    format!("{id}_{path}")
                }
            });
            let message = folder_name
                .map(|name| format!("empty mega folder {name}"))
                .unwrap_or_else(|| "empty mega folder".to_string());
            return Err(decrypter_error(DecrypterRetryReason::EmptyFolder, message));
        }
        let container_url = build_container_url(
            &target.folder_id,
            &master_key,
            target.preferred_node_id.as_deref(),
            preferred_type.as_deref(),
        );
        for link in &mut links {
            link.url_container = Some(container_url.clone());
        }
        check_cancel(cx)?;
        for chunk in links.chunks(100) {
            cx.distribute(chunk.to_vec());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_core::Availability;
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;
    use serde_json::json;

    use super::*;

    const MASTER_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZg";
    const ROOT_KEY_ENC: &str = "dY3pHZH_DP5bw3Nb5pF5SwubFdpLRKD1FR3PxMAfNdU";
    const CHILD_KEY_ENC: &str = "XxCX--qcXintYMOr_UarugubFdpLRKD1FR3PxMAfNdU";
    const FILE1_KEY_ENC: &str = "2wxGdfVOuppfRuxap7GDZQubFdpLRKD1FR3PxMAfNdU";
    const FILE2_KEY_ENC: &str = "-4ay6DJEzPUcXYZcydSt1wubFdpLRKD1FR3PxMAfNdU";
    const ROOT_ATTR: &str = "5xSZfOcATegMtBvNk1v2I_G-ldfKD0OHG5QxoK_ROYw";
    const CHILD_ATTR: &str = "KAax4le6l3Nzfe5ZeEX0uLZmAu3aZML_zmFAQr7Aq0s";
    const FILE1_ATTR: &str = "ITAkR48V7_If8Aj0L48gdlX1X4ReFcyt9dLLiYWFg7M";
    const FILE2_ATTR: &str = "Ydsq3r3fPtSRsvqkIfugc0H-svE6x_tH2-wnlOYs-vs";

    fn raw_key(prefix: &str) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        out[..prefix.len()].copy_from_slice(prefix.as_bytes());
        out
    }

    fn node(
        id: &str,
        parent: &str,
        node_type: &str,
        key_enc: &str,
        attr: &str,
        size: Option<i64>,
        fa: Option<&str>,
    ) -> Value {
        let mut node = json!({
            "h": id,
            "p": parent,
            "t": node_type,
            "k": format!("{id}:{key_enc}"),
            "a": attr,
        });
        if let Some(size) = size {
            node["s"] = json!(size);
        }
        if let Some(fa) = fa {
            node["fa"] = json!(fa);
        }
        node
    }

    fn fixture_nodes() -> Vec<Value> {
        vec![
            node("ROOTFOLD", "", "1", ROOT_KEY_ENC, ROOT_ATTR, None, None),
            node(
                "CHILDFOL",
                "ROOTFOLD",
                "1",
                CHILD_KEY_ENC,
                CHILD_ATTR,
                None,
                None,
            ),
            node(
                "FILEONE1",
                "ROOTFOLD",
                "0",
                FILE1_KEY_ENC,
                FILE1_ATTR,
                Some(1234),
                Some("fa-one"),
            ),
            node(
                "FILETWO2",
                "CHILDFOL",
                "0",
                FILE2_KEY_ENC,
                FILE2_ATTR,
                Some(5678),
                None,
            ),
        ]
    }

    fn folder_url(extra: &str) -> String {
        format!("https://mega.nz/folder/ROOTFOLD#{MASTER_KEY}{extra}")
    }

    #[test]
    fn manifests_validate_and_patterns_match_legacy_urls() {
        let enc = assert_manifest_valid(&mega_enc_manifest());
        assert!(enc.matches_url(&url::Url::parse("mega://enc?abcDEF_-").expect("url")));
        assert!(enc.matches_url(&url::Url::parse("mega://fenc2?abc").expect("url")));
        assert!(!enc.matches_url(&url::Url::parse("mega://enc").expect("url")));

        let folder = assert_manifest_valid(&mega_nz_folder_manifest());
        for raw in [
            "https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg",
            "https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg/file/FILEONE1",
            "https://mega.co.nz/#F!ROOTFOLD!MDEyMzQ1Njc4OWFiY2RlZg",
            "https://www.mega.nz/folder/ROOTFOLD",
        ] {
            let url = url::Url::parse(raw).expect("url");
            assert!(folder.matches_url(&url), "should match {raw}");
        }
        assert!(!folder.matches_url(&url::Url::parse("https://mega.nz/file/abc").expect("url")));
    }

    #[test]
    fn mega_enc_known_vectors_decrypt_to_legacy_urls() {
        // AES-256-CBC/PKCS7 vectors produced with openssl using the legacy key/IV.
        let vec1 = "nDsUeH7Yc0W9kS3ZcAGv4Aj4mfAPRoT2BTYeryuFKgvWGFRf6nzjbJXgQWHZDdtJBe5y6dBLtE1SlroCtIQ-RQ";
        let out = decode_mega_enc(&format!("mega://enc?{vec1}")).expect("decrypt file vector");
        assert_eq!(out, "!abc12345!0123456789abcdefghijklmnopqrstuvwxyzABC");

        let vec2 = "xZaSiSjyLbCQZ3pYT36I9OAYvDFybYcbetvII-oXrdi4BmvrL6hLIFhN-YuXVEvbTk-vfZZJLq1cITKB_pu2AQ";
        let out = decode_mega_enc(&format!("mega://fenc2?{vec2}")).expect("decrypt folder vector");
        assert_eq!(out, "!fold1234!zyxwvutsrqponmlkjihgfedcba9876543210ZYX");
    }

    #[tokio::test]
    async fn mega_enc_builds_file_and_folder_links() {
        let plugin = MegaEncDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let vec1 = "nDsUeH7Yc0W9kS3ZcAGv4Aj4mfAPRoT2BTYeryuFKgvWGFRf6nzjbJXgQWHZDdtJBe5y6dBLtE1SlroCtIQ-RQ";
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(format!("mega://enc?{vec1}")), &mut cx)
            .await
            .expect("decrypt");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].url,
            "https://mega.co.nz/#!abc12345!0123456789abcdefghijklmnopqrstuvwxyzABC"
        );

        let vec2 = "xZaSiSjyLbCQZ3pYT36I9OAYvDFybYcbetvII-oXrdi4BmvrL6hLIFhN-YuXVEvbTk-vfZZJLq1cITKB_pu2AQ";
        let folder_harness = CrawlHarness::new(plugin.id().clone());
        let mut cx = folder_harness.context();
        plugin
            .decrypt(CryptedLink::new(format!("mega://fenc2?{vec2}")), &mut cx)
            .await
            .expect("decrypt folder");
        assert_eq!(
            folder_harness.links()[0].url,
            "https://mega.co.nz/#F!fold1234!zyxwvutsrqponmlkjihgfedcba9876543210ZYX"
        );
    }

    #[tokio::test]
    async fn mega_enc_maps_invalid_base64_and_padding_to_plugin_defect() {
        let plugin = MegaEncDecrypter::new();
        for raw in [
            "mega://enc?!!!!",
            // 16 zero bytes decrypt to garbage PKCS7 padding under the legacy key.
            "mega://enc?AAAAAAAAAAAAAAAAAAAAAA==",
        ] {
            let harness = CrawlHarness::new(plugin.id().clone());
            let mut cx = harness.context();
            let error = plugin
                .decrypt(CryptedLink::new(raw), &mut cx)
                .await
                .expect_err("invalid payload");
            assert!(
                matches!(
                    error.kind,
                    PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
                ),
                "unexpected error for {raw}: {error:?}"
            );
        }
    }

    #[test]
    fn mega_node_key_and_attr_vectors_decrypt() {
        let master = mega_b64decode(MASTER_KEY).expect("master key");
        assert_eq!(master, b"0123456789abcdef");

        let root_raw = decrypt_node_key(ROOT_KEY_ENC, MASTER_KEY).expect("root node key");
        assert_eq!(root_raw, raw_key("rootfolderkey123"));
        let file_raw = decrypt_node_key(FILE1_KEY_ENC, MASTER_KEY).expect("file node key");
        assert_eq!(file_raw, raw_key("filekey123456789"));

        let file_key = BASE64_STANDARD.encode(raw_key("filekey123456789"));
        let attr = decrypt_mega_attr(FILE1_ATTR, &file_key).expect("file attr");
        assert_eq!(attr, r#"{"n":"hello.txt"}"#);
        let folder_key = BASE64_STANDARD.encode(raw_key("rootfolderkey123"));
        let folder_attr = decrypt_mega_attr(ROOT_ATTR, &folder_key).expect("folder attr");
        assert_eq!(folder_attr, r#"{"n":"RootFolder"}"#);

        // 16-byte raw folder key path (legacy intKey.length == 4).
        let short_key = BASE64_STANDARD.encode(b"rootfolderkey123");
        let attr16 = decrypt_mega_attr(ROOT_ATTR, &short_key).expect("short key attr");
        assert_eq!(attr16, r#"{"n":"RootFolder"}"#);

        assert!(decrypt_node_key("not-base64", "short").is_none());
        let zero_key = BASE64_STANDARD.encode([0u8; 16]);
        assert!(decrypt_mega_attr(FILE1_ATTR, &zero_key).is_none());
    }

    async fn mega_harness_with_first_page(
        plugin: &MegaNzFolder,
        nodes: Vec<Value>,
        sn: &str,
    ) -> CrawlHarness {
        let harness = CrawlHarness::new(plugin.id().clone());
        let body = json!([{"f": nodes, "sn": sn}]).to_string();
        harness.expect(
            Method::Post,
            "https://g.api.mega.co.nz/cs?id=*&n=ROOTFOLD",
            FixtureResponse::ok()
                .header("Content-Type", "application/json")
                .text(&body),
        );
        harness
    }

    #[tokio::test]
    async fn mega_folder_crawls_nested_folders_and_files() {
        let plugin = MegaNzFolder::new();
        let harness = mega_harness_with_first_page(&plugin, fixture_nodes(), "").await;
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect("crawl folder");
        harness.assert_all_consumed();
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        let body =
            String::from_utf8(recorded[0].body.clone().expect("body").to_vec()).expect("utf8");
        assert_eq!(body, r#"[{"a":"f","c":"1","r":"1","ca":1}]"#);
        assert_eq!(recorded[0].header("appid"), Some("JDownloader"));

        let links = harness.links();
        assert_eq!(links.len(), 2, "links: {links:?}");
        assert_eq!(
            links[0].url,
            "https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg/file/FILEONE1"
        );
        assert_eq!(links[0].name, "hello.txt");
        assert_eq!(links[0].size, Some(1234));
        assert_eq!(links[0].availability, Availability::Online);
        assert_eq!(
            links[0]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("RootFolder")
        );
        assert_eq!(
            links[0].properties.get("pn").and_then(Value::as_str),
            Some("ROOTFOLD")
        );
        assert_eq!(
            links[0].properties.get("mk").and_then(Value::as_str),
            Some(MASTER_KEY)
        );
        assert_eq!(
            links[0].properties.get("fa").and_then(Value::as_str),
            Some("fa-one")
        );
        assert_eq!(
            links[0].properties.get("fk").and_then(Value::as_str),
            Some(BASE64_STANDARD.encode(raw_key("filekey123456789")).as_str())
        );
        assert_eq!(
            links[0].url_container.as_deref(),
            Some("https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg")
        );

        assert_eq!(
            links[1].url,
            "https://mega.nz/folder/ROOTFOLD#MDEyMzQ1Njc4OWFiY2RlZg/file/FILETWO2"
        );
        assert_eq!(links[1].name, "deep.bin");
        assert_eq!(links[1].size, Some(5678));
        assert_eq!(
            links[1]
                .properties
                .get("destinationFolder")
                .and_then(Value::as_str),
            Some("RootFolder/ChildFolder")
        );
    }

    #[tokio::test]
    async fn mega_folder_follows_sc_pagination_and_preferred_node() {
        let plugin = MegaNzFolder::new();
        let harness = mega_harness_with_first_page(
            &plugin,
            fixture_nodes().into_iter().take(3).collect(),
            "sn1",
        )
        .await;
        let second = json!({
            "a": [{"a": "t", "t": {"f": [fixture_nodes()[3].clone()]}}],
            "sn": ""
        })
        .to_string();
        harness.expect(
            Method::Post,
            "https://g.api.mega.co.nz/sc?id=*&n=ROOTFOLD&sn=sn1",
            FixtureResponse::ok().text(&second),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect("paginated crawl");
        harness.assert_all_consumed();
        let links = harness.links();
        assert_eq!(links.len(), 2);
        assert!(links.iter().any(|link| link.name == "deep.bin"));

        // Preferred node URL returns only the matching subtree.
        let folder_only = mega_harness_with_first_page(&plugin, fixture_nodes(), "").await;
        let mut cx = folder_only.context();
        plugin
            .decrypt(CryptedLink::new(folder_url("/folder/CHILDFOL")), &mut cx)
            .await
            .expect("preferred folder");
        let links = folder_only.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "deep.bin");
        assert!(links[0]
            .url_container
            .as_deref()
            .is_some_and(|url| url.ends_with("/folder/CHILDFOL")));

        let file_only = mega_harness_with_first_page(&plugin, fixture_nodes(), "").await;
        let mut cx = file_only.context();
        plugin
            .decrypt(CryptedLink::new(folder_url("/file/FILEONE1")), &mut cx)
            .await
            .expect("preferred file");
        let links = file_only.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "hello.txt");
    }

    #[tokio::test]
    async fn mega_folder_maps_empty_offline_defect_and_wrong_key() {
        let plugin = MegaNzFolder::new();

        let empty = mega_harness_with_first_page(&plugin, Vec::new(), "").await;
        let mut cx = empty.context();
        let error = plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect_err("empty");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::EmptyFolder)
        ));

        let offline = CrawlHarness::new(plugin.id().clone());
        offline.expect(
            Method::Post,
            "https://g.api.mega.co.nz/cs?id=*&n=ROOTFOLD",
            FixtureResponse::ok().text("[-9]"),
        );
        let mut cx = offline.context();
        let error = plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect_err("offline");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        let malformed = CrawlHarness::new(plugin.id().clone());
        malformed.expect(
            Method::Post,
            "https://g.api.mega.co.nz/cs?id=*&n=ROOTFOLD",
            FixtureResponse::ok().text("{not json"),
        );
        let mut cx = malformed.context();
        let error = plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect_err("defect");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::PluginDefect)
        ));

        let bad_id = CrawlHarness::new(plugin.id().clone());
        let mut cx = bad_id.context();
        let error = plugin
            .decrypt(CryptedLink::new("https://mega.nz/folder/abc"), &mut cx)
            .await
            .expect_err("invalid id");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        ));

        // Wrong but well-formed master key.
        let wrong_key = CrawlHarness::new(plugin.id().clone());
        wrong_key.expect(
            Method::Post,
            "https://g.api.mega.co.nz/cs?id=*&n=ROOTFOLD",
            FixtureResponse::ok().text(
                json!([{"f": fixture_nodes(), "sn": ""}])
                    .to_string()
                    .as_str(),
            ),
        );
        let mut cx = wrong_key.context();
        let error = plugin
            .decrypt(
                CryptedLink::new("https://mega.nz/folder/ROOTFOLD#AAAAAAAAAAAAAAAAAAAAAA"),
                &mut cx,
            )
            .await
            .expect_err("wrong key");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        ));

        // Missing key without password.
        let missing_key = mega_harness_with_first_page(&plugin, fixture_nodes(), "").await;
        let mut cx = missing_key.context();
        let error = plugin
            .decrypt(CryptedLink::new("https://mega.nz/folder/ROOTFOLD"), &mut cx)
            .await
            .expect_err("missing key");
        assert!(matches!(
            error.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::Password)
        ));

        // Missing URL key resolved from crawl password property.
        let with_password = mega_harness_with_first_page(&plugin, fixture_nodes(), "").await;
        let mut link = CryptedLink::new("https://mega.nz/folder/ROOTFOLD");
        link.properties.insert(
            "crawlPassword".to_string(),
            Value::String(MASTER_KEY.to_string()),
        );
        let mut cx = with_password.context();
        plugin
            .decrypt(link, &mut cx)
            .await
            .expect("key from password");
        assert_eq!(with_password.links().len(), 2);
    }

    #[tokio::test]
    async fn mega_folder_honours_cancellation() {
        let plugin = MegaNzFolder::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let mut cx = harness.context();
        cx.cancel.cancel();
        let error = plugin
            .decrypt(CryptedLink::new(folder_url("")), &mut cx)
            .await
            .expect_err("cancelled");
        assert!(matches!(error.kind, PluginErrorKind::Stopped));
        assert!(harness.recorded().is_empty());
    }
}
