//! `Keep2ShareCc` host plugin (`jd/plugins/hoster/Keep2ShareCc.java`,
//! `jd/plugins/hoster/FileBoomMe.java`, `jd/plugins/hoster/TezFilesCom.java`,
//! `jd/plugins/hoster/K2SApi.java`).
//!
//! Link checks use the public `api/v2/getfilestatus` endpoint. Free download resolution requests
//! `api/v2/geturl`, sleeping through `free_download_key` waits and requesting a captcha challenge
//! when the API asks for one.

use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{Availability, DownloadLink, HashInfo, HashKind, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    AccountHandle, DownloadableSpec, EntryKind, HostPlugin, ManifestEntry, PluginContext,
    PluginError, PluginFeatures, PluginKind, PluginManifest,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use crate::first_wave_cloud::{url_host, value_as_i64, value_as_string};
use crate::http_util::{map_http_error, plugin_profile};

pub const KEEP2SHARE_HOST_ID: &str = "k2s.cc";
pub const KEEP2SHARE_NAME: &str = "Keep2ShareCc";
const DOMAINS: [&str; 9] = [
    "k2s.cc",
    "keep2share.cc",
    "k2share.cc",
    "keep2s.cc",
    "keep2.cc",
    "fileboom.me",
    "fboom.me",
    "tezfiles.com",
    "publish2.me",
];
const FILE_ID_PATTERN: &str = r"(?i)/(?:f|file|preview)/(?:info/)?([a-z0-9_\-]{13,})";
const URL_PATTERN: &str = r"(?i)^https?://(?:[a-z0-9\-]+\.)?(?:k2s\.cc|keep2share\.cc|k2share\.cc|keep2s\.cc|keep2\.cc|fileboom\.me|fboom\.me|tezfiles\.com|publish2\.me)/(?:f|file|preview)/(?:info/)?[a-z0-9_\-]{13,}(?:/[^?#]*)?(?:\?[^#]*)?(?:#.*)?$";
const CAPTCHA_CHALLENGE_PROP: &str = "k2s_captcha_challenge";
const CAPTCHA_RESPONSE_PROP: &str = "k2s_captcha_response";
const CAPTCHA_URL_PROP: &str = "k2s_captcha_url";

static FILE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(FILE_ID_PATTERN).expect("keep2share file id regex is valid"));

pub fn manifest() -> PluginManifest {
    let mut hosts = Vec::with_capacity(DOMAINS.len() * 2);
    for domain in DOMAINS {
        hosts.push(domain.to_string());
        hosts.push(format!("*.{domain}"));
    }
    PluginManifest {
        id: format!("hoster:{KEEP2SHARE_HOST_ID}"),
        kind: PluginKind::Host,
        name: KEEP2SHARE_NAME.to_string(),
        display_name: Some("k2s.cc".to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts,
        url_patterns: vec![URL_PATTERN.to_string()],
        extensions: Vec::new(),
        features: PluginFeatures::empty(),
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

fn fix_content_id(raw: &str) -> String {
    if raw.len() == 13 && !raw.contains('-') && !raw.contains('_') {
        raw.to_ascii_lowercase()
    } else {
        raw.to_string()
    }
}

fn file_id_for(link: &DownloadLink) -> Option<String> {
    link.properties
        .get("fileID")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            FILE_ID_RE
                .captures(&link.url)
                .map(|caps| fix_content_id(&caps[1]))
        })
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn api_host_for(raw_url: &str) -> &'static str {
    let host = url_host(raw_url);
    if host_matches_domain(&host, "fileboom.me") || host_matches_domain(&host, "fboom.me") {
        "fboom.me"
    } else if host_matches_domain(&host, "tezfiles.com")
        || host_matches_domain(&host, "publish2.me")
    {
        "tezfiles.com"
    } else {
        "k2s.cc"
    }
}

fn api_url(raw_url: &str, endpoint: &str) -> Result<Url, PluginError> {
    let raw = format!("https://{}/api/v2/{endpoint}", api_host_for(raw_url));
    Url::parse(&raw).map_err(|_| PluginError::defect("invalid keep2share api url"))
}

fn referrer_for(link: &DownloadLink) -> Option<String> {
    if let Ok(url) = Url::parse(&link.url) {
        if let Some(site) = url
            .query_pairs()
            .find(|(key, _)| key == "site")
            .map(|(_, value)| value.into_owned())
            .filter(|value| !value.is_empty())
        {
            return Some(site);
        }
    }
    let referrer = link.url_referrer.as_deref().map(str::trim)?;
    if referrer.is_empty() {
        return None;
    }
    let host = url_host(referrer);
    if DOMAINS
        .iter()
        .any(|domain| host_matches_domain(&host, domain))
    {
        return None;
    }
    Some(referrer.to_string())
}

fn captcha_url_https(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        format!("https://{}", &trimmed[7..])
    } else {
        trimmed.to_string()
    }
}

async fn post_json(
    cx: &PluginContext,
    url: Url,
    body: &Value,
) -> Result<(u16, Option<Value>), PluginError> {
    let mut profile = plugin_profile();
    let spec = RequestSpec::post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(body.to_string());
    let response = cx
        .http
        .request(&mut profile, spec)
        .await
        .map_err(map_http_error)?;
    let status = response.status;
    let text = response.body.text().await.map_err(map_http_error)?;
    Ok((status, serde_json::from_str::<Value>(&text).ok()))
}

fn apply_file_info(link: &mut DownloadLink, obj: &Map<String, Value>) {
    if let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        link.name = name.to_string();
        link.final_filename = Some(name.to_string());
    }
    if let Some(size) = obj
        .get("size")
        .and_then(value_as_i64)
        .filter(|size| *size >= 0)
    {
        link.size = Some(size);
    }
    if let Some(md5) = obj
        .get("md5")
        .and_then(Value::as_str)
        .filter(|md5| !md5.is_empty())
    {
        link.hash_info = Some(HashInfo {
            kind: HashKind::Md5,
            hex: md5.to_string(),
            trustworthy: true,
            forced: false,
        });
    }
    if let Some(access) = obj
        .get("access")
        .and_then(Value::as_str)
        .filter(|access| !access.is_empty())
    {
        link.properties
            .insert("access".to_string(), Value::String(access.to_string()));
    }
    let video_info = obj
        .get("extended_info")
        .and_then(|extended| extended.get("video_info"))
        .or_else(|| obj.get("video_info"))
        .and_then(Value::as_object);
    if let Some(video) = video_info {
        for key in ["duration", "width", "height", "format"] {
            if let Some(value) = video.get(key).cloned() {
                link.properties.insert(format!("video_{key}"), value);
            }
        }
    }
}

fn api_error_code(obj: &Map<String, Value>) -> Option<i64> {
    obj.get("errorCode")
        .and_then(value_as_i64)
        .or_else(|| obj.get("code").and_then(value_as_i64))
}

fn sub_error(obj: &Map<String, Value>) -> (Option<i64>, Option<String>, Option<String>) {
    let top_code = api_error_code(obj);
    let nested = matches!(top_code, Some(21 | 22 | 42))
        .then(|| {
            obj.get("errors")
                .and_then(Value::as_array)
                .and_then(|errors| errors.first())
        })
        .flatten()
        .and_then(Value::as_object);
    if let Some(first) = nested {
        let code = api_error_code(first).or(top_code);
        let message = first
            .get("message")
            .and_then(value_as_string)
            .filter(|message| !message.is_empty())
            .or_else(|| {
                obj.get("message")
                    .and_then(value_as_string)
                    .filter(|message| !message.is_empty())
            });
        let time_remaining = first.get("timeRemaining").and_then(value_as_string);
        return (code, message, time_remaining);
    }
    let message = obj
        .get("message")
        .and_then(value_as_string)
        .filter(|message| !message.is_empty());
    (top_code, message, None)
}

fn captcha_wait_error(error_code: &str) -> Option<PluginError> {
    match error_code {
        "captcha_need_wait" => Some(
            PluginError::ip_blocked("keep2share captcha wait required")
                .with_wait(Duration::from_secs(60)),
        ),
        "captcha_need_wait_daily" => Some(
            PluginError::ip_blocked("keep2share captcha wait daily required")
                .with_wait(Duration::from_secs(1800)),
        ),
        _ => None,
    }
}

enum GetUrlOutcome {
    Url(String),
    Wait { key: String, time_wait_secs: i64 },
    CaptchaRequired,
    CaptchaInvalid,
    RecaptchaRequired,
}

fn parse_geturl(status: u16, parsed: Option<Value>) -> Result<GetUrlOutcome, PluginError> {
    let Some(obj) = parsed.as_ref().and_then(Value::as_object) else {
        return match status {
            404 | 410 => Err(PluginError::file_not_found("keep2share file not found")),
            429 => Err(PluginError::retry(
                "keep2share rate limit",
                Duration::from_secs(180),
            )),
            400 => Err(PluginError::retry(
                "keep2share api http 400",
                Duration::from_secs(300),
            )),
            500..=599 => Err(PluginError::temp_unavailable(format!(
                "keep2share api http {status}"
            ))),
            _ => Err(PluginError::defect(format!(
                "keep2share invalid api response (http {status})"
            ))),
        };
    };
    let status_field = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if status_field.eq_ignore_ascii_case("success") {
        if let Some(url) = obj
            .get("url")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            return Ok(GetUrlOutcome::Url(url.to_string()));
        }
        if let Some(key) = obj
            .get("free_download_key")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            return Ok(GetUrlOutcome::Wait {
                key: key.to_string(),
                time_wait_secs: obj.get("time_wait").and_then(value_as_i64).unwrap_or(0),
            });
        }
        return Err(PluginError::defect("keep2share geturl missing url"));
    }
    if let Some(error) = obj
        .get("errorCode")
        .and_then(Value::as_str)
        .and_then(captcha_wait_error)
    {
        return Err(error);
    }
    let (code, message, time_remaining) = sub_error(obj);
    let code = code.or_else(|| api_error_code(obj));
    let Some(code) = code else {
        return Err(PluginError::defect(format!(
            "keep2share api error: {}",
            message.unwrap_or_default()
        )));
    };
    match code {
        30 => Ok(GetUrlOutcome::CaptchaRequired),
        31 => Ok(GetUrlOutcome::CaptchaInvalid),
        33 => Ok(GetUrlOutcome::RecaptchaRequired),
        20 | 23 => Err(PluginError::file_not_found("keep2share file not found")),
        21 | 22 => Err(PluginError::temp_unavailable(
            "keep2share file not available",
        )),
        3 | 7 | 9 | 43 => Err(PluginError::premium_only("keep2share premium only")),
        8 => Err(PluginError::account_required(
            "keep2share private file requires account",
        )),
        1 => Err(PluginError::ip_blocked(
            "keep2share download count exceeded",
        )),
        2 => Err(PluginError::ip_blocked("keep2share traffic limit exceeded")
            .with_wait(Duration::from_secs(3600))),
        5 => {
            let wait_secs = time_remaining
                .as_deref()
                .and_then(|raw| raw.split('.').next())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .unwrap_or(900);
            Err(PluginError::ip_blocked("keep2share wait required")
                .with_wait(Duration::from_secs(wait_secs)))
        }
        6 => Err(PluginError::ip_blocked("keep2share free slot busy")
            .with_wait(Duration::from_secs(900))),
        4 => Err(PluginError::fatal("keep2share access denied")),
        10 | 11 | 75 => Err(PluginError::account_required("keep2share account required")),
        40 => Err(PluginError::defect("keep2share wrong free_download_key")),
        41 => Err(PluginError::retry(
            "keep2share free download wait required",
            Duration::from_secs(900),
        )),
        42 => Err(PluginError::account_required(
            "keep2share download not available",
        )),
        70 | 72 | 76 => Err(PluginError::account_invalid("keep2share account invalid")),
        71 => Err(
            PluginError::ip_blocked("keep2share login attempts exceeded")
                .with_wait(Duration::from_secs(1860)),
        ),
        73 | 74 | 77 => Err(PluginError::fatal("keep2share network access denied")),
        _ => Err(PluginError::defect(format!(
            "keep2share api error {code}: {}",
            message.unwrap_or_default()
        ))),
    }
}

async fn request_captcha_error(
    link: &mut DownloadLink,
    cx: &PluginContext,
    api_base_url: &str,
) -> Result<PluginError, PluginError> {
    let url = Url::parse(&format!("{api_base_url}/requestcaptcha"))
        .map_err(|_| PluginError::defect("invalid keep2share api url"))?;
    let (status, parsed) = post_json(cx, url, &json!({})).await?;
    if status == 429 {
        return Err(PluginError::retry(
            "keep2share captcha rate limit",
            Duration::from_secs(180),
        ));
    }
    if (500..=599).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "keep2share requestcaptcha http {status}"
        )));
    }
    let obj = parsed.as_ref().and_then(Value::as_object);
    if let Some(obj) = obj {
        if let Some(error) = obj
            .get("errorCode")
            .and_then(Value::as_str)
            .and_then(captcha_wait_error)
        {
            return Err(error);
        }
    }
    if !(200..=299).contains(&status) {
        return Err(PluginError::temp_unavailable(format!(
            "keep2share requestcaptcha failed (http {status})"
        )));
    }
    let Some(obj) = obj else {
        return Err(PluginError::temp_unavailable(format!(
            "keep2share requestcaptcha failed (http {status})"
        )));
    };
    let status_field = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !status_field.eq_ignore_ascii_case("success") {
        return Err(PluginError::temp_unavailable(format!(
            "keep2share requestcaptcha failed (http {status})"
        )));
    }
    let challenge = obj
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            obj.get("captcha_challenge")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        });
    let captcha_url = obj
        .get("captcha_url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let (Some(challenge), Some(captcha_url)) = (challenge, captcha_url) else {
        return Err(PluginError::defect(
            "keep2share captcha challenge or url missing",
        ));
    };
    let captcha_url = captcha_url_https(captcha_url);
    link.properties.insert(
        CAPTCHA_CHALLENGE_PROP.to_string(),
        Value::String(challenge.to_string()),
    );
    link.properties.insert(
        CAPTCHA_URL_PROP.to_string(),
        Value::String(captcha_url.clone()),
    );
    link.properties.remove(CAPTCHA_RESPONSE_PROP);
    Ok(PluginError::captcha_required(format!(
        "keep2share captcha required: {captcha_url}"
    )))
}

fn finish_spec(link: &mut DownloadLink, url: String, file_id: &str) -> DownloadableSpec {
    if link.name.trim().is_empty() {
        link.name = file_id.to_string();
    }
    link.availability = Availability::Online;
    link.resumeable = Some(true);
    DownloadableSpec {
        url,
        headers: Vec::new(),
        filename: Some(link.name.clone()),
        size: link.size,
        resumeable: true,
        max_chunks: 1,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

/// `Keep2ShareCc` hoster.
pub struct Keep2ShareCc {
    id: PluginId,
}

impl Default for Keep2ShareCc {
    fn default() -> Self {
        Self::new()
    }
}

impl Keep2ShareCc {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster(KEEP2SHARE_HOST_ID),
        }
    }

    async fn fetch_file_status(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let Some(file_id) = file_id_for(link) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let url = api_url(&link.url, "getfilestatus")?;
        let (status, parsed) = post_json(cx, url, &json!({ "id": file_id })).await?;
        match status {
            404 | 410 | 400 => {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            403 => {
                link.properties
                    .insert("access".to_string(), Value::String("private".to_string()));
                link.availability = Availability::Online;
                return Ok(Availability::Online);
            }
            429 => {
                return Err(PluginError::retry(
                    "keep2share rate limit",
                    Duration::from_secs(180),
                ));
            }
            500..=599 => {
                return Err(PluginError::temp_unavailable(format!(
                    "keep2share status http {status}"
                )));
            }
            200..=299 => {}
            _ => {
                link.availability = Availability::Uncheckable;
                return Ok(Availability::Uncheckable);
            }
        }
        let Some(obj) = parsed.as_ref().and_then(Value::as_object) else {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        };
        let status_field = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if status_field.eq_ignore_ascii_case("error") {
            let code = api_error_code(obj);
            let message = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(code, Some(20 | 23)) || message.eq_ignore_ascii_case("File not available") {
                link.availability = Availability::Offline;
                return Ok(Availability::Offline);
            }
            if matches!(code, Some(10 | 8)) {
                link.properties
                    .insert("access".to_string(), Value::String("private".to_string()));
                link.availability = Availability::Online;
                return Ok(Availability::Online);
            }
            if code == Some(4) {
                return Err(PluginError::fatal("keep2share access denied"));
            }
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        if obj.get("isDeleted").and_then(Value::as_bool) == Some(true)
            || obj.get("is_available").and_then(Value::as_bool) == Some(false)
            || obj.get("is_folder").and_then(Value::as_bool) == Some(true)
            || obj.contains_key("files")
        {
            link.availability = Availability::Offline;
            return Ok(Availability::Offline);
        }
        apply_file_info(link, obj);
        link.availability = Availability::Online;
        Ok(Availability::Online)
    }
}

#[async_trait]
impl HostPlugin for Keep2ShareCc {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        self.fetch_file_status(link, cx).await
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        match self.fetch_file_status(link, cx).await? {
            Availability::Online => {}
            Availability::Offline => {
                return Err(PluginError::file_not_found("keep2share file not found"));
            }
            _ => {
                return Err(PluginError::temp_unavailable(
                    "keep2share file status unavailable",
                ));
            }
        }
        if let Some(access) = link.properties.get("access").and_then(Value::as_str) {
            if access.eq_ignore_ascii_case("premium") {
                return Err(PluginError::premium_only("keep2share file is premium-only"));
            }
            if access.eq_ignore_ascii_case("private") {
                return Err(PluginError::account_required(
                    "keep2share private file requires account",
                ));
            }
        }
        let file_id =
            file_id_for(link).ok_or_else(|| PluginError::defect("keep2share file id missing"))?;
        let captcha = match (
            link.properties
                .get(CAPTCHA_CHALLENGE_PROP)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty()),
            link.properties
                .get(CAPTCHA_RESPONSE_PROP)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty()),
        ) {
            (Some(challenge), Some(response)) => {
                Some((challenge.to_string(), response.to_string()))
            }
            _ => None,
        };
        let api_base_url = format!("https://{}/api/v2", api_host_for(&link.url));
        let geturl_url = api_url(&link.url, "geturl")?;
        let referrer = referrer_for(link);
        let mut body = Map::new();
        body.insert("file_id".to_string(), Value::String(file_id.clone()));
        if let Some(referrer) = &referrer {
            body.insert("url_referrer".to_string(), Value::String(referrer.clone()));
        }
        if let Some((challenge, response)) = captcha {
            body.insert("captcha_challenge".to_string(), Value::String(challenge));
            body.insert("captcha_response".to_string(), Value::String(response));
        }
        let (status, parsed) = post_json(cx, geturl_url.clone(), &Value::Object(body)).await?;
        let mut outcome = parse_geturl(status, parsed)?;
        let mut waits = 0u32;
        let mut last_wait = 0i64;
        loop {
            match outcome {
                GetUrlOutcome::Url(url) => return Ok(finish_spec(link, url, &file_id)),
                GetUrlOutcome::CaptchaRequired => {
                    return Err(request_captcha_error(link, cx, &api_base_url).await?);
                }
                GetUrlOutcome::CaptchaInvalid => {
                    link.properties.remove(CAPTCHA_RESPONSE_PROP);
                    return Err(PluginError::captcha_required("keep2share captcha rejected"));
                }
                GetUrlOutcome::RecaptchaRequired => {
                    return Err(PluginError::captcha_required(
                        "keep2share recaptcha required",
                    ));
                }
                GetUrlOutcome::Wait {
                    key,
                    time_wait_secs,
                } => {
                    if waits >= 4 {
                        return Err(PluginError::ip_blocked("keep2share download limit reached")
                            .with_wait(Duration::from_secs(last_wait.max(0) as u64)));
                    }
                    if time_wait_secs > 180 {
                        return Err(PluginError::ip_blocked("keep2share download limit reached")
                            .with_wait(Duration::from_secs(time_wait_secs.max(0) as u64)));
                    }
                    if time_wait_secs > 0 {
                        tokio::time::sleep(Duration::from_secs(time_wait_secs as u64)).await;
                    }
                    last_wait = time_wait_secs;
                    waits += 1;
                    let mut body = Map::new();
                    body.insert("file_id".to_string(), Value::String(file_id.clone()));
                    if let Some(referrer) = &referrer {
                        body.insert("url_referrer".to_string(), Value::String(referrer.clone()));
                    }
                    body.insert("free_download_key".to_string(), Value::String(key));
                    let (status, parsed) =
                        post_json(cx, geturl_url.clone(), &Value::Object(body)).await?;
                    outcome = parse_geturl(status, parsed)?;
                }
            }
        }
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.handle_free(link, cx).await
    }

    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{assert_manifest_valid, FixtureResponse, PluginTestHarness};
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const FILE_URL: &str = "https://k2s.cc/file/aaaaaaaaaaaaa/demo.zip";
    const STATUS_URL: &str = "https://k2s.cc/api/v2/getfilestatus";
    const GETURL_URL: &str = "https://k2s.cc/api/v2/geturl";
    const CAPTCHA_URL: &str = "https://k2s.cc/api/v2/requestcaptcha";

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(
            PluginId::hoster(KEEP2SHARE_HOST_ID),
            PluginEnvironment::Download,
        )
    }

    fn status_body() -> String {
        json!({
            "status": "success",
            "code": 200,
            "name": "demo.zip",
            "size": 1234,
            "is_available": true,
            "isDeleted": false,
            "is_folder": false,
            "access": "public",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "video_info": {
                "duration": 12,
                "width": 640,
                "height": 360,
                "format": "MP4"
            }
        })
        .to_string()
    }

    fn geturl_ok_body() -> String {
        json!({
            "status": "success",
            "code": 200,
            "url": "https://prx-1.keep2share.cc/a/file?temp_url_sig=x&name=demo.zip"
        })
        .to_string()
    }

    fn recorded_body(harness: &PluginTestHarness, index: usize) -> Value {
        let recorded = harness.recorded();
        let body = recorded[index].body.as_ref().expect("request body");
        serde_json::from_slice(body).expect("json body")
    }

    #[test]
    fn manifest_validates_and_matches_supported_domains() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("k2s.cc"));
        for domain in DOMAINS {
            assert!(validated.matches_host(domain), "should match host {domain}");
            assert!(
                validated.matches_host(&format!("www.{domain}")),
                "should match host www.{domain}"
            );
            let raw = format!("https://{domain}/file/aaaaaaaaaaaaa/demo.zip");
            assert!(
                validated.matches_url(&Url::parse(&raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://www.k2s.cc/file/aaaaaaaaaaaaa/demo.zip",
            "https://k2s.cc/preview/aaaaaaaaaaaaa",
            "https://k2s.cc/f/info/aaaaaaaaaaaaa/demo.zip",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://k2s.cc/folder/aaaaaaaaaaaaa",
            "https://example.com/file/aaaaaaaaaaaaa/demo.zip",
            "https://k2s.cc/file/",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should not match {raw}"
            );
        }
        let registry = crate::registry();
        for domain in DOMAINS {
            let url =
                Url::parse(&format!("https://{domain}/file/aaaaaaaaaaaaa/demo.zip")).expect("url");
            let plugin = registry
                .host_plugin_for(&url)
                .expect("host plugin for domain");
            assert_eq!(plugin.id(), &PluginId::hoster(KEEP2SHARE_HOST_ID));
        }
    }

    #[tokio::test]
    async fn check_link_reads_file_status_and_sets_metadata() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        let plugin = Keep2ShareCc::new();
        let mut link = harness.link(FILE_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "demo.zip");
        assert_eq!(link.final_filename.as_deref(), Some("demo.zip"));
        assert_eq!(link.size, Some(1234));
        assert_eq!(
            link.hash_info,
            Some(HashInfo {
                kind: HashKind::Md5,
                hex: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
                trustworthy: true,
                forced: false,
            })
        );
        assert_eq!(
            link.properties.get("access"),
            Some(&Value::String("public".to_string()))
        );
        assert_eq!(link.properties.get("video_duration"), Some(&json!(12)));
        assert_eq!(link.properties.get("video_width"), Some(&json!(640)));
        assert_eq!(link.properties.get("video_height"), Some(&json!(360)));
        assert_eq!(
            link.properties.get("video_format"),
            Some(&Value::String("MP4".to_string()))
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 1);
        let body = recorded[0].body.as_ref().expect("request body");
        assert_eq!(
            std::str::from_utf8(body).expect("utf8"),
            r#"{"id":"aaaaaaaaaaaaa"}"#
        );
        assert_eq!(recorded[0].header("content-type"), Some("application/json"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn check_link_maps_offline_private_and_uncheckable() {
        let plugin = Keep2ShareCc::new();

        let offline = new_harness();
        offline.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(
                &json!({"status": "error", "errorCode": 20, "message": "File not found"})
                    .to_string(),
            ),
        );
        let mut link = offline.link(FILE_URL);
        let availability = offline
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Offline);
        assert_eq!(link.availability, Availability::Offline);
        offline.assert_all_consumed();

        let http_private = new_harness();
        http_private.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::new(403).text("{}"),
        );
        let mut link = http_private.link(FILE_URL);
        let availability = http_private
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(
            link.properties.get("access"),
            Some(&Value::String("private".to_string()))
        );
        http_private.assert_all_consumed();

        let code_private = new_harness();
        code_private.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(
                &json!({"status": "error", "errorCode": 10, "message": "Private file"}).to_string(),
            ),
        );
        let mut link = code_private.link(FILE_URL);
        let availability = code_private
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(
            link.properties.get("access"),
            Some(&Value::String("private".to_string()))
        );
        code_private.assert_all_consumed();

        let malformed = new_harness();
        malformed.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text("<html>not json</html>"),
        );
        let mut link = malformed.link(FILE_URL);
        let availability = malformed
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(link.availability, Availability::Uncheckable);
        malformed.assert_all_consumed();

        let uppercase = new_harness();
        uppercase.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        let mut link = uppercase.link("https://k2s.cc/file/AAAAAAAAAAAAA/demo.zip");
        let availability = uppercase
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        let recorded = uppercase.recorded();
        let body = recorded[0].body.as_ref().expect("request body");
        assert_eq!(
            std::str::from_utf8(body).expect("utf8"),
            r#"{"id":"aaaaaaaaaaaaa"}"#
        );
        uppercase.assert_all_consumed();

        let property_id = new_harness();
        property_id.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        let mut link = property_id.link(FILE_URL);
        link.properties.insert(
            "fileID".to_string(),
            Value::String("bbbbbbbbbbbbb".to_string()),
        );
        let availability = property_id
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        let recorded = property_id.recorded();
        let body = recorded[0].body.as_ref().expect("request body");
        assert_eq!(
            std::str::from_utf8(body).expect("utf8"),
            r#"{"id":"bbbbbbbbbbbbb"}"#
        );
        property_id.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_returns_spec_from_geturl() {
        let harness = new_harness();
        harness.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        harness.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(&geturl_ok_body()),
        );
        let plugin = Keep2ShareCc::new();
        let mut link = harness.link("https://k2s.cc/file/aaaaaaaaaaaaa/demo.zip?site=ref.test");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(
            spec.url,
            "https://prx-1.keep2share.cc/a/file?temp_url_sig=x&name=demo.zip"
        );
        assert_eq!(spec.filename.as_deref(), Some("demo.zip"));
        assert_eq!(spec.size, Some(1234));
        assert!(spec.headers.is_empty());
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(link.availability, Availability::Online);
        let body = recorded_body(&harness, 1);
        assert_eq!(body["file_id"], "aaaaaaaaaaaaa");
        assert_eq!(body["url_referrer"], "ref.test");
        let obj = body.as_object().expect("object");
        assert!(!obj.contains_key("captcha_challenge"));
        assert!(!obj.contains_key("captcha_response"));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_requests_captcha_and_completes_with_supplied_response() {
        let plugin = Keep2ShareCc::new();
        let harness = new_harness();
        harness.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        harness.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(
                &json!({"status": "error", "errorCode": 30, "message": "Captcha required"})
                    .to_string(),
            ),
        );
        harness.expect(
            Method::Post,
            CAPTCHA_URL,
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "code": 200,
                    "challenge": "ch1",
                    "captcha_url": "http://k2s.cc/api/v2/reCaptcha.html?id=ch1"
                })
                .to_string(),
            ),
        );
        let mut link = harness.link(FILE_URL);
        let error = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("captcha required");
        assert_eq!(error.kind, PluginErrorKind::CaptchaRequired);
        assert!(error
            .message
            .contains("https://k2s.cc/api/v2/reCaptcha.html?id=ch1"));
        assert_eq!(
            link.properties.get(CAPTCHA_CHALLENGE_PROP),
            Some(&Value::String("ch1".to_string()))
        );
        assert_eq!(
            link.properties.get(CAPTCHA_URL_PROP),
            Some(&Value::String(
                "https://k2s.cc/api/v2/reCaptcha.html?id=ch1".to_string()
            ))
        );
        assert!(!link.properties.contains_key(CAPTCHA_RESPONSE_PROP));
        harness.assert_all_consumed();

        link.properties.insert(
            CAPTCHA_RESPONSE_PROP.to_string(),
            Value::String("1234".to_string()),
        );
        let second = new_harness();
        second.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        second.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(&geturl_ok_body()),
        );
        let spec = second
            .handle(&plugin, &mut link, None)
            .await
            .expect("second handle");
        assert_eq!(
            spec.url,
            "https://prx-1.keep2share.cc/a/file?temp_url_sig=x&name=demo.zip"
        );
        let body = recorded_body(&second, 1);
        assert_eq!(body["captcha_challenge"], "ch1");
        assert_eq!(body["captcha_response"], "1234");
        second.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_waits_for_free_download_key() {
        let plugin = Keep2ShareCc::new();
        let harness = new_harness();
        harness.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        harness.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "code": 200,
                    "free_download_key": "key1",
                    "time_wait": 0
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(&geturl_ok_body()),
        );
        let mut link = harness.link(FILE_URL);
        link.properties.insert(
            CAPTCHA_CHALLENGE_PROP.to_string(),
            Value::String("ch1".to_string()),
        );
        link.properties.insert(
            CAPTCHA_RESPONSE_PROP.to_string(),
            Value::String("1234".to_string()),
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("spec");
        assert_eq!(
            spec.url,
            "https://prx-1.keep2share.cc/a/file?temp_url_sig=x&name=demo.zip"
        );
        let body = recorded_body(&harness, 2);
        assert_eq!(body["free_download_key"], "key1");
        let obj = body.as_object().expect("object");
        assert!(!obj.contains_key("captcha_challenge"));
        assert!(!obj.contains_key("captcha_response"));
        harness.assert_all_consumed();

        let too_long = new_harness();
        too_long.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        too_long.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "code": 200,
                    "free_download_key": "key1",
                    "time_wait": 181
                })
                .to_string(),
            ),
        );
        let mut link = too_long.link(FILE_URL);
        let error = too_long
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("long wait");
        assert_eq!(error.kind, PluginErrorKind::IpBlocked);
        assert_eq!(error.wait, Some(Duration::from_secs(181)));
        assert_eq!(too_long.recorded().len(), 2);
        too_long.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_free_rejects_premium_private_offline_and_invalid_captcha() {
        let plugin = Keep2ShareCc::new();

        let premium = new_harness();
        premium.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "code": 200,
                    "name": "demo.zip",
                    "size": 1234,
                    "is_available": true,
                    "isDeleted": false,
                    "is_folder": false,
                    "access": "premium"
                })
                .to_string(),
            ),
        );
        let mut link = premium.link(FILE_URL);
        let error = premium
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("premium");
        assert_eq!(error.kind, PluginErrorKind::PremiumOnly);
        assert_eq!(premium.recorded().len(), 1);
        premium.assert_all_consumed();

        let private = new_harness();
        private.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(
                &json!({
                    "status": "success",
                    "code": 200,
                    "name": "demo.zip",
                    "size": 1234,
                    "is_available": true,
                    "isDeleted": false,
                    "is_folder": false,
                    "access": "private"
                })
                .to_string(),
            ),
        );
        let mut link = private.link(FILE_URL);
        let error = private
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("private");
        assert_eq!(error.kind, PluginErrorKind::AccountRequired);
        assert_eq!(private.recorded().len(), 1);
        private.assert_all_consumed();

        let offline = new_harness();
        offline.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(
                &json!({"status": "error", "errorCode": 20, "message": "File not found"})
                    .to_string(),
            ),
        );
        let mut link = offline.link(FILE_URL);
        let error = offline
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("offline");
        assert_eq!(error.kind, PluginErrorKind::FileNotFound);
        assert_eq!(offline.recorded().len(), 1);
        offline.assert_all_consumed();

        let invalid_captcha = new_harness();
        invalid_captcha.expect(
            Method::Post,
            STATUS_URL,
            FixtureResponse::ok().text(&status_body()),
        );
        invalid_captcha.expect(
            Method::Post,
            GETURL_URL,
            FixtureResponse::ok().text(
                &json!({"status": "error", "errorCode": 31, "message": "Captcha invalid"})
                    .to_string(),
            ),
        );
        let mut link = invalid_captcha.link(FILE_URL);
        link.properties.insert(
            CAPTCHA_CHALLENGE_PROP.to_string(),
            Value::String("ch1".to_string()),
        );
        link.properties.insert(
            CAPTCHA_RESPONSE_PROP.to_string(),
            Value::String("1234".to_string()),
        );
        let error = invalid_captcha
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("invalid captcha");
        assert_eq!(error.kind, PluginErrorKind::CaptchaRequired);
        assert_eq!(error.message, "keep2share captcha rejected");
        assert!(!link.properties.contains_key(CAPTCHA_RESPONSE_PROP));
        invalid_captcha.assert_all_consumed();
    }
}
