//! `PixivNet` host plugin (`jd/plugins/hoster/PixivNet.java`).
//!
//! Artwork and direct image links resolve through the public `/ajax/illust/{id}` API, with
//! optional cookie accounts preferring the original image. Ugoira artworks download their ZIP,
//! and ugoira meta endpoints download the JSON. Cookie login is validated against `/en`.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{url_file_name, AccountInfo, AccountType, Availability, DownloadLink, PluginId};
use rd_http::{BrowserProfile, RequestSpec};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, DownloadableSpec, HostPlugin, PluginContext,
    PluginError, PluginErrorKind, PluginFeatures, PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::hosters::common::{body_text, hoster_manifest, parse_json, send, value_as_i64};
use crate::http_util::plugin_profile;

pub const PIXIV_ID: &str = "hoster:pixiv.net";
pub const PIXIV_NAME: &str = "PixivNet";

const REFERER: &str = "https://www.pixiv.net/";
const AJAX_ILLUST: &str = "https://www.pixiv.net/ajax/illust/";
const EN_HOME: &str = "https://www.pixiv.net/en";

static MASTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"_master\d+").expect("pixiv master regex is valid"));
static RESIZE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/c/\d+x\d+/").expect("pixiv resize regex is valid"));
static LOGIN_YES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)login\s*:\s*'yes'").expect("pixiv login regex is valid"));
static PIXIV_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"pixivId"\s*:\s*"?(\d+)"?"#).expect("pixiv id regex is valid")
});

/// `plugin_profile()` rejects 401 as an HTTP auth challenge; pixiv maps it explicitly.
fn pixiv_profile() -> BrowserProfile {
    let mut profile = plugin_profile();
    profile.allow_status(401);
    profile
}

pub fn manifest() -> PluginManifest {
    hoster_manifest(
        PIXIV_ID,
        PIXIV_NAME,
        &["pixiv.net", "www.pixiv.net", "i.pximg.net"],
        &[
            r"(?i)^https?://(?:www\.)?pixiv\.net/(?:[a-z]{2}/)?artworks/\d+",
            r"(?i)^https?://(?:www\.)?pixiv\.net/member_illust\.php\?(?:.*&)?illust_id=\d+",
            r"(?i)^https?://(?:www\.)?pixiv\.net/ajax/illust/\d+/ugoira_meta",
            r"(?i)^https?://i\.pximg\.net/",
            r"(?i)^decryptedpixivnet://",
        ],
        PluginFeatures::IMAGE_GALLERY | PluginFeatures::COOKIE_LOGIN_OPTIONAL,
    )
}

enum Target {
    Artwork(String),
    Image(Url),
    UgoiraMeta(String),
    Unsupported,
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn parse_target(raw: &str) -> Target {
    let trimmed = raw.trim();
    let normalized = trimmed
        .strip_prefix("decryptedpixivnet://")
        .map(|rest| format!("https://{rest}"))
        .unwrap_or_else(|| trimmed.to_string());
    let Ok(mut url) = Url::parse(&normalized) else {
        return Target::Unsupported;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Target::Unsupported;
    }
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return Target::Unsupported;
    };
    match host.as_str() {
        "pixiv.net" | "www.pixiv.net" => {
            let segments: Vec<&str> = url
                .path_segments()
                .map(|segments| segments.filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            if let [ajax, illust, id, ugoira_meta] = segments.as_slice() {
                if *ajax == "ajax"
                    && *illust == "illust"
                    && *ugoira_meta == "ugoira_meta"
                    && is_digits(id)
                {
                    return Target::UgoiraMeta((*id).to_string());
                }
            }
            for pair in segments.windows(2) {
                if pair[0] == "artworks" && is_digits(pair[1]) {
                    return Target::Artwork(pair[1].to_string());
                }
            }
            if segments.last() == Some(&"member_illust.php") {
                if let Some(id) = url
                    .query_pairs()
                    .find(|(key, value)| key == "illust_id" && is_digits(value))
                    .map(|(_, value)| value.into_owned())
                {
                    return Target::Artwork(id);
                }
            }
            Target::Unsupported
        }
        "i.pximg.net" => {
            if url.scheme() != "https" {
                if url.set_scheme("https").is_err() {
                    return Target::Unsupported;
                }
            }
            Target::Image(url)
        }
        _ => Target::Unsupported,
    }
}

struct ImageProbe {
    status: u16,
    size: Option<i64>,
    downloadable: bool,
}

async fn get_json(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: &str,
) -> Result<(Value, usize), PluginError> {
    let parsed = Url::parse(url).map_err(|_| PluginError::defect("pixiv: invalid api url"))?;
    let spec = RequestSpec::get(parsed)
        .header("Accept", "application/json")
        .header("Referer", REFERER);
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    if !(200..=299).contains(&status) {
        return Err(match status {
            404 | 410 => PluginError::file_not_found("pixiv: content not found"),
            401 => PluginError::account_required("pixiv: login required"),
            _ => PluginError::temp_unavailable(format!("pixiv: http {status}")),
        });
    }
    let body = body_text(cx, response).await?;
    let len = body.len();
    let parsed = parse_json("pixiv", &body)?;
    if parsed.get("error").and_then(Value::as_bool) == Some(true) {
        return Err(PluginError::file_not_found("pixiv: content not found"));
    }
    Ok((parsed, len))
}

async fn probe_image(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: &str,
) -> Result<ImageProbe, PluginError> {
    let parsed = Url::parse(url).map_err(|_| PluginError::defect("pixiv: invalid image url"))?;
    let spec = RequestSpec::head(parsed)
        .header("Referer", REFERER)
        .header("Accept", "*/*");
    let response = send(cx, profile, spec).await?;
    let status = response.status;
    let size = response
        .content_length()
        .and_then(|n| i64::try_from(n).ok());
    let content_type = response
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let downloadable = matches!(status, 200 | 206)
        && !content_type.contains("text/html")
        && !content_type.contains("application/json");
    Ok(ImageProbe {
        status,
        size,
        downloadable,
    })
}

async fn try_image(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: &str,
) -> Result<Option<ImageProbe>, PluginError> {
    let probe = probe_image(cx, profile, url).await?;
    Ok(probe.downloadable.then_some(probe))
}

async fn require_image(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    url: &str,
) -> Result<Option<i64>, PluginError> {
    let probe = probe_image(cx, profile, url).await?;
    if probe.downloadable {
        return Ok(probe.size);
    }
    Err(match probe.status {
        404 | 410 => PluginError::file_not_found("pixiv: image not found"),
        status => PluginError::temp_unavailable(format!("pixiv: image http {status}")),
    })
}

fn original_candidate(master_url: &str) -> String {
    let replaced = master_url.replacen("/img-master/", "/img-original/", 1);
    let replaced = match MASTER_RE.find(&replaced) {
        Some(found) => format!("{}{}", &replaced[..found.start()], &replaced[found.end()..]),
        None => replaced,
    };
    RESIZE_RE.replacen(&replaced, 1, "/").into_owned()
}

fn url_extension(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let name = parsed.path().rsplit('/').next()?;
    let (_, ext) = name.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn file_extension(name: &str) -> Option<String> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let (_, ext) = base.rsplit_once('.')?;
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn replace_extension(name: &str, ext: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, _)) => format!("{}{stem}.{ext}", &name[..name.len() - base.len()]),
        None => format!("{name}.{ext}"),
    }
}

fn swap_image_extension(url: &str) -> Option<String> {
    let mut parsed = Url::parse(url).ok()?;
    let swapped = match url_extension(url)?.as_str() {
        "jpg" | "jpeg" => "png",
        "png" => "jpg",
        _ => return None,
    };
    let path = replace_extension(parsed.path(), swapped);
    parsed.set_path(&path);
    Some(parsed.to_string())
}

struct Resolved {
    url: String,
    filename: String,
    size: Option<i64>,
}

async fn resolve_target(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    target: &Target,
    has_account: bool,
    existing_name: &str,
) -> Result<Resolved, PluginError> {
    match target {
        Target::Artwork(id) => {
            let (json, _) = get_json(cx, profile, &format!("{AJAX_ILLUST}{id}")).await?;
            let body = json
                .get("body")
                .and_then(Value::as_object)
                .ok_or_else(|| PluginError::defect("pixiv: invalid artwork response"))?;
            if body.get("illustType").and_then(value_as_i64).unwrap_or(0) == 2 {
                let (meta, _) = get_json(
                    cx,
                    profile,
                    &format!("{AJAX_ILLUST}{id}/ugoira_meta?lang=en"),
                )
                .await?;
                let original = meta
                    .get("body")
                    .and_then(|value| value.get("originalSrc"))
                    .or_else(|| meta.get("originalSrc"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| PluginError::file_not_found("pixiv: ugoira zip not found"))?;
                return Ok(Resolved {
                    url: original.to_string(),
                    filename: format!("{id}_ugoira.zip"),
                    size: None,
                });
            }
            let urls = body.get("urls").and_then(Value::as_object);
            let regular = urls
                .and_then(|urls| urls.get("regular"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty());
            let original = urls
                .and_then(|urls| urls.get("original"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty());
            let (chosen, size) = if has_account {
                match (original, regular) {
                    (Some(original), regular) => match try_image(cx, profile, original).await? {
                        Some(probe) => (original.to_string(), probe.size),
                        None => match regular {
                            Some(regular) => (
                                regular.to_string(),
                                require_image(cx, profile, regular).await?,
                            ),
                            None => (
                                original.to_string(),
                                require_image(cx, profile, original).await?,
                            ),
                        },
                    },
                    (None, Some(regular)) => (
                        regular.to_string(),
                        require_image(cx, profile, regular).await?,
                    ),
                    (None, None) => {
                        return Err(PluginError::file_not_found(
                            "pixiv: artwork image unavailable",
                        ))
                    }
                }
            } else {
                match regular {
                    Some(regular) => (
                        regular.to_string(),
                        require_image(cx, profile, regular).await?,
                    ),
                    None => {
                        return Err(PluginError::account_required(
                            "pixiv: login required for this artwork",
                        ))
                    }
                }
            };
            let ext = url_extension(&chosen).unwrap_or_else(|| "jpg".to_string());
            Ok(Resolved {
                url: chosen,
                filename: format!("{id}_p0.{ext}"),
                size,
            })
        }
        Target::Image(url) => {
            let raw = url.to_string();
            let (chosen, size) = if has_account {
                let candidate = original_candidate(&raw);
                let mut chosen = None;
                if candidate != raw {
                    if let Some(probe) = try_image(cx, profile, &candidate).await? {
                        chosen = Some((candidate.clone(), probe.size));
                    } else if let Some(swapped) = swap_image_extension(&candidate) {
                        if let Some(probe) = try_image(cx, profile, &swapped).await? {
                            chosen = Some((swapped, probe.size));
                        }
                    }
                }
                match chosen {
                    Some(chosen) => chosen,
                    None => (raw.clone(), require_image(cx, profile, &raw).await?),
                }
            } else {
                (raw.clone(), require_image(cx, profile, &raw).await?)
            };
            let filename = if existing_name.trim().is_empty() {
                url_file_name(&chosen).unwrap_or_else(|| "pixiv_image".to_string())
            } else {
                match url_extension(&chosen) {
                    Some(ext) if Some(&ext) != file_extension(existing_name).as_ref() => {
                        replace_extension(existing_name, &ext)
                    }
                    _ => existing_name.to_string(),
                }
            };
            Ok(Resolved {
                url: chosen,
                filename,
                size,
            })
        }
        Target::UgoiraMeta(id) => {
            let request_url = format!("{AJAX_ILLUST}{id}/ugoira_meta?lang=en");
            let (json, len) = get_json(cx, profile, &request_url).await?;
            if !json.get("body").is_some_and(Value::is_object) {
                return Err(PluginError::defect("pixiv: invalid ugoira meta response"));
            }
            Ok(Resolved {
                url: request_url,
                filename: format!("{id}.json"),
                size: (len > 0).then_some(len as i64),
            })
        }
        Target::Unsupported => Err(PluginError::defect("pixiv: unsupported url")),
    }
}

fn download_spec(link: &mut DownloadLink, resolved: Resolved) -> DownloadableSpec {
    link.name = resolved.filename.clone();
    link.final_filename = Some(resolved.filename.clone());
    link.size = resolved.size;
    link.availability = Availability::Online;
    link.resumeable = Some(true);
    DownloadableSpec {
        url: resolved.url,
        headers: vec![("Referer".to_string(), REFERER.to_string())],
        filename: Some(resolved.filename),
        size: resolved.size,
        resumeable: true,
        max_chunks: 1,
        range_supported: None,
        hash_info: link.hash_info.clone(),
        traffic_required: None,
    }
}

/// `PixivNet` hoster.
pub struct PixivNet {
    id: PluginId,
}

impl Default for PixivNet {
    fn default() -> Self {
        Self::new()
    }
}

impl PixivNet {
    pub fn new() -> Self {
        Self {
            id: PluginId::hoster("pixiv.net"),
        }
    }
}

#[async_trait]
impl HostPlugin for PixivNet {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::IMAGE_GALLERY | PluginFeatures::COOKIE_LOGIN_OPTIONAL
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let target = parse_target(&link.url);
        if matches!(target, Target::Unsupported) {
            link.availability = Availability::Uncheckable;
            return Ok(Availability::Uncheckable);
        }
        let mut profile = pixiv_profile();
        match resolve_target(cx, &mut profile, &target, account.is_some(), &link.name).await {
            Ok(resolved) => {
                link.name = resolved.filename.clone();
                link.final_filename = Some(resolved.filename.clone());
                link.size = resolved.size;
                link.properties
                    .insert("directurl".to_string(), Value::String(resolved.url.clone()));
                link.availability = Availability::Online;
                Ok(Availability::Online)
            }
            Err(err) => match err.kind {
                PluginErrorKind::FileNotFound | PluginErrorKind::Offline => {
                    link.availability = Availability::Offline;
                    Ok(Availability::Offline)
                }
                PluginErrorKind::AccountRequired | PluginErrorKind::Stopped => Err(err),
                _ => {
                    link.availability = Availability::Uncheckable;
                    Ok(Availability::Uncheckable)
                }
            },
        }
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let target = parse_target(&link.url);
        if matches!(target, Target::Unsupported) {
            return Err(PluginError::defect("pixiv: unsupported url"));
        }
        let cached = link
            .properties
            .remove("directurl")
            .and_then(|value| value.as_str().map(str::to_string))
            .filter(|value| !value.trim().is_empty());
        let resolved = match cached {
            Some(url) => {
                let filename = match link.final_filename.clone() {
                    Some(name) if !name.is_empty() => name,
                    _ if !link.name.is_empty() => link.name.clone(),
                    _ => url_file_name(&url).unwrap_or_else(|| "pixiv_image".to_string()),
                };
                Resolved {
                    url,
                    filename,
                    size: link.size,
                }
            }
            None => {
                let mut profile = pixiv_profile();
                resolve_target(cx, &mut profile, &target, false, &link.name).await?
            }
        };
        Ok(download_spec(link, resolved))
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        link.properties.remove("directurl");
        let target = parse_target(&link.url);
        if matches!(target, Target::Unsupported) {
            return Err(PluginError::defect("pixiv: unsupported url"));
        }
        let mut profile = pixiv_profile();
        let resolved = resolve_target(cx, &mut profile, &target, true, &link.name).await?;
        Ok(download_spec(link, resolved))
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        if login.cookies.is_empty() {
            return Err(PluginError::account_invalid("pixiv: cookie login required"));
        }
        let mut profile = pixiv_profile();
        profile.cookies = login.cookies.clone();
        let home =
            Url::parse(EN_HOME).map_err(|_| PluginError::defect("pixiv: invalid home url"))?;
        let spec = RequestSpec::get(home).header("Accept", "text/html,application/xhtml+xml");
        let response = send(cx, &mut profile, spec).await?;
        let status = response.status;
        if !(200..=299).contains(&status) {
            return Err(if status >= 500 {
                PluginError::temp_unavailable(format!("pixiv: http {status}"))
            } else {
                PluginError::account_invalid(format!("pixiv: http {status}"))
            });
        }
        let body = body_text(cx, response).await?;
        let logged_in = LOGIN_YES_RE.is_match(&body);
        let pixiv_id = PIXIV_ID_RE.captures(&body).map(|caps| caps[1].to_string());
        if !logged_in && pixiv_id.is_none() {
            return Err(PluginError::account_invalid("pixiv: cookie login invalid"));
        }
        let mut properties = login.account.properties.clone();
        if let Some(id) = pixiv_id {
            properties.insert("pixivId".to_string(), Value::String(id));
        }
        Ok(AccountLoginResult {
            info: AccountInfo {
                hoster: "pixiv.net".to_string(),
                account_type: AccountType::Free,
                valid: true,
                max_simultaneous_downloads: None,
                concurrent_use_possible: true,
                ..Default::default()
            },
            cookies: Some(profile.cookies.clone()),
            properties,
        })
    }
}

#[cfg(test)]
mod tests {
    use rd_core::{AccountId, AccountType};
    use rd_http::{Cookie, CookieJar, Method};
    use rd_plugin_api::testkit::{
        assert_manifest_valid, assert_matcher_table, FixtureResponse, PluginTestHarness,
    };
    use rd_plugin_api::{PluginEnvironment, PluginErrorKind};

    use super::*;

    const ARTWORK_URL: &str = "https://www.pixiv.net/en/artworks/153937859";
    const ARTWORK_API: &str = "https://www.pixiv.net/ajax/illust/153937859";
    const REGULAR_URL: &str =
        "https://i.pximg.net/img-master/img/2026/12/31/00/00/34/153937859_p0_master1200.jpg";
    const ORIGINAL_URL: &str =
        "https://i.pximg.net/img-original/img/2026/12/31/00/00/34/153937859_p0.png";

    fn new_harness() -> PluginTestHarness {
        PluginTestHarness::new(PluginId::hoster("pixiv.net"), PluginEnvironment::LinkCheck)
    }

    fn artwork_json(regular: Value, original: Value) -> String {
        serde_json::json!({
            "error": false,
            "body": {
                "illustType": 0,
                "pageCount": 1,
                "urls": {"regular": regular, "original": original}
            }
        })
        .to_string()
    }

    fn account() -> AccountHandle {
        AccountHandle::new(AccountId(1), "pixiv.net", "user", AccountType::Free)
    }

    fn image_head(content_type: &str, length: i64) -> FixtureResponse {
        FixtureResponse::ok()
            .header("Content-Type", content_type)
            .header("Content-Length", length.to_string())
    }

    #[test]
    fn manifest_validates_and_registry_routes_pixiv_urls() {
        let validated = assert_manifest_valid(&manifest());
        assert_eq!(validated.id, PluginId::hoster("pixiv.net"));
        assert_eq!(manifest().name, PIXIV_NAME);
        assert_eq!(
            validated.features,
            PluginFeatures::IMAGE_GALLERY | PluginFeatures::COOKIE_LOGIN_OPTIONAL
        );
        for host in ["pixiv.net", "www.pixiv.net", "i.pximg.net"] {
            assert!(validated.matches_host(host), "should match host {host}");
        }
        for raw in [
            "https://www.pixiv.net/artworks/123",
            "https://pixiv.net/en/artworks/123",
            "https://www.pixiv.net/member_illust.php?mode=manga&illust_id=123",
            "https://www.pixiv.net/ajax/illust/123/ugoira_meta",
            "https://i.pximg.net/img-master/a.jpg",
            "https://www.pixiv.net/ja/artworks/123",
        ] {
            assert!(
                validated.matches_url(&Url::parse(raw).expect("url")),
                "should match {raw}"
            );
        }
        for raw in [
            "https://www.pixiv.net/artworks/abc",
            "https://www.pixiv.net/novel/show.php?id=1",
            "https://sketch.pixiv.net/@a",
        ] {
            assert!(
                !validated.matches_url(&Url::parse(raw).expect("url")),
                "should reject {raw}"
            );
        }
        assert!(validated.matches_url(
            &Url::parse("decryptedpixivnet://i.pximg.net/img-master/a.jpg").expect("url")
        ));
        match parse_target("decryptedpixivnet://i.pximg.net/img-master/a.jpg") {
            Target::Image(url) => {
                assert_eq!(url.as_str(), "https://i.pximg.net/img-master/a.jpg")
            }
            _ => panic!("expected image target"),
        }

        let registry = crate::registry();
        assert!(registry
            .host_plugin_by_id(&PluginId::hoster("pixiv.net"))
            .is_some());
        assert_matcher_table(
            &registry,
            &[
                ("https://www.pixiv.net/artworks/123", "hoster:pixiv.net"),
                ("https://pixiv.net/en/artworks/123", "hoster:pixiv.net"),
                (
                    "https://www.pixiv.net/member_illust.php?mode=manga&illust_id=123",
                    "hoster:pixiv.net",
                ),
                (
                    "https://www.pixiv.net/ajax/illust/123/ugoira_meta",
                    "hoster:pixiv.net",
                ),
                ("https://i.pximg.net/img-master/a.jpg", "hoster:pixiv.net"),
            ],
        );
    }

    #[tokio::test]
    async fn artwork_check_link_and_handle_free_use_cached_regular_url() {
        let harness = new_harness();
        harness.expect(
            Method::Get,
            ARTWORK_API,
            FixtureResponse::ok().text(&artwork_json(
                Value::String(REGULAR_URL.to_string()),
                Value::String(ORIGINAL_URL.to_string()),
            )),
        );
        harness.expect(Method::Head, REGULAR_URL, image_head("image/jpeg", 624916));
        let plugin = PixivNet::new();
        let mut link = harness.link(ARTWORK_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.availability, Availability::Online);
        assert_eq!(link.name, "153937859_p0.jpg");
        assert_eq!(link.final_filename.as_deref(), Some("153937859_p0.jpg"));
        assert_eq!(link.size, Some(624916));
        assert_eq!(
            link.properties.get("directurl"),
            Some(&Value::String(REGULAR_URL.to_string()))
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, REGULAR_URL);
        assert_eq!(spec.filename.as_deref(), Some("153937859_p0.jpg"));
        assert_eq!(spec.size, Some(624916));
        assert!(spec.resumeable);
        assert_eq!(spec.max_chunks, 1);
        assert_eq!(
            spec.headers,
            vec![("Referer".to_string(), "https://www.pixiv.net/".to_string())]
        );
        harness.assert_all_consumed();
        let methods: Vec<Method> = harness
            .recorded()
            .iter()
            .map(|request| request.method.clone())
            .collect();
        assert_eq!(methods, vec![Method::Get, Method::Head]);
    }

    #[tokio::test]
    async fn handle_free_without_check_rejects_offline_artwork() {
        let plugin = PixivNet::new();

        let http_error = new_harness();
        http_error.expect(Method::Get, ARTWORK_API, FixtureResponse::new(404));
        let mut link = http_error.link(ARTWORK_URL);
        let err = http_error
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("404 artwork");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        http_error.assert_all_consumed();

        let api_error = new_harness();
        api_error.expect(
            Method::Get,
            ARTWORK_API,
            FixtureResponse::ok().text(r#"{"error":true,"message":"not found"}"#),
        );
        let mut link = api_error.link(ARTWORK_URL);
        let err = api_error
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("api error artwork");
        assert_eq!(err.kind, PluginErrorKind::FileNotFound);
        api_error.assert_all_consumed();
    }

    #[tokio::test]
    async fn handle_premium_prefers_original_and_falls_back_to_regular() {
        let plugin = PixivNet::new();
        let account = account();

        let original = new_harness();
        original.expect(
            Method::Get,
            ARTWORK_API,
            FixtureResponse::ok().text(&artwork_json(
                Value::String(REGULAR_URL.to_string()),
                Value::String(ORIGINAL_URL.to_string()),
            )),
        );
        original.expect(Method::Head, ORIGINAL_URL, image_head("image/png", 853631));
        let mut link = original.link(ARTWORK_URL);
        let spec = original
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium original");
        assert_eq!(spec.url, ORIGINAL_URL);
        assert_eq!(spec.filename.as_deref(), Some("153937859_p0.png"));
        assert_eq!(spec.size, Some(853631));
        original.assert_all_consumed();

        let fallback = new_harness();
        fallback.expect(
            Method::Get,
            ARTWORK_API,
            FixtureResponse::ok().text(&artwork_json(
                Value::String(REGULAR_URL.to_string()),
                Value::String(ORIGINAL_URL.to_string()),
            )),
        );
        fallback.expect(Method::Head, ORIGINAL_URL, FixtureResponse::new(404));
        fallback.expect(Method::Head, REGULAR_URL, image_head("image/jpeg", 624916));
        let mut link = fallback.link(ARTWORK_URL);
        let spec = fallback
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium fallback");
        assert_eq!(spec.url, REGULAR_URL);
        assert_eq!(spec.filename.as_deref(), Some("153937859_p0.jpg"));
        assert_eq!(spec.size, Some(624916));
        fallback.assert_all_consumed();
    }

    #[tokio::test]
    async fn direct_pximg_upgrades_to_original_with_extension_swap() {
        const DECRYPTED: &str =
            "decryptedpixivnet://i.pximg.net/img-master/img/2026/12/31/00/00/34/153937859_p0_master1200.jpg";
        const ORIGINAL_JPG: &str =
            "https://i.pximg.net/img-original/img/2026/12/31/00/00/34/153937859_p0.jpg";
        const ORIGINAL_PNG: &str =
            "https://i.pximg.net/img-original/img/2026/12/31/00/00/34/153937859_p0.png";

        let plugin = PixivNet::new();
        let account = account();
        let premium = new_harness();
        premium.expect(Method::Head, ORIGINAL_JPG, FixtureResponse::new(404));
        premium.expect(Method::Head, ORIGINAL_PNG, image_head("image/png", 853631));
        let mut link = premium.link(DECRYPTED);
        let spec = premium
            .handle(&plugin, &mut link, Some(&account))
            .await
            .expect("premium pximg");
        assert_eq!(spec.url, ORIGINAL_PNG);
        assert_eq!(
            spec.filename.as_deref(),
            Some("153937859_p0_master1200.png")
        );
        premium.assert_all_consumed();

        let free = new_harness();
        free.expect(Method::Head, REGULAR_URL, image_head("image/jpeg", 624916));
        let mut link = free.link(DECRYPTED);
        let spec = free
            .handle(&plugin, &mut link, None)
            .await
            .expect("free pximg");
        assert_eq!(spec.url, REGULAR_URL);
        assert!(!spec.url.contains("decryptedpixivnet"));
        free.assert_all_consumed();
    }

    #[tokio::test]
    async fn ugoira_artwork_resolves_zip_filename() {
        const ZIP_URL: &str = "https://i.pximg.net/img-zip-ugoira/img/2026/a.zip";
        let harness = new_harness();
        harness.expect(
            Method::Get,
            "https://www.pixiv.net/ajax/illust/12345",
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "error": false,
                    "body": {"illustType": 2, "pageCount": 1, "urls": {}}
                })
                .to_string(),
            ),
        );
        harness.expect(
            Method::Get,
            "https://www.pixiv.net/ajax/illust/12345/ugoira_meta?lang=en",
            FixtureResponse::ok().text(
                &serde_json::json!({
                    "error": false,
                    "body": {"originalSrc": ZIP_URL}
                })
                .to_string(),
            ),
        );
        let plugin = PixivNet::new();
        let mut link = harness.link("https://www.pixiv.net/artworks/12345");
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "12345_ugoira.zip");
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(spec.url, ZIP_URL);
        assert_eq!(spec.filename.as_deref(), Some("12345_ugoira.zip"));
        harness.assert_all_consumed();
        let methods: Vec<Method> = harness
            .recorded()
            .iter()
            .map(|request| request.method.clone())
            .collect();
        assert_eq!(methods, vec![Method::Get, Method::Get]);
    }

    #[tokio::test]
    async fn ugoira_meta_url_downloads_json() {
        const BODY: &str = r#"{"error":false,"body":{"frames":[]}}"#;
        const META_URL: &str = "https://www.pixiv.net/ajax/illust/12345/ugoira_meta";
        let len = BODY.len() as i64;
        let harness = new_harness();
        harness.expect(
            Method::Get,
            "https://www.pixiv.net/ajax/illust/12345/ugoira_meta?lang=en",
            FixtureResponse::ok().text(BODY),
        );
        let plugin = PixivNet::new();
        let mut link = harness.link(META_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Online);
        assert_eq!(link.name, "12345.json");
        assert_eq!(link.size, Some(len));
        assert_eq!(
            link.properties.get("directurl"),
            Some(&Value::String(
                "https://www.pixiv.net/ajax/illust/12345/ugoira_meta?lang=en".to_string()
            ))
        );
        let spec = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect("handle");
        assert_eq!(
            spec.url,
            "https://www.pixiv.net/ajax/illust/12345/ugoira_meta?lang=en"
        );
        assert_eq!(spec.filename.as_deref(), Some("12345.json"));
        assert_eq!(spec.size, Some(len));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn artwork_login_required_without_regular_url() {
        let harness = new_harness();
        harness.always(
            Method::Get,
            ARTWORK_API,
            FixtureResponse::ok().text(&artwork_json(Value::Null, Value::Null)),
        );
        let plugin = PixivNet::new();
        let mut link = harness.link(ARTWORK_URL);
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("check requires account");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        let mut link = harness.link(ARTWORK_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("handle requires account");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
    }

    #[tokio::test]
    async fn unsupported_url_returns_uncheckable_and_defect() {
        const NOVEL_URL: &str = "https://www.pixiv.net/novel/show.php?id=1";
        let harness = new_harness();
        let plugin = PixivNet::new();
        let mut link = harness.link(NOVEL_URL);
        let availability = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect("check");
        assert_eq!(availability, Availability::Uncheckable);
        assert_eq!(link.availability, Availability::Uncheckable);
        let mut link = harness.link(NOVEL_URL);
        let err = harness
            .handle(&plugin, &mut link, None)
            .await
            .expect_err("unsupported handle");
        assert_eq!(err.kind, PluginErrorKind::PluginDefect);
        assert!(harness.recorded().is_empty());
    }

    fn login_input(cookies: CookieJar) -> AccountLogin {
        AccountLogin {
            account: AccountHandle::new(AccountId(1), "pixiv.net", "user", AccountType::Free),
            password: String::new().into(),
            cookies,
        }
    }

    #[tokio::test]
    async fn account_cookie_login_validates_session_and_reports_free() {
        let plugin = PixivNet::new();
        let harness = PluginTestHarness::new(
            PluginId::hoster("pixiv.net"),
            PluginEnvironment::AccountCheck,
        );

        let err = plugin
            .fetch_account_info(login_input(CookieJar::new()), &harness.context())
            .await
            .expect_err("missing cookies");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert!(harness.recorded().is_empty());

        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("PHPSESSID", "sess", "www.pixiv.net"));
        harness.expect(
            Method::Get,
            EN_HOME,
            FixtureResponse::ok().text(r#"<html><script>{"pixivId":"123456"}</script></html>"#),
        );
        let result = plugin
            .fetch_account_info(login_input(cookies.clone()), &harness.context())
            .await
            .expect("cookie login");
        assert_eq!(result.info.hoster, "pixiv.net");
        assert_eq!(result.info.account_type, AccountType::Free);
        assert!(result.info.valid);
        assert_eq!(result.info.traffic_left, None);
        assert_eq!(result.info.max_simultaneous_downloads, None);
        assert!(result.info.concurrent_use_possible);
        assert_eq!(
            result.properties.get("pixivId"),
            Some(&Value::String("123456".to_string()))
        );
        assert!(result
            .cookies
            .expect("cookies")
            .cookies()
            .iter()
            .any(|cookie| cookie.key == "PHPSESSID" && cookie.value == "sess"));
        assert_eq!(harness.recorded()[0].url.as_str(), EN_HOME);
        harness.assert_all_consumed();

        let invalid = PluginTestHarness::new(
            PluginId::hoster("pixiv.net"),
            PluginEnvironment::AccountCheck,
        );
        invalid.expect(
            Method::Get,
            EN_HOME,
            FixtureResponse::ok().text("<html>login: 'no'</html>"),
        );
        let err = plugin
            .fetch_account_info(login_input(cookies), &invalid.context())
            .await
            .expect_err("invalid login page");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        invalid.assert_all_consumed();
    }

    #[tokio::test]
    async fn http_401_maps_to_account_errors() {
        let plugin = PixivNet::new();
        let harness = new_harness();
        harness.expect(Method::Get, ARTWORK_API, FixtureResponse::new(401));
        let mut link = harness.link(ARTWORK_URL);
        let err = harness
            .check_link(&plugin, &mut link, None)
            .await
            .expect_err("401 artwork");
        assert_eq!(err.kind, PluginErrorKind::AccountRequired);
        harness.assert_all_consumed();

        let invalid = PluginTestHarness::new(
            PluginId::hoster("pixiv.net"),
            PluginEnvironment::AccountCheck,
        );
        invalid.expect(Method::Get, EN_HOME, FixtureResponse::new(401));
        let mut cookies = CookieJar::new();
        cookies.store(Cookie::new("PHPSESSID", "sess", "www.pixiv.net"));
        let err = plugin
            .fetch_account_info(login_input(cookies), &invalid.context())
            .await
            .expect_err("401 account check");
        assert_eq!(err.kind, PluginErrorKind::AccountInvalid);
        assert_eq!(invalid.recorded().len(), 1);
        invalid.assert_all_consumed();
    }
}
