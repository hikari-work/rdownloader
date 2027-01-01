//! Hand-ported hooks for legacy decrypter subclasses whose flow cannot be expressed as
//! family config data. Referenced by class name from `family_overlays`.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use rd_core::{Availability, CrawledLink, LinkId};
use rd_http::{BrowserProfile, Cookie, HttpError, RequestSpec};
use rd_plugin_api::{CrawlContext, CryptedLink, DecrypterRetryReason, PluginError};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::adlinkfly::{
    check_cancelled, defect as ad_defect, file_not_found as ad_file_not_found, validate_added_link,
    AdLinkFlyConfig, AdLinkFlyOverrides, AdLinkFlyPlugin, PreCrawlOutcome,
};
use crate::html;
use crate::http_util::{map_http_error, plugin_profile};
use crate::pastebin::{
    defect as paste_defect, map_decrypt_http_error as map_paste_http_error, password_error,
    PastebinConfig, PastebinHooks, PastebinMetadata, CRAWL_PASSWORD_PROPERTY,
};
use crate::porn_embed::html_ext;
use crate::porn_embed::{
    make_link as embed_make_link, PornEmbedConfig, PornEmbedExtraLinks, PornEmbedOverrides,
    PornEmbedPage,
};

fn paste_file_not_found(message: &str) -> PluginError {
    PluginError::decrypter(DecrypterRetryReason::FileNotFound, message)
}

fn matches_any(patterns: &[String], url: &Url) -> bool {
    patterns
        .iter()
        .any(|pattern| Regex::new(pattern).is_ok_and(|regex| regex.is_match(url.as_str())))
}

fn map_embed_http_error(err: HttpError) -> PluginError {
    match err {
        HttpError::Cancelled => PluginError::stopped(),
        other => map_http_error(other),
    }
}

fn linked_patterns_match(patterns: &[String], url: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| Regex::new(pattern).is_ok_and(|regex| regex.is_match(url)))
}

// ---------------------------------------------------------------------------------------
// PornEmbedParser subclass hooks
// ---------------------------------------------------------------------------------------

pub(crate) fn porn_embed_hook(name: &str) -> Arc<dyn PornEmbedOverrides> {
    match name {
        "BadJoJoComDecrypter" => Arc::new(BadJoJoHook),
        "BoysfoodComCrawler" => Arc::new(BoysfoodHook),
        "CaminspectorNet" => Arc::new(CaminspectorHook),
        "CamwhoresTvCrawler" => Arc::new(CamwhoresHook),
        "DefinebabeComDecrypter" => Arc::new(DefinebabeHook),
        "FapboxComCrawler" => Arc::new(FapboxHook),
        "FullpornerCom" => Arc::new(FullpornerHook),
        "HqpornerCom" => Arc::new(HqpornerHook),
        "PornadoCo" => Arc::new(PornadoHook),
        "StileProjectComDecrypter" => Arc::new(StileProjectHook),
        other => panic!("unknown porn_embed hook: {other}"),
    }
}

#[derive(Debug, Default)]
struct BadJoJoHook;

impl PornEmbedOverrides for BadJoJoHook {
    fn is_offline(&self, config: &PornEmbedConfig, page: &PornEmbedPage<'_>) -> Option<bool> {
        if page.status == 404 {
            return Some(true);
        }
        Some(!matches_any(&config.url_patterns, page.url))
    }

    fn embed_urls(
        &self,
        config: &PornEmbedConfig,
        page: &PornEmbedPage<'_>,
        base: &Url,
    ) -> Option<Vec<Url>> {
        let page_host = page.url.host_str().unwrap_or("").to_ascii_lowercase();
        let embeds: Vec<Url> = html_ext::extract_http_links(page.body, Some(base))
            .into_iter()
            .filter_map(|raw| Url::parse(&raw).ok())
            .filter(|url| {
                let same_host = url
                    .host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case(&page_host));
                !same_host && !matches_any(&config.url_patterns, url)
            })
            .collect();
        if !embeds.is_empty() {
            return Some(embeds);
        }
        static EXTERN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<h4>Source\s*</h4>\s*<a href="[^"]+?url=([^"]+)""#)
                .expect("badjojo extern regex is valid")
        });
        if let Some(caps) = EXTERN.captures(page.body) {
            let decoded = html::percent_decode(&caps[1]);
            if let Ok(url) = Url::parse(&decoded) {
                return Some(vec![url]);
            }
        }
        Some(Vec::new())
    }
}

fn boysfood_title(raw_url: &str) -> Option<String> {
    static TITLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:https?://[^/]+)?/(?:free-porn-videos|videos)/(\d+)/([a-z0-9\-]+)")
            .expect("boysfood title regex is valid")
    });
    let caps = TITLE.captures(raw_url)?;
    Some(caps.get(2)?.as_str().replace('-', " ").trim().to_string())
}

#[derive(Debug, Default)]
struct BoysfoodHook;

impl PornEmbedOverrides for BoysfoodHook {
    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        _page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        boysfood_title(input.url.trim())
    }

    fn embed_urls(
        &self,
        config: &PornEmbedConfig,
        page: &PornEmbedPage<'_>,
        base: &Url,
    ) -> Option<Vec<Url>> {
        let page_host = page.url.host_str().unwrap_or("").to_ascii_lowercase();
        let embeds: Vec<Url> = html_ext::extract_http_links(page.body, Some(base))
            .into_iter()
            .filter_map(|raw| Url::parse(&raw).ok())
            .filter(|url| {
                let same_host = url
                    .host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case(&page_host));
                !same_host && !matches_any(&config.url_patterns, url)
            })
            .collect();
        if !embeds.is_empty() {
            return Some(embeds);
        }
        static IFRAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<iframe width[^>]*src="(http[^"]+)"#)
                .expect("boysfood iframe regex is valid")
        });
        if let Some(caps) = IFRAME.captures(page.body) {
            if let Ok(url) = Url::parse(&caps[1]) {
                return Some(vec![url]);
            }
        }
        Some(Vec::new())
    }
}

#[derive(Debug, Default)]
struct FapboxHook;

impl PornEmbedOverrides for FapboxHook {
    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        _page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        boysfood_title(input.url.trim())
    }
}

fn stile_url_title(raw_url: &str) -> Option<String> {
    static NORMAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)/video/([a-z0-9\-_]+)-(\d+)\.html").expect("stile title regex is valid")
    });
    static NORMAL2: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)/videos/(\d+)/([a-z0-9\-_]+)/?").expect("stile title regex2 is valid")
    });
    let title = NORMAL
        .captures(raw_url)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .or_else(|| {
            NORMAL2
                .captures(raw_url)
                .and_then(|caps| caps.get(2).map(|m| m.as_str().to_string()))
        })?;
    Some(title.replace('-', " ").trim().to_string())
}

#[derive(Debug, Default)]
struct StileProjectHook;

impl PornEmbedOverrides for StileProjectHook {
    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        stile_url_title(page.url.as_str()).or_else(|| stile_url_title(input.url.trim()))
    }
}

#[derive(Debug, Default)]
struct CamwhoresHook;

impl PornEmbedOverrides for CamwhoresHook {
    fn is_selfhosted(&self, _config: &PornEmbedConfig, page: &PornEmbedPage<'_>) -> Option<bool> {
        static VIDEO_ID: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)/videos/(\d+)").expect("camwhores video id regex is valid")
        });
        static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)>\s*This video is a private video uploaded")
                .expect("camwhores private regex is valid")
        });
        let selfhosted = VIDEO_ID
            .captures(page.url.as_str())
            .and_then(|caps| caps.get(1))
            .map(|m| {
                let host = page.url.host_str().unwrap_or("");
                page.body.contains(&format!("{host}/embed/{}", m.as_str()))
            })
            .unwrap_or(false);
        let private = PRIVATE.is_match(page.body);
        Some(selfhosted || private)
    }

    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        static BODY_TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"video_title\s*:\s*'([^<>"']+)'"#)
                .expect("camwhores body title regex is valid")
        });
        if let Some(caps) = BODY_TITLE.captures(page.body) {
            if let Some(title) = caps.get(1) {
                return Some(title.as_str().to_string());
            }
        }
        static URL_TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"/videos/(?:\d+/|private/)([^/]+)/$")
                .expect("camwhores url title regex is valid")
        });
        let caps = URL_TITLE.captures(input.url.trim())?;
        let mut title = caps.get(1)?.as_str().to_string();
        static SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"((-[a-f0-9]{8})?-[a-f0-9]{16}-?)$")
                .expect("camwhores suffix regex is valid")
        });
        if let Some(found) = SUFFIX.find(&title) {
            title = title.replace(found.as_str(), "");
        }
        let cleaned = title.replace('-', " ").trim().to_string();
        (!cleaned.is_empty()).then_some(cleaned)
    }
}

#[derive(Debug, Default)]
struct DefinebabeHook;

impl PornEmbedOverrides for DefinebabeHook {
    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        _input: &CryptedLink,
        page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        static SP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<div id="sp">\s*?<b>([^<>"]+)</b>"#)
                .expect("definebabe sp regex is valid")
        });
        static OG: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"property="og:title" content="([^"]+)"#)
                .expect("definebabe og regex is valid")
        });
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"<title>([^<]+)</title>").expect("definebabe title regex is valid")
        });
        static URL_TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"([a-z0-9\-]+)/?$").expect("definebabe url title regex is valid")
        });
        let body_title = [&*SP, &*OG, &*TITLE].iter().find_map(|pattern| {
            pattern
                .captures(page.body)
                .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        });
        let title = body_title.or_else(|| {
            URL_TITLE.captures(page.url.as_str()).and_then(|caps| {
                caps.get(1)
                    .map(|m| m.as_str().replace('-', " ").trim().to_string())
            })
        })?;
        Some(title)
    }
}

#[derive(Debug, Default)]
struct FullpornerHook;

impl PornEmbedOverrides for FullpornerHook {
    fn post_process(
        &self,
        _config: &PornEmbedConfig,
        _input: &CryptedLink,
        page: Option<&PornEmbedPage<'_>>,
        link: &mut CrawledLink,
    ) {
        let Some(page) = page else {
            return;
        };
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"class="single-video-title[^"]*">\s*<h2>([^<]+)</h2>"#)
                .expect("fullporner title regex is valid")
        });
        let Some(raw_title) = TITLE
            .captures(page.body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        else {
            return;
        };
        let title = html::html_unescape(&raw_title).trim().to_string();
        let Ok(link_url) = Url::parse(&link.url) else {
            return;
        };
        let host = link_url.host_str().unwrap_or("").to_ascii_lowercase();
        if host == "xiaoshenke.net" || host.ends_with(".xiaoshenke.net") {
            link.properties
                .insert("title".to_string(), Value::String(title));
        }
    }
}

fn hqporner_titles(
    config: &PornEmbedConfig,
    input: &CryptedLink,
    page: &PornEmbedPage<'_>,
) -> (String, String) {
    let title_from_url = config
        .url_patterns
        .iter()
        .find_map(|pattern| {
            Regex::new(pattern)
                .ok()
                .and_then(|regex| regex.captures(input.url.trim()))
                .and_then(|caps| {
                    caps.get(1)
                        .map(|m| m.as_str().replace('-', " ").trim().to_string())
                })
        })
        .unwrap_or_default();
    static ACTRESS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"/actress/[^"]+"[^>]+>([^<>"]+)</a>"#)
            .expect("hqporner actress regex is valid")
    });
    let actress = ACTRESS
        .captures_iter(page.body)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    static TITLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"<h1 class="main\-h1" style="line\-height: 1em;">\s*?([^<>"]+)</h1>"#)
            .expect("hqporner title regex is valid")
    });
    let raw_title = TITLE
        .captures(page.body)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .unwrap_or(title_from_url);
    let title = html::html_unescape(&raw_title).trim().to_string();
    (title, actress)
}

#[derive(Debug, Default)]
struct HqpornerHook;

impl PornEmbedOverrides for HqpornerHook {
    fn post_process(
        &self,
        config: &PornEmbedConfig,
        input: &CryptedLink,
        page: Option<&PornEmbedPage<'_>>,
        link: &mut CrawledLink,
    ) {
        let Some(page) = page else {
            return;
        };
        let (title, actress) = hqporner_titles(config, input, page);
        let host = Url::parse(&link.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_default();
        if host.eq_ignore_ascii_case("mydaddy.cc") || host.eq_ignore_ascii_case("www.mydaddy.cc") {
            if !actress.is_empty() {
                link.properties
                    .insert("actress_name".to_string(), Value::String(actress));
            }
            link.properties
                .insert("decryptertitle".to_string(), Value::String(title));
        } else {
            link.properties
                .insert("title".to_string(), Value::String(title));
        }
    }

    fn extra_links<'a>(
        &'a self,
        config: &'a PornEmbedConfig,
        input: &'a CryptedLink,
        page: &'a PornEmbedPage<'a>,
        cx: &'a CrawlContext,
    ) -> Option<PornEmbedExtraLinks<'a>> {
        static EMBED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#""(/player/video\.php\?id=[a-f0-9]+)""#)
                .expect("hqporner embed regex is valid")
        });
        let embed_path = EMBED
            .captures(page.body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        let Some(embed_path) = embed_path else {
            return Some(Box::pin(async { Ok(Vec::new()) }));
        };
        let base = page.url.clone();
        let referer = config.referer.clone();
        let (title, actress) = hqporner_titles(config, input, page);
        let cancelled = cx.cancel.is_cancelled();
        Some(Box::pin(async move {
            if cancelled || cx.cancel.is_cancelled() {
                return Err(PluginError::stopped());
            }
            let url = base
                .join(&embed_path)
                .map_err(|_| ad_defect("invalid hqporner embed url"))?;
            let mut profile = plugin_profile();
            if let Some(referer) = referer {
                profile.set_header("Referer", referer);
            }
            let resp = cx
                .http
                .request(&mut profile, RequestSpec::get(url).follow_redirects(true))
                .await
                .map_err(map_embed_http_error)?;
            let body = resp.body.text().await.map_err(map_embed_http_error)?;
            static DIRECT: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r#"data-fluid-hd[^>]*src='(https?://[^<>'"]+\d+\.mp4)'"#)
                    .expect("hqporner direct url regex is valid")
            });
            static WIDTH: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"(\d+)\.mp4").expect("hqporner width regex is valid"));
            let mut best: Option<(i32, String)> = None;
            for caps in DIRECT.captures_iter(&body) {
                let direct_url = caps[1].to_string();
                let width_caps = WIDTH
                    .captures(&direct_url)
                    .ok_or_else(|| ad_defect("hqporner direct url without width"))?;
                let width = width_caps[1]
                    .parse::<i32>()
                    .map_err(|_| ad_defect("invalid hqporner width"))?;
                if best.as_ref().is_none_or(|(max, _)| width > *max) {
                    best = Some((width, direct_url));
                }
            }
            let Some((_, direct_url)) = best else {
                return Ok(Vec::new());
            };
            let mut link = embed_make_link(LinkId(1), &direct_url, "selfhosted", 0);
            let filename = if !actress.is_empty() && !title.contains(&actress) {
                format!("{actress} - {title}.mp4")
            } else {
                format!("{title}.mp4")
            };
            link.name = html::sanitize_filename(&filename);
            link.availability = Availability::Online;
            Ok(vec![link])
        }))
    }
}

#[derive(Debug, Default)]
struct PornadoHook;

impl PornEmbedOverrides for PornadoHook {
    fn pre_process(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
    ) -> Option<Vec<CrawledLink>> {
        let parsed = Url::parse(input.url.trim()).ok()?;
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let id = pairs
            .iter()
            .find(|(key, _)| key == "id")
            .map(|(_, value)| value.clone())?;
        let has_d = pairs.iter().any(|(key, _)| key == "d");
        if has_d {
            return None;
        }
        let is_ph = id.starts_with("ph")
            && id.len() > 2
            && id[2..]
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
        if !is_ph {
            return None;
        }
        let target = format!("https://www.pornhub.com/embed/{id}");
        Some(vec![embed_make_link(LinkId(1), &target, "pre", 0)])
    }

    fn file_title(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        page: &PornEmbedPage<'_>,
    ) -> Option<String> {
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<title>([^<"]+) - [^<"/]+</title>"#)
                .expect("pornado title regex is valid")
        });
        if let Some(caps) = TITLE.captures(page.body) {
            if let Some(title) = caps.get(1) {
                return Some(title.as_str().to_string());
            }
        }
        static D_PARAM: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"&d=(.+)$").expect("pornado d regex is valid"));
        D_PARAM
            .captures(input.url.trim())
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
    }
}

#[derive(Debug, Default)]
struct CaminspectorHook;

impl PornEmbedOverrides for CaminspectorHook {
    fn post_process(
        &self,
        _config: &PornEmbedConfig,
        input: &CryptedLink,
        _page: Option<&PornEmbedPage<'_>>,
        link: &mut CrawledLink,
    ) {
        link.url_origin = Some(input.url.trim().to_string());
    }
}

// ---------------------------------------------------------------------------------------
// MightyScriptAdLinkFly subclass hooks
// ---------------------------------------------------------------------------------------

pub(crate) fn adlinkfly_hook(name: &str) -> Arc<dyn AdLinkFlyOverrides> {
    match name {
        "AdshortCo" => Arc::new(AdshortHook),
        "ClicksflyCom" => Arc::new(ClicksflyHook),
        "ShrinkeMe" => Arc::new(ShrinkeHook),
        "ShrtflyVip" => Arc::new(ShrtflyHook),
        "UiiIo" => Arc::new(UiiIoHook),
        other => panic!("unknown adlinkfly hook: {other}"),
    }
}

#[derive(Debug, Default)]
struct AdshortHook;

#[async_trait]
impl AdLinkFlyOverrides for AdshortHook {
    fn prepare_profile(&self, _config: &AdLinkFlyConfig, profile: &mut BrowserProfile) {
        profile.set_header("Referer", "https://techgeek.digital/");
    }

    async fn pre_crawl(
        &self,
        plugin: &AdLinkFlyPlugin,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PreCrawlOutcome>, PluginError> {
        validate_added_link(url)?;
        if Regex::new(r"^/[a-z0-9]+$").is_ok_and(|pattern| pattern.is_match(url.path())) {
            return Err(ad_file_not_found("lowercase content id"));
        }
        let mut page = plugin.get_page(url, cx, profile, true).await?;
        let forms = html_ext::extract_forms(&page.body);
        let pre_form = forms
            .iter()
            .find(|form| form.value("submit") == Some("continue"))
            .or_else(|| {
                forms
                    .iter()
                    .find(|form| form.id.eq_ignore_ascii_case("setc"))
            })
            .cloned();
        if let Some(form) = pre_form {
            page = plugin
                .submit_form(&form, &page.url, cx, profile, true, &[])
                .await?;
        }
        Ok(Some(PreCrawlOutcome::Page(page)))
    }
}

#[derive(Debug, Default)]
struct ClicksflyHook;

#[async_trait]
impl AdLinkFlyOverrides for ClicksflyHook {
    async fn pre_crawl(
        &self,
        plugin: &AdLinkFlyPlugin,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PreCrawlOutcome>, PluginError> {
        validate_added_link(url)?;
        let mut page = plugin.get_page(url, cx, profile, true).await?;
        let forms = html_ext::extract_forms(&page.body);
        let Some(mut form) = forms.into_iter().next() else {
            return Err(ad_defect("clicksfly first form missing"));
        };
        let Some(raw_field) = form.value("url").map(str::to_string) else {
            return Err(ad_defect("clicksfly form url field missing"));
        };
        form.action = html::percent_decode(&raw_field);
        page = plugin
            .submit_form(&form, &page.url, cx, profile, true, &[])
            .await?;
        let after = html_ext::extract_forms(&page.body);
        if after.iter().any(|form| form.has_field("alias")) {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::Captcha,
                "hcaptcha required",
            ));
        }
        if page.url.path() == "/" || page.url.path().is_empty() {
            return Err(ad_file_not_found("redirected to mainpage"));
        }
        Ok(Some(PreCrawlOutcome::Page(page)))
    }
}

#[derive(Debug, Default)]
struct UiiIoHook;

#[async_trait]
impl AdLinkFlyOverrides for UiiIoHook {
    async fn pre_crawl(
        &self,
        _plugin: &AdLinkFlyPlugin,
        url: &Url,
        _cx: &CrawlContext,
        _profile: &mut BrowserProfile,
    ) -> Result<Option<PreCrawlOutcome>, PluginError> {
        static FULL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^https?://[^/]+/full\?api=[a-f0-9]+&url=[a-zA-Z0-9_/+\=\-%]+&type=1$")
                .expect("uiiio full regex is valid")
        });
        if !FULL.is_match(url.as_str()) {
            return Ok(None);
        }
        let query = url.query().unwrap_or("");
        let encoded = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("url="))
            .ok_or_else(|| ad_defect("uiiio url param missing"))?;
        let decoded = html::percent_decode(encoded);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(decoded.as_bytes())
            .map_err(|_| ad_defect("uiiio base64 url invalid"))?;
        let text = String::from_utf8(bytes).map_err(|_| ad_defect("uiiio url not utf8"))?;
        let target = Url::parse(text.trim()).map_err(|_| ad_defect("uiiio target url invalid"))?;
        Ok(Some(PreCrawlOutcome::External(vec![target])))
    }
}

#[derive(Debug, Default)]
struct ShrinkeHook;

#[async_trait]
impl AdLinkFlyOverrides for ShrinkeHook {
    fn content_url(&self, _config: &AdLinkFlyConfig, input: &CryptedLink) -> Option<String> {
        let mut url = Url::parse(input.url.trim()).ok()?;
        url.set_host(Some("shrinkme.click")).ok()?;
        Some(url.to_string())
    }

    async fn handle_landing_redirect(
        &self,
        plugin: &AdLinkFlyPlugin,
        input: &CryptedLink,
        page: crate::adlinkfly::FetchedPage,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<crate::adlinkfly::FetchedPage>, PluginError> {
        let mut page = plugin.handle_landing_redirect(page, cx, profile).await?;
        if !page.body.contains("getRandomLink()+\"?link") {
            return Ok(Some(page));
        }
        static ID: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r".+/([A-Za-z0-9]+)").expect("shrinke id regex is valid"));
        let Some(id) = ID
            .captures(input.url.trim())
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        else {
            return Ok(Some(page));
        };
        profile
            .cookies
            .store(Cookie::new("tp", id.clone(), "themezon.net"));
        let link_url = Url::parse(&format!("https://themezon.net/link.php?link={id}"))
            .map_err(|_| ad_defect("invalid shrinke themezon url"))?;
        page = plugin.get_page(&link_url, cx, profile, true).await?;
        static LOCATION_URL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"window\.location\.href\s*=\s*".*?url=(.*?)&.*?";"#)
                .expect("shrinke location regex is valid")
        });
        static LOCATION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"window\.location\.href\s*=\s*"(.*?)";"#)
                .expect("shrinke location plain regex is valid")
        });
        let location = LOCATION_URL
            .captures(&page.body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .or_else(|| {
                LOCATION
                    .captures(&page.body)
                    .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            });
        let Some(location) = location else {
            return Ok(Some(page));
        };
        let target = page
            .url
            .join(&location)
            .map_err(|_| ad_defect("invalid shrinke location"))?;
        page = plugin.get_page(&target, cx, profile, true).await?;
        let forms = html_ext::extract_forms(&page.body);
        let Some(form) = forms
            .iter()
            .find(|form| {
                form.has_field("newwpsafelink") && form.value("newwpsafelink") == Some(id.as_str())
            })
            .cloned()
        else {
            return Ok(Some(page));
        };
        page = plugin
            .submit_form(&form, &page.url, cx, profile, true, &[])
            .await?;
        let anchor_pattern = format!(r#"<a href\s*=\s*"([^"]*/{id})""#);
        let anchor =
            Regex::new(&anchor_pattern).map_err(|_| ad_defect("invalid shrinke anchor regex"))?;
        if let Some(caps) = anchor.captures(&page.body) {
            if let Some(raw) = caps.get(1) {
                let go_to = page
                    .url
                    .join(raw.as_str())
                    .map_err(|_| ad_defect("invalid shrinke goto url"))?;
                page = plugin.get_page(&go_to, cx, profile, true).await?;
            }
        }
        Ok(Some(page))
    }
}

#[derive(Debug, Default)]
struct ShrtflyHook;

#[async_trait]
impl AdLinkFlyOverrides for ShrtflyHook {
    async fn pre_crawl(
        &self,
        plugin: &AdLinkFlyPlugin,
        url: &Url,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PreCrawlOutcome>, PluginError> {
        validate_added_link(url)?;
        let mut page = plugin.get_page(url, cx, profile, true).await?;
        if page.status == 404 {
            return Err(ad_file_not_found("page not found"));
        }
        if page.url.path() == "/" || page.url.path().is_empty() {
            return Err(ad_file_not_found("redirected to mainpage"));
        }
        if let Some(host) = page.url.host_str() {
            profile.set_header("Origin", format!("https://{host}"));
        }
        profile.set_header("X-Requested-With", "XMLHttpRequest");
        let forms = html_ext::extract_forms(&page.body);
        let Some(form) = forms.iter().find(|form| form.has_field("alias")).cloned() else {
            return Err(ad_defect("alias form missing"));
        };
        page = plugin
            .submit_form(&form, &page.url, cx, profile, true, &[])
            .await?;
        const PAGE_MAX: usize = 15;
        let mut page_number = 1usize;
        loop {
            check_cancelled(cx)?;
            let value: Value =
                serde_json::from_str(&page.body).map_err(|_| ad_defect("invalid json"))?;
            if value.get("error").is_some() {
                return Err(ad_file_not_found("error in response"));
            }
            let data = value
                .get("data")
                .ok_or_else(|| ad_defect("data field missing"))?;
            if let Some(final_result) = data
                .get("final")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                let target =
                    Url::parse(final_result).map_err(|_| ad_defect("invalid final link"))?;
                return Ok(Some(PreCrawlOutcome::External(vec![target])));
            }
            let mut next_page = data
                .get("next_page")
                .and_then(Value::as_str)
                .map(str::to_string);
            if next_page.is_none() && page_number == 1 {
                next_page = Some("/null".to_string());
            }
            let speed_token = data
                .get("speed_token")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            let (Some(next_page), Some(speed_token)) = (next_page, speed_token) else {
                return Err(ad_defect("missing next_page or speed_token"));
            };
            if next_page.is_empty() {
                return Err(ad_defect("empty next_page"));
            }
            let target = page
                .url
                .join(&next_page)
                .map_err(|_| ad_defect("invalid next page"))?;
            let request = {
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                serializer.append_pair("speed_token", &speed_token);
                RequestSpec::post(target)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(serializer.finish())
                    .follow_redirects(true)
            };
            page = plugin.request_page(request, cx, profile).await?;
            let forms = html_ext::extract_forms(&page.body);
            let next_form = forms
                .iter()
                .find(|form| form.id.eq_ignore_ascii_case("form"))
                .or_else(|| {
                    forms
                        .iter()
                        .find(|form| form.id.eq_ignore_ascii_case("init_next_up"))
                })
                .or_else(|| forms.iter().find(|form| form.action.ends_with("/verify")))
                .cloned();
            let Some(next_form) = next_form else {
                break;
            };
            if next_form
                .value("action")
                .is_some_and(|action| action.eq_ignore_ascii_case("captcha"))
            {
                let known =
                    next_form.html.contains("cf-turnstile") || next_form.html.contains("recaptcha");
                let reason = if known {
                    DecrypterRetryReason::Captcha
                } else {
                    DecrypterRetryReason::UnsupportedCaptcha
                };
                return Err(PluginError::decrypter(reason, "captcha required"));
            }
            for pattern in [
                r"var progress_original = (\d{1,2});",
                r"var countdown = (\d{1,2});",
            ] {
                let seconds = Regex::new(pattern)
                    .ok()
                    .and_then(|regex| regex.captures(&page.body))
                    .and_then(|caps| caps.get(1))
                    .and_then(|m| m.as_str().parse::<u64>().ok());
                if let Some(seconds) = seconds {
                    let wait = Duration::from_millis(seconds * 1001);
                    tokio::select! {
                        _ = cx.cancel.cancelled() => return Err(PluginError::stopped()),
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
            }
            if page_number >= PAGE_MAX {
                break;
            }
            page = plugin
                .submit_form(&next_form, &page.url, cx, profile, true, &[])
                .await?;
            page_number += 1;
        }
        Ok(Some(PreCrawlOutcome::Page(page)))
    }
}

// ---------------------------------------------------------------------------------------
// AbstractPastebinCrawler subclass hooks
// ---------------------------------------------------------------------------------------

pub(crate) fn pastebin_hook(name: &str) -> Arc<dyn PastebinHooks> {
    match name {
        "JustPasteIt" => Arc::new(JustPasteItHook),
        "Paste2OrgCrawler" => Arc::new(Paste2Hook),
        "PastebinComCrawler" => Arc::new(PastebinComHook),
        "PastehillCom" => Arc::new(PastehillHook),
        other => panic!("unknown pastebin hook: {other}"),
    }
}

async fn paste_get(
    url: Url,
    cx: &CrawlContext,
    profile: &mut BrowserProfile,
) -> Result<(u16, Url, String), PluginError> {
    let resp = cx
        .http
        .request(profile, RequestSpec::get(url).follow_redirects(true))
        .await
        .map_err(map_paste_http_error)?;
    let status = resp.status;
    let final_url = resp.url.clone();
    let body = resp.body.text().await.map_err(map_paste_http_error)?;
    Ok((status, final_url, body))
}

#[derive(Debug, Default)]
struct Paste2Hook;

#[async_trait]
impl PastebinHooks for Paste2Hook {
    async fn crawl_metadata(
        &self,
        _config: &PastebinConfig,
        input: &CryptedLink,
        fid: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PastebinMetadata>, PluginError> {
        let url = Url::parse(input.url.trim()).map_err(|_| paste_defect("invalid paste url"))?;
        let mut profile = profile.clone();
        let (status, _, body) = paste_get(url, cx, &mut profile).await?;
        if status == 404 {
            return Err(paste_file_not_found("paste not found"));
        }
        static TEXT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)<ol class=.highlight code.[^>]*>(.*?)</div></li></ol>")
                .expect("paste2 text regex is valid")
        });
        let raw = TEXT
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .ok_or_else(|| paste_defect("paste2 text field missing"))?;
        static LINE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"id='line-\d+'><div>([^<]+)</div>").expect("paste2 line regex is valid")
        });
        let lines: Vec<String> = LINE
            .captures_iter(&raw)
            .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .collect();
        let text = if lines.is_empty() {
            raw
        } else {
            lines.join("\r\n")
        };
        let mut metadata = PastebinMetadata::new(fid);
        metadata.pastebin_text = Some(text);
        static DESCRIPTION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"class="desc"[^>]*>\s*<p>([^<]+)</p>"#)
                .expect("paste2 description regex is valid")
        });
        metadata.description = DESCRIPTION
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        Ok(Some(metadata))
    }
}

fn month_number(month: &str) -> Option<u32> {
    let lower = month.to_ascii_lowercase();
    [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|name| lower.starts_with(name))
    .map(|index| index as u32 + 1)
}

fn format_ymd(day: &str, month: &str, year: &str) -> Option<String> {
    let day = day.parse::<u32>().ok()?;
    let month = month_number(month)?;
    let year = year.parse::<u32>().ok()?;
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

#[derive(Debug, Default)]
struct PastebinComHook;

#[async_trait]
impl PastebinHooks for PastebinComHook {
    async fn crawl_metadata(
        &self,
        config: &PastebinConfig,
        input: &CryptedLink,
        fid: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PastebinMetadata>, PluginError> {
        let mut profile = profile.clone();
        let content_url = Url::parse(&format!("https://{}/{fid}", config.host))
            .map_err(|_| paste_defect("invalid pastebin content url"))?;
        let (status, mut final_url, mut body) = paste_get(content_url, cx, &mut profile).await?;
        if status == 404 {
            return Err(paste_file_not_found("paste not found"));
        }
        static PW_FORM: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"postpasswordverificationform-password")
                .expect("pastebin password form regex is valid")
        });
        let password = input
            .properties
            .get(CRAWL_PASSWORD_PROPERTY)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let mut used_password = None;
        if let Some(form) = html_ext::extract_forms(&body)
            .into_iter()
            .find(|form| PW_FORM.is_match(&form.html))
        {
            let Some(password) = password.clone() else {
                return Err(password_error("paste is password protected"));
            };
            let mut submitted = form.clone();
            submitted.put("PostPasswordVerificationForm[password]", password.clone());
            let action = submitted
                .action_url(&final_url)
                .ok_or_else(|| paste_defect("invalid password form action"))?;
            let request = if submitted.is_post() {
                RequestSpec::post(action)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(submitted.serialize())
            } else {
                let query = submitted.serialize();
                let mut target = action;
                if !query.is_empty() {
                    target.set_query(Some(&query));
                }
                RequestSpec::get(target)
            };
            let resp = cx
                .http
                .request(&mut profile, request.follow_redirects(true))
                .await
                .map_err(map_paste_http_error)?;
            let status = resp.status;
            final_url = resp.url.clone();
            body = resp.body.text().await.map_err(map_paste_http_error)?;
            if status == 404 {
                return Err(paste_file_not_found("paste not found"));
            }
            if html_ext::extract_forms(&body)
                .iter()
                .any(|form| PW_FORM.is_match(&form.html))
            {
                return Err(password_error("wrong paste password"));
            }
            used_password = Some(password);
        }
        if !body.contains(&format!("/report/{fid}")) {
            return Err(paste_file_not_found("invalid paste id"));
        }
        static TEXTAREA: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?s)<textarea(.*?)</textarea>").expect("pastebin textarea regex is valid")
        });
        static SOURCE_DIV: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?s)<div class\s*=\s*"source[^"]*"[^>]*>(.*?)</div>\s*</div>"#)
                .expect("pastebin source regex is valid")
        });
        let mut text = TEXTAREA
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        if text.is_none() {
            if let Some(raw) = SOURCE_DIV
                .captures(&body)
                .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            {
                let mut cleaned = raw;
                for pattern in [r"<li[^>]*>", r"<div[^>]*>", r"</li>", r"</div>"] {
                    if let Ok(regex) = Regex::new(pattern) {
                        cleaned = regex.replace_all(&cleaned, "").into_owned();
                    }
                }
                text = Some(cleaned);
            }
        }
        if text.is_none()
            && (final_url.as_str().contains("raw.php") || final_url.as_str().contains("/raw/"))
        {
            text = Some(body.clone());
        } else if text.is_none() && body.contains(&format!("/raw/{fid}")) {
            let raw_url = final_url
                .join(&format!("/raw/{fid}"))
                .map_err(|_| paste_defect("invalid raw url"))?;
            let (_, _, raw_body) = paste_get(raw_url, cx, &mut profile).await?;
            text = Some(raw_body);
        }
        let pastebin_text = text.ok_or_else(|| paste_defect("pastebin textfield missing"))?;
        let mut metadata = PastebinMetadata::new(fid);
        metadata.pastebin_text = Some(pastebin_text);
        metadata.password = used_password;
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"<h1>([^<]+)</h1>").expect("pastebin title regex is valid")
        });
        if let Some(title) = TITLE
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        {
            let trimmed = title.trim();
            if !trimmed.eq_ignore_ascii_case("untitled") {
                metadata.title = Some(html::html_unescape(trimmed).trim().to_string());
            }
        }
        static USERNAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<a href="/message/compose\?to=([^"]+)""#)
                .expect("pastebin username regex is valid")
        });
        metadata.username = USERNAME
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        static DATE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"class="date"[^>]*>\s*<span title="[A-Za-z]+ (\d+)([a-z]{2})? of ([^"]+)""#,
            )
            .expect("pastebin date regex is valid")
        });
        if let Some(caps) = DATE.captures(&body) {
            let day = caps.get(1).map(|m| m.as_str().to_string());
            let rest = caps.get(3).map(|m| m.as_str().to_string());
            if let (Some(day), Some(rest)) = (day, rest) {
                static REST: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"^([A-Za-z]+)\s+(\d{4})")
                        .expect("pastebin rest date regex is valid")
                });
                if let Some(rest_caps) = REST.captures(&rest) {
                    metadata.date = format_ymd(&day, &rest_caps[1], &rest_caps[2]);
                }
            }
        }
        Ok(Some(metadata))
    }
}

#[derive(Debug, Default)]
struct PastehillHook;

#[async_trait]
impl PastebinHooks for PastehillHook {
    async fn crawl_metadata(
        &self,
        config: &PastebinConfig,
        input: &CryptedLink,
        fid: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PastebinMetadata>, PluginError> {
        let mut profile = profile.clone();
        let content_url = Url::parse(&format!("https://{}/{fid}", config.host))
            .map_err(|_| paste_defect("invalid pastehill content url"))?;
        let (status, final_url, body) = paste_get(content_url, cx, &mut profile).await?;
        if status == 404 {
            return Err(paste_file_not_found("paste not found"));
        }
        static CSRF: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"name="csrf-token" content="([^"]+)"#)
                .expect("pastehill csrf regex is valid")
        });
        let csrf = CSRF
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .ok_or_else(|| paste_defect("pastehill csrf token missing"))?;
        let password = input
            .properties
            .get(CRAWL_PASSWORD_PROPERTY)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let needs_password = html_ext::extract_forms(&body)
            .iter()
            .any(|form| form.id.eq_ignore_ascii_case("unlock_form"));
        let mut used_password = None;
        if needs_password && password.is_none() {
            return Err(password_error("paste is password protected"));
        }
        let post_url = final_url
            .join("/get-paste")
            .map_err(|_| paste_defect("invalid pastehill post url"))?;
        let request = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("slug", fid);
            serializer.append_pair("_token", &csrf);
            if needs_password {
                let password = password.as_deref().unwrap_or("");
                serializer.append_pair("password", password);
            }
            RequestSpec::post(post_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(serializer.finish())
        };
        let resp = cx
            .http
            .request(&mut profile, request)
            .await
            .map_err(map_paste_http_error)?;
        let json_body = resp.body.text().await.map_err(map_paste_http_error)?;
        let value: Value =
            serde_json::from_str(&json_body).map_err(|_| paste_defect("pastehill json invalid"))?;
        if value
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|status| status.eq_ignore_ascii_case("error"))
        {
            return Err(password_error("wrong paste password"));
        }
        if needs_password {
            used_password = password;
        }
        let encoded = value
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| paste_defect("pastehill content missing"))?;
        let text_bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| paste_defect("pastehill content base64 invalid"))?;
        let text = String::from_utf8(text_bytes)
            .map_err(|_| paste_defect("pastehill content not utf8"))?;
        let mut metadata = PastebinMetadata::new(fid);
        metadata.pastebin_text = Some(html::html_unescape(&text));
        metadata.password = used_password;
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)<meta[^>]+(?:name|property)="twitter:title"[^>]+content="([^"]+)""#)
                .expect("pastehill title regex is valid")
        });
        metadata.title = TITLE
            .captures(&body)
            .or_else(|| TITLE.captures(&json_body))
            .and_then(|caps| {
                caps.get(1)
                    .map(|m| html::html_unescape(m.as_str()).trim().to_string())
            });
        static USERNAME: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"/u/([\w\-]+)").expect("pastehill user regex is valid"));
        metadata.username = USERNAME
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        static DATE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"title="Pasted at"[^>]*></i>([^<]+)<"#)
                .expect("pastehill date regex is valid")
        });
        if let Some(raw_date) = DATE.captures(&body).and_then(|caps| {
            caps.get(1)
                .map(|m| html::html_unescape(m.as_str()).trim().to_string())
        }) {
            let stripped = Regex::new(r"(\d)(?:st|nd|rd|th)")
                .map(|regex| regex.replace_all(&raw_date, "${1}").into_owned())
                .unwrap_or(raw_date);
            static DATE_PARTS: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"^(\d{1,2})\s+([A-Za-z]+),?\s+(\d{4})")
                    .expect("pastehill date parts regex is valid")
            });
            if let Some(caps) = DATE_PARTS.captures(&stripped) {
                metadata.date = format_ymd(&caps[1], &caps[2], &caps[3]);
            }
        }
        let official = format!("/download/{fid}");
        if body.contains(&official) {
            metadata.official_direct_downloadlink =
                final_url.join(&official).ok().map(|url| url.to_string());
        }
        Ok(Some(metadata))
    }
}

#[derive(Debug, Default)]
struct JustPasteItHook;

#[async_trait]
impl PastebinHooks for JustPasteItHook {
    async fn crawl_metadata(
        &self,
        config: &PastebinConfig,
        input: &CryptedLink,
        fid: &str,
        cx: &CrawlContext,
        profile: &mut BrowserProfile,
    ) -> Result<Option<PastebinMetadata>, PluginError> {
        if fid == fid.to_ascii_lowercase() && !fid.chars().any(|c| c.is_ascii_digit()) {
            return Err(paste_file_not_found("invalid paste id"));
        }
        let mut profile = profile.clone();
        let url = Url::parse(input.url.trim()).map_err(|_| paste_defect("invalid paste url"))?;
        let (status, final_url, body) = paste_get(url, cx, &mut profile).await?;
        if matches!(status, 403 | 404 | 451) {
            return Err(paste_file_not_found("paste not found"));
        }
        if !linked_patterns_match(&config.url_patterns, final_url.as_str()) {
            return Err(paste_file_not_found("redirected off site"));
        }
        let captcha_required = body.contains("\"isCaptchaRequired\":true")
            && !body.contains("\"isCaptchaEntered\":true");
        if captcha_required {
            return Err(PluginError::decrypter(
                DecrypterRetryReason::UnsupportedCaptcha,
                "justpaste.it click captcha required",
            ));
        }
        static TEXT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<div[^>]+id="articleContent"[^>]*>(.*?)</div>"#)
                .expect("justpaste text regex is valid")
        });
        let pastebin_text = TEXT
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()))
            .ok_or_else(|| paste_defect("justpaste article content missing"))?;
        let mut metadata = PastebinMetadata::new(fid);
        metadata.pastebin_text = Some(pastebin_text);
        static OPTIONS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"window\.barOptions\s*=\s*(\{.*?\});")
                .expect("justpaste options regex is valid")
        });
        let entries: Option<Value> = OPTIONS
            .captures(&body)
            .and_then(|caps| caps.get(1))
            .and_then(|m| serde_json::from_str(m.as_str()).ok());
        if let Some(entries) = entries {
            if entries.get("isPasswordProtected").and_then(Value::as_bool) == Some(true) {
                return Err(paste_defect("password protected paste unsupported"));
            }
            if let Some(created) = entries.get("createdText").and_then(Value::as_str) {
                if created.len() >= 10
                    && created.as_bytes()[4] == b'-'
                    && created.as_bytes()[7] == b'-'
                {
                    metadata.date = Some(created[..10].to_string());
                }
            }
        }
        static TITLE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"class="articleFirstTitle"[^>]*>([^<>"]+)</h1>"#)
                .expect("justpaste title regex is valid")
        });
        metadata.title = TITLE
            .captures(&body)
            .and_then(|caps| caps.get(1).map(|m| m.as_str().to_string()));
        Ok(Some(metadata))
    }
}
