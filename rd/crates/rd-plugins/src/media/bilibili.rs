//! `BilibiliComDecrypter` port (`jd/plugins/decrypter/BilibiliComDecrypter.java`, revision 49122).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::{CrawledLink, PluginId};
use rd_http::RequestSpec;
use rd_plugin_api::{
    CrawlContext, CryptedLink, DecrypterPlugin, DecrypterRetryReason, PluginError, PluginFeatures,
    PluginManifest,
};
use regex::Regex;
use serde_json::Value;
use url::Url;

use super::common::{
    check_cancel, derr, json_i64, json_scalar, json_string, json_walk, new_link, parse_json_text,
    parse_url, response_text, send,
};

/// Legacy `BilibiliComDecrypter` URL pattern.
pub const BILIBILI_PATTERN: &str =
    r"https?://(?:www\.)?bilibili\.com/(?:video/av\d+(?:/\?p=\d+)?|bangumi/(?:play|media)/.+)";

const API_URL: &str = "https://interface.bilibili.com/v2/playurl?";
const BANGUMI_API_URL: &str = "https://bangumi.bilibili.com/player/web_api/v2/playurl?";
const BANGUMI_API_GEO_CHECK: &str =
    "https://bangumi.bilibili.com/view/web_api/season/user/status?season_id=";
const APP_KEY: &str = "84956560bc028eb7";
const SEC_KEY: &str = "94aba54af9065f71de72f5508f1cd42e";
const DEFAULT_EXT: &str = "flv";
const SUCCESS_OK: i64 = 200;

static INITIAL_STATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"window\.__INITIAL_STATE__=(\{.+?\});").expect("initial state regex compiles")
});
static PAGE_PARAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/\?p=(\d+)").expect("page param regex compiles"));
static PLACEHOLDER_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Decrypter for bilibili video and bangumi URLs.
pub struct BilibiliComDecrypter {
    id: PluginId,
}

impl Default for BilibiliComDecrypter {
    fn default() -> Self {
        Self::new()
    }
}

impl BilibiliComDecrypter {
    /// Create the plugin prototype.
    pub fn new() -> Self {
        Self {
            id: PluginId::decrypter("BilibiliComDecrypter"),
        }
    }
}

/// Manifest for `BilibiliComDecrypter`.
pub fn manifest() -> PluginManifest {
    super::common::manifest(
        "decrypter:BilibiliComDecrypter",
        "BilibiliComDecrypter",
        vec![BILIBILI_PATTERN.to_string()],
        PluginFeatures::empty(),
    )
}

/// Compute the lowercase hex MD5 of `input` (RFC 1321).
///
/// Inline because `rd-plugins` does not depend on `md-5` and this slice may not edit
/// `Cargo.toml`; only the legacy `JDHash.getMD5` signing string uses it.
fn md5_hex(input: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let mut message = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let (chunks, _) = message.as_chunks::<64>();
    for chunk in chunks {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            let start = index * 4;
            *word = u32::from_le_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for (i, shift) in SHIFTS.iter().enumerate() {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let k = (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let sum = a.wrapping_add(f).wrapping_add(k).wrapping_add(words[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(*shift));
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in state {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn signed_url(base: &str, query: &str) -> String {
    let sign = md5_hex(format!("{query}{SEC_KEY}").as_bytes());
    format!("{base}{query}&sign={sign}")
}

async fn get_json(cx: &CrawlContext, url: &str) -> Result<Value, PluginError> {
    let parsed =
        Url::parse(url).map_err(|_| derr(DecrypterRetryReason::PluginDefect, "invalid api url"))?;
    let resp = send(cx, RequestSpec::get(parsed)).await?;
    if resp.status == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "bilibili api not found",
        ));
    }
    let body = response_text(resp).await?;
    parse_json_text(&body)
}

async fn best_quality_durls(
    cx: &CrawlContext,
    base: &str,
    quality_query: impl Fn(&str) -> String,
) -> Result<Vec<Value>, PluginError> {
    let first_query = quality_query("0");
    let first = get_json(cx, &signed_url(base, &first_query)).await?;
    let accept_quality = first
        .get("accept_quality")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .and_then(json_scalar)
        .ok_or_else(|| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "bilibili response missing accept_quality",
            )
        })?;
    let final_query = quality_query(&accept_quality);
    let final_json = get_json(cx, &signed_url(base, &final_query)).await?;
    final_json
        .get("durl")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "bilibili response missing durl",
            )
        })
}

fn placeholder_url(cx: &CrawlContext) -> String {
    let counter = PLACEHOLDER_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "https://bilibilidecrypted.com/{}{}",
        cx.clock.now_ms(),
        counter
    )
}

fn durl_links(
    cx: &CrawlContext,
    base_title: &str,
    page_suffix: &str,
    ext: &str,
    durls: &[Value],
    start_index: usize,
) -> Result<Vec<CrawledLink>, PluginError> {
    let multi = durls.len() > 1;
    let mut links = Vec::with_capacity(durls.len());
    for (offset, durl) in durls.iter().enumerate() {
        let main_link = durl.get("url").and_then(json_scalar).ok_or_else(|| {
            derr(
                DecrypterRetryReason::PluginDefect,
                "bilibili durl missing url",
            )
        })?;
        let order = durl
            .get("order")
            .and_then(json_scalar)
            .unwrap_or_else(|| (offset + 1).to_string());
        let mut filename = format!("{base_title}{page_suffix}");
        if multi {
            filename.push_str(&format!(".part{order}"));
        }
        filename.push_str(&format!(".{ext}"));
        let url = placeholder_url(cx);
        let mut link = new_link(
            start_index + offset,
            &url,
            PluginId::hoster("bilibilidecrypted.com"),
            cx,
        );
        link.name = filename;
        link.size = Some(json_i64(durl, "size").unwrap_or(-1));
        link.properties
            .insert("mainLink".to_string(), Value::String(main_link.clone()));
        links.push(link);
    }
    Ok(links)
}

async fn create_video_page_links(
    cx: &CrawlContext,
    page: &Value,
    title: &str,
    page_size: usize,
    start_index: usize,
) -> Result<Vec<CrawledLink>, PluginError> {
    let cid = json_scalar(page.get("cid").unwrap_or(&Value::Null)).ok_or_else(|| {
        derr(
            DecrypterRetryReason::PluginDefect,
            "bilibili page missing cid",
        )
    })?;
    let page_no = json_scalar(page.get("page").unwrap_or(&Value::Null)).unwrap_or_default();
    let part = json_string(page, "part").unwrap_or_default();
    let query1 = format!("appkey={APP_KEY}&cid={cid}&otype=json");
    let durls = best_quality_durls(cx, API_URL, |quality| {
        format!("{query1}&qn={quality}&quality={quality}&type=")
    })
    .await?;
    let mut suffix = String::new();
    if !part.is_empty() && page_size > 1 {
        suffix = format!(" P{page_no} {part}");
    }
    durl_links(cx, title, &suffix, DEFAULT_EXT, &durls, start_index)
}

async fn create_bangumi_links(
    cx: &CrawlContext,
    title: &str,
    season_type: &str,
    cid: &str,
    start_index: usize,
) -> Result<Vec<CrawledLink>, PluginError> {
    let query1 = format!("appkey={APP_KEY}&cid={cid}&module=bangumi&otype=json");
    let durls = best_quality_durls(cx, BANGUMI_API_URL, |quality| {
        format!("{query1}&qn={quality}&quality={quality}&season_type={season_type}&type=")
    })
    .await?;
    durl_links(cx, title, "", DEFAULT_EXT, &durls, start_index)
}

async fn check_geo_bangumi(
    cx: &CrawlContext,
    season_id: &str,
    season_type: &str,
) -> Result<bool, PluginError> {
    let url = format!("{BANGUMI_API_GEO_CHECK}{season_id}&season_type={season_type}");
    let json = get_json(cx, &url).await?;
    Ok(json_string(&json, "area_limit").as_deref() == Some("0"))
}

async fn decrypt_inner(
    cx: &CrawlContext,
    parameter: &str,
) -> Result<Vec<CrawledLink>, PluginError> {
    let parsed = parse_url(parameter)?;
    let resp = send(cx, RequestSpec::get(parsed)).await?;
    if resp.status == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "bilibili page not found",
        ));
    }
    let body = response_text(resp).await?;
    let state = INITIAL_STATE_RE
        .captures(&body)
        .and_then(|caps| caps.get(1))
        .and_then(|m| serde_json::from_str::<Value>(m.as_str()).ok());
    let Some(entries) = state else {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "bilibili page offline",
        ));
    };
    let err_code = json_i64(&entries, "error/code").unwrap_or(SUCCESS_OK);
    if err_code == 404 {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "bilibili page offline",
        ));
    }
    if !parameter.contains("/bangumi/") {
        let title = json_string(&entries, "videoData/title")
            .ok_or_else(|| derr(DecrypterRetryReason::PluginDefect, "bilibili missing title"))?
            .trim()
            .to_string();
        let pages = json_walk(&entries, "videoData/pages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let page_assignment = PAGE_PARAM_RE
            .captures(parameter)
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse::<usize>().ok());
        let selected: Vec<&Value> = if let Some(page_no) = page_assignment {
            if pages.len() > 1 {
                let index = page_no.checked_sub(1).filter(|idx| *idx < pages.len());
                let Some(index) = index else {
                    return Err(derr(
                        DecrypterRetryReason::PluginDefect,
                        "bilibili page selection out of range",
                    ));
                };
                vec![&pages[index]]
            } else {
                pages.iter().collect()
            }
        } else {
            pages.iter().collect()
        };
        let mut links = Vec::new();
        for page in selected {
            check_cancel(cx)?;
            let page_links =
                create_video_page_links(cx, page, &title, pages.len(), links.len()).await?;
            links.extend(page_links);
        }
        return Ok(links);
    }
    if parameter.contains("/media/") {
        let season_id =
            json_scalar(json_walk(&entries, "mediaInfo/param/season_id").unwrap_or(&Value::Null))
                .unwrap_or_else(|| "null".to_string());
        let season_type =
            json_scalar(json_walk(&entries, "mediaInfo/param/season_type").unwrap_or(&Value::Null))
                .unwrap_or_else(|| "null".to_string());
        if !check_geo_bangumi(cx, &season_id, &season_type).await? {
            return Err(derr(
                DecrypterRetryReason::FileNotFound,
                "bilibili bangumi geo blocked",
            ));
        }
        let media_title = json_string(&entries, "mediaInfo/chn_name")
            .ok_or_else(|| derr(DecrypterRetryReason::PluginDefect, "bilibili missing title"))?
            .trim()
            .to_string();
        let episodes = json_walk(&entries, "mediaInfo/episodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut links = Vec::new();
        for episode in &episodes {
            check_cancel(cx)?;
            let ei = json_scalar(episode.get("index").unwrap_or(&Value::Null))
                .unwrap_or_else(|| "null".to_string());
            let et = json_string(episode, "index_title").unwrap_or_default();
            let title = format!("{media_title} EP{ei} {et}");
            let cid = json_scalar(episode.get("cid").unwrap_or(&Value::Null))
                .unwrap_or_else(|| "null".to_string());
            let page_links =
                create_bangumi_links(cx, &title, &season_type, &cid, links.len()).await?;
            links.extend(page_links);
        }
        return Ok(links);
    }
    let season_id = json_scalar(json_walk(&entries, "mediaInfo/season_id").unwrap_or(&Value::Null))
        .unwrap_or_else(|| "null".to_string());
    let season_type =
        json_scalar(json_walk(&entries, "mediaInfo/season_type").unwrap_or(&Value::Null))
            .unwrap_or_else(|| "null".to_string());
    if !check_geo_bangumi(cx, &season_id, &season_type).await? {
        return Err(derr(
            DecrypterRetryReason::FileNotFound,
            "bilibili bangumi geo blocked",
        ));
    }
    let media_title = json_string(&entries, "mediaInfo/title")
        .ok_or_else(|| derr(DecrypterRetryReason::PluginDefect, "bilibili missing title"))?
        .trim()
        .to_string();
    let ei = json_scalar(json_walk(&entries, "epInfo/index").unwrap_or(&Value::Null))
        .unwrap_or_else(|| "null".to_string());
    let et = json_string(&entries, "epInfo/index_title").unwrap_or_default();
    let title = format!("{media_title} EP{ei} {et}");
    let cid = json_scalar(json_walk(&entries, "epInfo/cid").unwrap_or(&Value::Null))
        .unwrap_or_else(|| "null".to_string());
    create_bangumi_links(cx, &title, &season_type, &cid, 0).await
}

#[async_trait]
impl DecrypterPlugin for BilibiliComDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::empty()
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        check_cancel(cx)?;
        let links = decrypt_inner(cx, input.url.trim()).await?;
        check_cancel(cx)?;
        cx.distribute(links);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rd_http::Method;
    use rd_plugin_api::testkit::{CrawlHarness, FixtureResponse};
    use rd_plugin_api::PluginErrorKind;

    use super::*;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[tokio::test]
    async fn video_page_selection_and_signed_playurl_api() {
        let plugin = BilibiliComDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let state = r#"<html><script>window.__INITIAL_STATE__={"aid":"123","videoData":{"title":"Demo Title","pages":[{"cid":111,"page":1,"part":"Part1"},{"cid":456,"page":2,"part":"Part2"}]}};</script></html>"#;
        harness.expect(
            Method::Get,
            "https://www.bilibili.com/video/av123/?p=2",
            FixtureResponse::ok().text(state),
        );
        harness.expect(
            Method::Get,
            "https://interface.bilibili.com/v2/playurl*",
            FixtureResponse::ok().text(r#"{"accept_quality":[80,64]}"#),
        );
        harness.expect(
            Method::Get,
            "https://interface.bilibili.com/v2/playurl*",
            FixtureResponse::ok()
                .text(r#"{"durl":[{"url":"https://cdn.test/video.mp4","size":777,"order":1}]}"#),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.bilibili.com/video/av123/?p=2"),
                &mut cx,
            )
            .await
            .expect("video");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert!(links[0].url.starts_with("https://bilibilidecrypted.com/"));
        assert_eq!(links[0].name, "Demo Title P2 Part2.flv");
        assert_eq!(links[0].size, Some(777));
        assert_eq!(
            links[0].properties.get("mainLink"),
            Some(&Value::String("https://cdn.test/video.mp4".to_string()))
        );
        assert_eq!(
            links[0].plugin_id,
            PluginId::hoster("bilibilidecrypted.com")
        );
        let recorded = harness.recorded();
        assert_eq!(recorded.len(), 3);
        assert!(recorded[1]
            .url
            .as_str()
            .contains("qn=0&quality=0&type=&sign="));
        assert!(recorded[2]
            .url
            .as_str()
            .contains("qn=80&quality=80&type=&sign="));
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn bangumi_play_checks_geo_and_emits_episode_link() {
        let plugin = BilibiliComDecrypter::new();
        let harness = CrawlHarness::new(plugin.id().clone());
        let state = r#"<html><script>window.__INITIAL_STATE__={"mediaInfo":{"title":"Show","season_id":"42","season_type":"1"},"epInfo":{"index":"1","index_title":"Ep One","cid":"900"}};</script></html>"#;
        harness.expect(
            Method::Get,
            "https://www.bilibili.com/bangumi/play/ep1",
            FixtureResponse::ok().text(state),
        );
        harness.expect(
            Method::Get,
            "https://bangumi.bilibili.com/view/web_api/season/user/status*",
            FixtureResponse::ok().text(r#"{"area_limit":0}"#),
        );
        harness.expect(
            Method::Get,
            "https://bangumi.bilibili.com/player/web_api/v2/playurl*",
            FixtureResponse::ok().text(r#"{"accept_quality":[64]}"#),
        );
        harness.expect(
            Method::Get,
            "https://bangumi.bilibili.com/player/web_api/v2/playurl*",
            FixtureResponse::ok()
                .text(r#"{"durl":[{"url":"https://cdn.test/ep.flv","size":55,"order":1}]}"#),
        );
        let mut cx = harness.context();
        plugin
            .decrypt(
                CryptedLink::new("https://www.bilibili.com/bangumi/play/ep1"),
                &mut cx,
            )
            .await
            .expect("bangumi");
        let links = harness.links();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "Show EP1 Ep One.flv");
        assert_eq!(
            links[0].properties.get("mainLink"),
            Some(&Value::String("https://cdn.test/ep.flv".to_string()))
        );
        harness.assert_all_consumed();
    }

    #[tokio::test]
    async fn missing_state_and_404_are_file_not_found() {
        let plugin = BilibiliComDecrypter::new();
        let gone = CrawlHarness::new(plugin.id().clone());
        gone.expect(
            Method::Get,
            "https://www.bilibili.com/video/av404",
            FixtureResponse::new(404).text("missing"),
        );
        let mut cx = gone.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.bilibili.com/video/av404"),
                &mut cx,
            )
            .await
            .expect_err("404");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );

        let offline = CrawlHarness::new(plugin.id().clone());
        offline.expect(
            Method::Get,
            "https://www.bilibili.com/video/av9",
            FixtureResponse::ok().text("<html>no state</html>"),
        );
        let mut cx = offline.context();
        let err = plugin
            .decrypt(
                CryptedLink::new("https://www.bilibili.com/video/av9"),
                &mut cx,
            )
            .await
            .expect_err("offline");
        assert_eq!(
            err.kind,
            PluginErrorKind::Decrypter(DecrypterRetryReason::FileNotFound)
        );
    }
}
