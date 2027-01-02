//! HLS (m3u8) download: playlist fetch, variant selection, optional init segment and
//! sequential segment concatenation into the task `.part` file.

use futures::StreamExt;
use rd_core::{topics, CandidateResult, Clock, LinkId, PackageId};
use rd_http::{BrowserProfile, HttpError, RequestSpec};
use rd_plugin_api::DownloadableSpec;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::candidate::{classify_http_error, NETWORK_ISSUES_WAIT};
use crate::ranges::RangeSet;
use crate::task::{is_no_space, LinkProgress, PartFile, TaskDeps, TransferOutcome};

/// HLS URL from a spec URL: `m3u8://` virtual links strip the prefix, HTTP(S) URLs
/// must end in `.m3u8` (case-insensitive).
pub fn hls_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("m3u8://"))
    {
        return Some(repair_nested_scheme(&trimmed[7..]));
    }
    let url = Url::parse(trimmed).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.path().to_ascii_lowercase().ends_with(".m3u8"))
        .then(|| trimmed.to_string())
}

/// Restore the nested scheme colon removed by URL normalization of `m3u8://https://...`.
fn repair_nested_scheme(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("https//") {
        format!("https://{rest}")
    } else if let Some(rest) = raw.strip_prefix("http//") {
        format!("http://{rest}")
    } else {
        raw.to_string()
    }
}

fn resolve_uri(base: &Url, raw: &str) -> Option<Url> {
    base.join(raw.trim()).ok()
}

fn attribute<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attrs.trim();
    while !rest.is_empty() {
        let (key, after_eq) = rest.split_once('=')?;
        let key = key.trim();
        let after_eq = after_eq.trim_start();
        let (value, next) = if let Some(after_quote) = after_eq.strip_prefix('"') {
            let end = after_quote.find('"')?;
            (&after_quote[..end], after_quote[end + 1..].trim_start())
        } else {
            let end = after_eq.find(',').unwrap_or(after_eq.len());
            (after_eq[..end].trim(), after_eq[end..].trim_start())
        };
        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
        rest = next.strip_prefix(',')?.trim_start();
    }
    None
}

fn choose_variant(text: &str, base: &Url) -> Result<Option<Url>, String> {
    let mut saw_master = false;
    let mut pending_bandwidth: Option<u64> = None;
    let mut best: Option<(u64, Url)> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(attrs) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            saw_master = true;
            let bandwidth = attribute(attrs, "BANDWIDTH")
                .and_then(|v| v.trim().trim_matches('"').parse::<u64>().ok())
                .unwrap_or(0);
            pending_bandwidth = Some(bandwidth);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some(bandwidth) = pending_bandwidth.take() else {
            continue;
        };
        let Some(url) = resolve_uri(base, line) else {
            return Err(format!("invalid HLS variant URL: {line}"));
        };
        if best
            .as_ref()
            .is_none_or(|(current, _)| bandwidth > *current)
        {
            best = Some((bandwidth, url));
        }
    }
    if pending_bandwidth.is_some() {
        return Err("HLS master playlist variant missing URI".to_string());
    }
    if saw_master && best.is_none() {
        return Err("HLS master playlist has no variants".to_string());
    }
    Ok(best.map(|(_, url)| url))
}

struct MediaPlaylist {
    init: Option<Url>,
    segments: Vec<Url>,
}

fn parse_media(text: &str, base: &Url) -> Result<MediaPlaylist, String> {
    let mut init = None;
    let mut segments = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(attrs) = line.strip_prefix("#EXT-X-KEY:") {
            if let Some(method) = attribute(attrs, "METHOD") {
                if !method.eq_ignore_ascii_case("NONE") {
                    return Err(format!(
                        "HLS stream is encrypted: unsupported EXT-X-KEY METHOD={method}"
                    ));
                }
            }
            continue;
        }
        if let Some(attrs) = line.strip_prefix("#EXT-X-MAP:") {
            if init.is_none() {
                if let Some(uri) = attribute(attrs, "URI") {
                    let url = resolve_uri(base, uri)
                        .ok_or_else(|| format!("invalid HLS init segment URL: {uri}"))?;
                    init = Some(url);
                }
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let url =
            resolve_uri(base, line).ok_or_else(|| format!("invalid HLS segment URL: {line}"))?;
        segments.push(url);
    }
    if segments.is_empty() {
        return Err("HLS playlist has no segments".to_string());
    }
    Ok(MediaPlaylist { init, segments })
}

/// One HLS transfer bound to the task's `.part` file and dependencies.
pub(crate) struct HlsJob<'a> {
    pub url: String,
    pub link_id: LinkId,
    pub package_id: PackageId,
    pub spec: &'a DownloadableSpec,
    pub part: &'a PartFile,
    pub ranges: &'a mut RangeSet,
    pub deps: &'a TaskDeps,
    pub profile: &'a mut BrowserProfile,
    pub cancel: &'a CancellationToken,
    pub last_emit_ms: &'a mut Option<i64>,
}

fn failed(message: impl Into<String>) -> TransferOutcome {
    TransferOutcome::Http {
        result: CandidateResult::Failed,
        wait: None,
        message: message.into(),
    }
}

fn http_error_outcome(err: &HttpError) -> TransferOutcome {
    if matches!(err, HttpError::Cancelled) {
        return TransferOutcome::Stopped;
    }
    let (result, wait) = classify_http_error(err);
    if result == CandidateResult::Stopped {
        return TransferOutcome::Stopped;
    }
    TransferOutcome::Http {
        result,
        wait,
        message: err.to_string(),
    }
}

fn status_outcome(url: &Url, status: u16) -> TransferOutcome {
    TransferOutcome::Http {
        result: CandidateResult::Retry,
        wait: Some(NETWORK_ISSUES_WAIT),
        message: format!("unexpected http status {status} for {url}"),
    }
}

impl HlsJob<'_> {
    fn request_spec(&self, url: &Url) -> RequestSpec {
        let mut req = RequestSpec::get(url.clone()).header("Accept-Encoding", "identity");
        for (k, v) in &self.spec.headers {
            req = req.header(k.clone(), v.clone());
        }
        req
    }

    async fn send(&mut self, url: &Url) -> Result<rd_http::Response, TransferOutcome> {
        let req = self.request_spec(url);
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(TransferOutcome::Stopped),
            result = self.deps.http.request(self.profile, req) => match result {
                Ok(resp) => Ok(resp),
                Err(err) => Err(http_error_outcome(&err)),
            },
        }
    }

    async fn fetch_playlist(&mut self, url: &Url) -> Result<(String, Url), TransferOutcome> {
        let resp = self.send(url).await?;
        if !(200..300).contains(&resp.status) {
            return Err(status_outcome(url, resp.status));
        }
        let final_url = resp.url.clone();
        let body = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(TransferOutcome::Stopped),
            body = resp.body.bytes() => match body {
                Ok(body) => body,
                Err(err) => return Err(http_error_outcome(&err)),
            },
        };
        Ok((String::from_utf8_lossy(&body).into_owned(), final_url))
    }

    async fn write_resource(&mut self, url: &Url, offset: &mut u64) -> Result<(), TransferOutcome> {
        let resp = self.send(url).await?;
        if !(200..300).contains(&resp.status) {
            return Err(status_outcome(url, resp.status));
        }
        let mut stream = resp.body.stream();
        loop {
            if self.cancel.is_cancelled() {
                return Err(TransferOutcome::Stopped);
            }
            let next = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(TransferOutcome::Stopped),
                item = stream.next() => item,
            };
            let Some(item) = next else {
                break;
            };
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => return Err(http_error_outcome(&err)),
            };
            if chunk.is_empty() {
                continue;
            }
            let cap = self.deps.config.buffer_bytes.max(1);
            let mut remaining = chunk;
            while !remaining.is_empty() {
                if self.cancel.is_cancelled() {
                    return Err(TransferOutcome::Stopped);
                }
                let take = remaining.len().min(cap);
                let piece = remaining.split_to(take);
                let len = piece.len() as u64;
                if self
                    .deps
                    .limiter
                    .acquire(self.link_id, len, self.cancel)
                    .await
                    .is_err()
                {
                    return Err(TransferOutcome::Stopped);
                }
                if let Err(err) = self.part.write_at(*offset, piece).await {
                    return Err(if is_no_space(&err) {
                        TransferOutcome::DiskFull
                    } else {
                        TransferOutcome::Io { error: err }
                    });
                }
                self.ranges.mark(*offset, len);
                *offset += len;
            }
            let now = self.deps.clock.now_ms();
            self.maybe_emit_progress(None, now, false);
        }
        Ok(())
    }

    fn maybe_emit_progress(&mut self, total: Option<u64>, now_ms: i64, force: bool) {
        let interval = self.deps.config.progress_emit_interval_ms.max(1);
        let due = force
            || self
                .last_emit_ms
                .is_none_or(|last| now_ms - last >= interval);
        if !due {
            return;
        }
        *self.last_emit_ms = Some(now_ms);
        let bytes = self.ranges.total_marked() as i64;
        let total = total.map(|t| t as i64);
        self.deps.events.publish_simple(
            topics::DOWNLOADS_PROGRESS,
            json!({
                "link_id": self.link_id.0,
                "package_id": self.package_id.0,
                "bytes_loaded": bytes,
                "bytes_total": total,
                "speed_bps": 0,
                "ts_ms": now_ms,
            }),
        );
        if let Some(hook) = &self.deps.progress_hook {
            hook(LinkProgress {
                link_id: self.link_id,
                package_id: self.package_id,
                bytes_loaded: bytes,
                bytes_total: total,
                speed_bps: 0,
            });
        }
    }
}

/// Run one HLS download into the `.part` file, returning once every segment is written.
pub(crate) async fn download(mut job: HlsJob<'_>) -> TransferOutcome {
    if job.cancel.is_cancelled() {
        return TransferOutcome::Stopped;
    }
    let Ok(initial) = Url::parse(&job.url) else {
        return failed(format!("invalid HLS url: {}", job.url));
    };
    let (mut text, mut base) = match job.fetch_playlist(&initial).await {
        Ok(value) => value,
        Err(outcome) => return outcome,
    };
    match choose_variant(&text, &base) {
        Ok(Some(variant)) => {
            let (variant_text, variant_url) = match job.fetch_playlist(&variant).await {
                Ok(value) => value,
                Err(outcome) => return outcome,
            };
            text = variant_text;
            base = variant_url;
        }
        Ok(None) => {}
        Err(message) => return failed(message),
    }
    let playlist = match parse_media(&text, &base) {
        Ok(playlist) => playlist,
        Err(message) => return failed(message),
    };
    let mut offset = 0u64;
    if let Some(init) = &playlist.init {
        if let Err(outcome) = job.write_resource(init, &mut offset).await {
            return outcome;
        }
    }
    for segment in &playlist.segments {
        if job.cancel.is_cancelled() {
            return TransferOutcome::Stopped;
        }
        if let Err(outcome) = job.write_resource(segment, &mut offset).await {
            return outcome;
        }
    }
    let now = job.deps.clock.now_ms();
    job.maybe_emit_progress(Some(offset), now, true);
    TransferOutcome::Completed { total: offset }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_m3u8_scheme_http_paths_and_ignores_other_urls() {
        assert_eq!(
            hls_url("m3u8://https://cdn.test/live/master.m3u8").as_deref(),
            Some("https://cdn.test/live/master.m3u8")
        );
        assert_eq!(
            hls_url("M3U8://https://cdn.test/live/master.m3u8?token=1").as_deref(),
            Some("https://cdn.test/live/master.m3u8?token=1")
        );
        assert_eq!(
            hls_url("m3u8://https//cdn.test/live/master.m3u8").as_deref(),
            Some("https://cdn.test/live/master.m3u8")
        );
        assert_eq!(
            hls_url("https://cdn.test/live/MASTER.M3U8?token=1").as_deref(),
            Some("https://cdn.test/live/MASTER.M3U8?token=1")
        );
        assert_eq!(hls_url("https://cdn.test/video.mp4"), None);
        assert_eq!(hls_url("m3u8://"), Some(String::new()));
    }

    #[test]
    fn chooses_highest_bandwidth_variant_and_resolves_relative_urls() {
        let base = Url::parse("https://cdn.test/hls/master.m3u8").unwrap();
        let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360\nlow/index.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1080x1920,CODECS=\"avc1.640028,mp4a.40.2\"\nhigh/index.m3u8?token=2\n";
        let chosen = choose_variant(text, &base).unwrap().unwrap();
        assert_eq!(
            chosen.as_str(),
            "https://cdn.test/hls/high/index.m3u8?token=2"
        );
        let media = "#EXTM3U\n#EXTINF:1.0,\nsegments/0001.ts\n#EXT-X-ENDLIST\n";
        assert_eq!(choose_variant(media, &base).unwrap(), None);
    }

    #[test]
    fn parses_init_map_and_relative_segment_order() {
        let base = Url::parse("https://cdn.test/hls/variant/index.m3u8").unwrap();
        let text = "#EXTM3U\n#EXT-X-KEY:METHOD=NONE\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1.0,\n# comment\n\nseg_1.ts\n#EXTINF:1.0,\n../seg_2.ts?token=1\n#EXT-X-ENDLIST\n";
        let playlist = parse_media(text, &base).unwrap();
        assert_eq!(
            playlist.init.unwrap().as_str(),
            "https://cdn.test/hls/variant/init.mp4"
        );
        let segments: Vec<String> = playlist
            .segments
            .iter()
            .map(|url| url.to_string())
            .collect();
        assert_eq!(
            segments,
            vec![
                "https://cdn.test/hls/variant/seg_1.ts".to_string(),
                "https://cdn.test/hls/seg_2.ts?token=1".to_string(),
            ]
        );
    }

    #[test]
    fn rejects_encrypted_playlist_before_segment_download() {
        let base = Url::parse("https://cdn.test/hls/variant.m3u8").unwrap();
        let text = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\n#EXTINF:1.0,\nseg.ts\n";
        let err = parse_media(text, &base).err().unwrap();
        assert!(err.contains("encrypted"));
        assert!(err.contains("AES-128"));
        let empty = parse_media("#EXTM3U\n#EXT-X-ENDLIST\n", &base)
            .err()
            .unwrap();
        assert!(empty.contains("no segments"));
    }
}
