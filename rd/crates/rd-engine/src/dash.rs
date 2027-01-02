//! Static DASH (MPD) download: manifest fetch, highest-bandwidth Representation selection,
//! optional init segment and sequential segment concatenation into the task `.part` file.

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

/// DASH URL from a spec URL: `dash://` virtual links strip the prefix, HTTP(S) URLs
/// must end in `.mpd` (case-insensitive).
pub fn dash_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dash://"))
    {
        return Some(repair_nested_scheme(&trimmed[7..]));
    }
    let url = Url::parse(trimmed).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.path().to_ascii_lowercase().ends_with(".mpd"))
        .then(|| trimmed.to_string())
}

/// Restore the nested scheme colon removed by URL normalization of `dash://https://...`.
fn repair_nested_scheme(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("https//") {
        format!("https://{rest}")
    } else if let Some(rest) = raw.strip_prefix("http//") {
        format!("http://{rest}")
    } else {
        raw.to_string()
    }
}

#[derive(Debug)]
pub(crate) struct DashManifest {
    pub(crate) init: Option<Url>,
    pub(crate) segments: Vec<Url>,
}

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const NANOS_PER_MINUTE: u128 = 60 * NANOS_PER_SECOND;
const NANOS_PER_HOUR: u128 = 60 * NANOS_PER_MINUTE;
const NANOS_PER_DAY: u128 = 24 * NANOS_PER_HOUR;

fn duration_error(raw: &str) -> String {
    format!("invalid DASH duration: {raw}")
}

fn parse_unsigned(raw: &str) -> Option<u128> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn split_digits(raw: &str) -> (&str, &str) {
    let idx = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    raw.split_at(idx)
}

fn parse_seconds_ns(raw: &str, original: &str) -> Result<u128, String> {
    let (whole, frac) = match raw.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (raw, None),
    };
    let whole = parse_unsigned(whole).ok_or_else(|| duration_error(original))?;
    let mut ns = whole
        .checked_mul(NANOS_PER_SECOND)
        .ok_or_else(|| duration_error(original))?;
    if let Some(frac) = frac {
        if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(duration_error(original));
        }
        let padded = format!("{frac:0<9}");
        let frac_ns: u128 = padded.parse().map_err(|_| duration_error(original))?;
        ns = ns
            .checked_add(frac_ns)
            .ok_or_else(|| duration_error(original))?;
    }
    Ok(ns)
}

/// ISO-8601 duration to nanoseconds: `P[nD][T[nH][nM][n[.fraction]S]]`.
fn parse_duration_ns(raw: &str) -> Result<u128, String> {
    let fail = || duration_error(raw);
    let rest = raw.strip_prefix('P').ok_or_else(fail)?;
    if rest.is_empty() {
        return Err(fail());
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date, time)) => (date, Some(time)),
        None => (rest, None),
    };
    let mut total: u128 = 0;
    if !date_part.is_empty() {
        let digits = date_part.strip_suffix('D').ok_or_else(fail)?;
        let days = parse_unsigned(digits).ok_or_else(fail)?;
        let days_ns = days.checked_mul(NANOS_PER_DAY).ok_or_else(fail)?;
        total = total.checked_add(days_ns).ok_or_else(fail)?;
    }
    if let Some(time_part) = time_part {
        if time_part.is_empty() {
            return Err(fail());
        }
        let mut rest = time_part;
        if !rest.is_empty() {
            let (digits, tail) = split_digits(rest);
            if let Some(after) = tail.strip_prefix('H') {
                let hours = parse_unsigned(digits).ok_or_else(fail)?;
                let hours_ns = hours.checked_mul(NANOS_PER_HOUR).ok_or_else(fail)?;
                total = total.checked_add(hours_ns).ok_or_else(fail)?;
                rest = after;
            }
        }
        if !rest.is_empty() {
            let (digits, tail) = split_digits(rest);
            if let Some(after) = tail.strip_prefix('M') {
                let minutes = parse_unsigned(digits).ok_or_else(fail)?;
                let minutes_ns = minutes.checked_mul(NANOS_PER_MINUTE).ok_or_else(fail)?;
                total = total.checked_add(minutes_ns).ok_or_else(fail)?;
                rest = after;
            }
        }
        if !rest.is_empty() {
            let digits = rest.strip_suffix('S').ok_or_else(fail)?;
            let seconds_ns = parse_seconds_ns(digits, raw)?;
            total = total.checked_add(seconds_ns).ok_or_else(fail)?;
            rest = "";
        }
        if !rest.is_empty() {
            return Err(fail());
        }
    }
    if date_part.is_empty() && time_part.is_none() {
        return Err(fail());
    }
    Ok(total)
}

fn is_element_named(node: &roxmltree::Node<'_, '_>, name: &str) -> bool {
    node.is_element() && node.tag_name().name() == name
}

fn child_by_name<'a, 'input>(
    parent: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    parent.children().find(|n| is_element_named(n, name))
}

fn has_child(parent: roxmltree::Node<'_, '_>, name: &str) -> bool {
    child_by_name(parent, name).is_some()
}

#[derive(Default)]
struct TemplateAttrs {
    media: Option<String>,
    initialization: Option<String>,
    duration: Option<String>,
    timescale: Option<String>,
    start_number: Option<String>,
    timeline: bool,
}

enum Descriptor<'a, 'input> {
    Template(TemplateAttrs),
    List(roxmltree::Node<'a, 'input>),
    Base,
}

fn merge_template(attrs: &mut TemplateAttrs, node: roxmltree::Node<'_, '_>) {
    if let Some(value) = node.attribute("media") {
        attrs.media = Some(value.to_string());
    }
    if let Some(value) = node.attribute("initialization") {
        attrs.initialization = Some(value.to_string());
    }
    if let Some(value) = node.attribute("duration") {
        attrs.duration = Some(value.to_string());
    }
    if let Some(value) = node.attribute("timescale") {
        attrs.timescale = Some(value.to_string());
    }
    if let Some(value) = node.attribute("startNumber") {
        attrs.start_number = Some(value.to_string());
    }
    if has_child(node, "SegmentTimeline") {
        attrs.timeline = true;
    }
}

fn format_value(value: u64, format: Option<&str>) -> Result<String, String> {
    let Some(format) = format else {
        return Ok(value.to_string());
    };
    if format == "%d" {
        return Ok(value.to_string());
    }
    if let Some(rest) = format.strip_prefix("%0").and_then(|r| r.strip_suffix('d')) {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(width) = rest.parse::<usize>() {
                if (1..=32).contains(&width) {
                    return Ok(format!("{value:0width$}"));
                }
            }
        }
    }
    Err(format!("unsupported DASH template format: {format}"))
}

fn resolve_placeholder(
    token: &str,
    representation_id: Option<&str>,
    bandwidth: u64,
    number: u64,
    time: u64,
) -> Result<String, String> {
    let (name, format) = match token.split_once('%') {
        Some((name, rest)) => (name, Some(format!("%{rest}"))),
        None => (token, None),
    };
    match name {
        "RepresentationID" => {
            if let Some(format) = format {
                return Err(format!("unsupported DASH template format: {format}"));
            }
            let id = representation_id.ok_or_else(|| {
                "DASH Representation missing id for $RepresentationID$".to_string()
            })?;
            Ok(id.to_string())
        }
        "Bandwidth" => {
            if let Some(format) = format {
                return Err(format!("unsupported DASH template format: {format}"));
            }
            Ok(bandwidth.to_string())
        }
        "Number" => format_value(number, format.as_deref()),
        "Time" => format_value(time, format.as_deref()),
        _ => Err(format!("unsupported DASH template placeholder: ${name}$")),
    }
}

fn expand_template(
    template: &str,
    representation_id: Option<&str>,
    bandwidth: u64,
    number: u64,
    time: u64,
) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        if let Some(stripped) = after.strip_prefix('$') {
            out.push('$');
            rest = stripped;
            continue;
        }
        let Some(end) = after.find('$') else {
            return Err("unterminated DASH template placeholder".to_string());
        };
        let token = &after[..end];
        out.push_str(&resolve_placeholder(
            token,
            representation_id,
            bandwidth,
            number,
            time,
        )?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn has_index_placeholder(template: &str) -> bool {
    let mut rest = template;
    while let Some(idx) = rest.find('$') {
        let after = &rest[idx + 1..];
        if let Some(stripped) = after.strip_prefix('$') {
            rest = stripped;
            continue;
        }
        let Some(end) = after.find('$') else {
            return false;
        };
        let token = &after[..end];
        let name = token.split('%').next().unwrap_or(token);
        if name == "Number" || name == "Time" {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn resolve_template_url(base: &Url, expanded: String) -> Result<Url, String> {
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err("empty DASH URL in template".to_string());
    }
    base.join(trimmed)
        .map_err(|_| format!("invalid DASH URL: {expanded}"))
}

fn build_template_manifest(
    attrs: &TemplateAttrs,
    representation_id: Option<&str>,
    bandwidth: u64,
    period_ns: Option<u128>,
    base: &Url,
) -> Result<DashManifest, String> {
    let media = attrs
        .media
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "DASH SegmentTemplate missing media".to_string())?;
    let timescale = match attrs.timescale.as_deref() {
        Some(value) => value
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| format!("invalid DASH SegmentTemplate timescale: {value}"))?,
        None => 1,
    };
    let duration = attrs
        .duration
        .as_deref()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| "DASH SegmentTemplate missing duration".to_string())?;
    let start_number = match attrs.start_number.as_deref() {
        Some(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid DASH SegmentTemplate startNumber: {value}"))?,
        None => 1,
    };
    let period_ns = period_ns.ok_or_else(|| {
        "DASH static MPD missing mediaPresentationDuration/Period duration".to_string()
    })?;
    let numer = period_ns
        .checked_mul(timescale as u128)
        .ok_or_else(|| "invalid DASH SegmentTemplate duration".to_string())?;
    let denom = (duration as u128)
        .checked_mul(NANOS_PER_SECOND)
        .ok_or_else(|| "invalid DASH SegmentTemplate duration".to_string())?;
    let count = numer.div_ceil(denom);
    if count == 0 {
        return Err("DASH manifest has no segments".to_string());
    }
    let count = u64::try_from(count)
        .map_err(|_| "invalid DASH SegmentTemplate segment count".to_string())?;
    if count > 1 && !has_index_placeholder(media) {
        return Err("DASH SegmentTemplate media has no segment index placeholder".to_string());
    }
    let mut init = None;
    if let Some(init_template) = attrs.initialization.as_deref() {
        let expanded =
            expand_template(init_template, representation_id, bandwidth, start_number, 0)?;
        init = Some(resolve_template_url(base, expanded)?);
    }
    let end = start_number
        .checked_add(count)
        .ok_or_else(|| "invalid DASH SegmentTemplate startNumber".to_string())?;
    let mut segments = Vec::new();
    for number in start_number..end {
        let index = number - start_number;
        let time = index
            .checked_mul(duration)
            .ok_or_else(|| "invalid DASH SegmentTemplate time".to_string())?;
        let expanded = expand_template(media, representation_id, bandwidth, number, time)?;
        segments.push(resolve_template_url(base, expanded)?);
    }
    Ok(DashManifest { init, segments })
}

fn build_list_manifest(list: roxmltree::Node<'_, '_>, base: &Url) -> Result<DashManifest, String> {
    let mut init = None;
    if let Some(node) = child_by_name(list, "Initialization") {
        if node.attribute("range").is_some() {
            return Err("unsupported DASH byte-range initialization".to_string());
        }
        let source = node
            .attribute("sourceURL")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "DASH SegmentList Initialization missing sourceURL".to_string())?;
        init = Some(
            base.join(source)
                .map_err(|_| format!("invalid DASH URL: {source}"))?,
        );
    }
    let mut segments = Vec::new();
    for node in list
        .children()
        .filter(|n| is_element_named(n, "SegmentURL"))
    {
        if node.attribute("mediaRange").is_some() {
            return Err("unsupported DASH byte-range segment".to_string());
        }
        let media = node
            .attribute("media")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "DASH SegmentURL missing media".to_string())?;
        segments.push(
            base.join(media)
                .map_err(|_| format!("invalid DASH URL: {media}"))?,
        );
    }
    if segments.is_empty() {
        return Err("DASH SegmentList has no segments".to_string());
    }
    Ok(DashManifest { init, segments })
}

pub(crate) fn parse_manifest(text: &str, base: &Url) -> Result<DashManifest, String> {
    let doc =
        roxmltree::Document::parse(text).map_err(|err| format!("invalid DASH MPD XML: {err}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "MPD" {
        return Err("invalid DASH MPD: missing MPD root".to_string());
    }
    if let Some(kind) = root.attribute("type") {
        if !kind.eq_ignore_ascii_case("static") {
            if kind.eq_ignore_ascii_case("dynamic") {
                return Err("unsupported DASH MPD type=dynamic (static MPD required)".to_string());
            }
            return Err(format!("invalid DASH MPD type: {kind}"));
        }
    }
    let mut periods = root.children().filter(|n| is_element_named(n, "Period"));
    let period = periods
        .next()
        .ok_or_else(|| "DASH MPD has no periods".to_string())?;
    if periods.next().is_some() {
        return Err("unsupported DASH MPD with multiple periods".to_string());
    }
    let period_ns: Option<u128> = if let Some(duration) = period.attribute("duration") {
        Some(parse_duration_ns(duration)?)
    } else if let Some(total) = root.attribute("mediaPresentationDuration") {
        let total = parse_duration_ns(total)?;
        let start = match period.attribute("start") {
            Some(start) => parse_duration_ns(start)?,
            None => 0,
        };
        Some(
            total
                .checked_sub(start)
                .ok_or_else(|| "invalid DASH period duration".to_string())?,
        )
    } else {
        None
    };
    let mut selected: Option<(
        roxmltree::Node<'_, '_>,
        roxmltree::Node<'_, '_>,
        roxmltree::Node<'_, '_>,
        u64,
    )> = None;
    let mut rep_count = 0usize;
    for adaptation in period
        .children()
        .filter(|n| is_element_named(n, "AdaptationSet"))
    {
        for rep in adaptation
            .children()
            .filter(|n| is_element_named(n, "Representation"))
        {
            rep_count += 1;
            let bandwidth = rep
                .attribute("bandwidth")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            if selected
                .as_ref()
                .is_none_or(|(_, _, _, current)| bandwidth > *current)
            {
                selected = Some((period, adaptation, rep, bandwidth));
            }
        }
    }
    if rep_count == 0 {
        return Err("DASH MPD has no representations".to_string());
    }
    let (period, adaptation, rep, bandwidth) = selected.expect("representations counted");
    for node in [period, adaptation, rep] {
        if has_child(node, "ContentProtection") {
            return Err("unsupported DASH DRM ContentProtection".to_string());
        }
    }
    let mut descriptor: Option<Descriptor<'_, '_>> = None;
    for level in [period, adaptation, rep] {
        let mut found = None;
        let mut count = 0;
        for child in level.children().filter(|n| n.is_element()) {
            if matches!(
                child.tag_name().name(),
                "SegmentTemplate" | "SegmentList" | "SegmentBase"
            ) {
                count += 1;
                found = Some(child);
            }
        }
        if count > 1 {
            return Err(
                "invalid DASH segment descriptor: multiple segment descriptors".to_string(),
            );
        }
        let Some(node) = found else { continue };
        match node.tag_name().name() {
            "SegmentTemplate" => match &mut descriptor {
                Some(Descriptor::Template(attrs)) => merge_template(attrs, node),
                _ => {
                    let mut attrs = TemplateAttrs::default();
                    merge_template(&mut attrs, node);
                    descriptor = Some(Descriptor::Template(attrs));
                }
            },
            "SegmentList" => descriptor = Some(Descriptor::List(node)),
            "SegmentBase" => descriptor = Some(Descriptor::Base),
            _ => unreachable!("matched segment descriptor names"),
        }
    }
    match descriptor {
        Some(Descriptor::Template(attrs)) => {
            if attrs.timeline {
                return Err("unsupported DASH SegmentTimeline in SegmentTemplate".to_string());
            }
            build_template_manifest(
                &attrs,
                rep.attribute("id").filter(|id| !id.is_empty()),
                bandwidth,
                period_ns,
                base,
            )
        }
        Some(Descriptor::List(node)) => build_list_manifest(node, base),
        Some(Descriptor::Base) => Err("unsupported DASH SegmentBase segment format".to_string()),
        None => Err("DASH Representation has no supported segment format".to_string()),
    }
}

/// One DASH transfer bound to the task's `.part` file and dependencies.
pub(crate) struct DashJob<'a> {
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

impl DashJob<'_> {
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

    async fn fetch_manifest(&mut self, url: &Url) -> Result<(String, Url), TransferOutcome> {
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

/// Run one DASH download into the `.part` file, returning once every segment is written.
pub(crate) async fn download(mut job: DashJob<'_>) -> TransferOutcome {
    if job.cancel.is_cancelled() {
        return TransferOutcome::Stopped;
    }
    let Ok(initial) = Url::parse(&job.url) else {
        return failed(format!("invalid DASH url: {}", job.url));
    };
    let (text, base) = match job.fetch_manifest(&initial).await {
        Ok(value) => value,
        Err(outcome) => return outcome,
    };
    let manifest = match parse_manifest(&text, &base) {
        Ok(manifest) => manifest,
        Err(message) => return failed(message),
    };
    let mut offset = 0u64;
    if let Some(init) = &manifest.init {
        if let Err(outcome) = job.write_resource(init, &mut offset).await {
            return outcome;
        }
    }
    for segment in &manifest.segments {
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

    fn base_url() -> Url {
        Url::parse("https://cdn.test/video/manifest.mpd").unwrap()
    }

    fn parse(mpd: &str) -> Result<DashManifest, String> {
        parse_manifest(mpd, &base_url())
    }

    #[test]
    fn detects_dash_scheme_http_mpd_paths_and_ignores_other_urls() {
        assert_eq!(
            dash_url("dash://https://cdn.test/live/manifest.mpd?token=1").as_deref(),
            Some("https://cdn.test/live/manifest.mpd?token=1")
        );
        assert_eq!(
            dash_url("DASH://https://cdn.test/live/manifest.mpd?token=1").as_deref(),
            Some("https://cdn.test/live/manifest.mpd?token=1")
        );
        assert_eq!(
            dash_url("dash://https//cdn.test/live/manifest.mpd").as_deref(),
            Some("https://cdn.test/live/manifest.mpd")
        );
        assert_eq!(
            dash_url("https://cdn.test/live/MANIFEST.MPD?token=1").as_deref(),
            Some("https://cdn.test/live/MANIFEST.MPD?token=1")
        );
        assert_eq!(dash_url("https://cdn.test/video.mp4"), None);
        assert_eq!(dash_url("dash://"), Some(String::new()));
    }

    #[test]
    fn parses_static_segment_template_highest_bandwidth_and_expands_order() {
        let mpd = r#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT4S">
  <Period>
    <AdaptationSet>
      <Representation id="low" bandwidth="500000">
        <SegmentTemplate timescale="1000" duration="2000" startNumber="5" media="low/$Number$.m4s"/>
      </Representation>
      <Representation id="high" bandwidth="2000000">
        <SegmentTemplate timescale="1000" duration="2000" startNumber="5" initialization="init-$RepresentationID$-$Bandwidth$.mp4" media="chunks/$Number%03d$-$Time$.m4s"/>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
        let manifest = parse(mpd).expect("parse template manifest");
        assert_eq!(
            manifest.init.as_ref().map(Url::as_str),
            Some("https://cdn.test/video/init-high-2000000.mp4")
        );
        let segments: Vec<&str> = manifest.segments.iter().map(Url::as_str).collect();
        assert_eq!(
            segments,
            vec![
                "https://cdn.test/video/chunks/005-0.m4s",
                "https://cdn.test/video/chunks/006-2000.m4s",
            ]
        );
    }

    #[test]
    fn parses_segment_list_initialization_and_segment_order() {
        let mpd = r#"<MPD type="static" mediaPresentationDuration="PT4S">
  <Period>
    <AdaptationSet>
      <Representation id="v" bandwidth="1000">
        <SegmentList>
          <Initialization sourceURL="init.mp4"/>
          <SegmentURL media="seg1.m4s?x=1&amp;y=2"/>
          <SegmentURL media="seg2.m4s"/>
        </SegmentList>
      </Representation>
    </AdaptationSet>
  </Period>
</MPD>"#;
        let manifest = parse(mpd).expect("parse list manifest");
        assert_eq!(
            manifest.init.as_ref().map(Url::as_str),
            Some("https://cdn.test/video/init.mp4")
        );
        let segments: Vec<&str> = manifest.segments.iter().map(Url::as_str).collect();
        assert_eq!(
            segments,
            vec![
                "https://cdn.test/video/seg1.m4s?x=1&y=2",
                "https://cdn.test/video/seg2.m4s",
            ]
        );
    }

    #[test]
    fn expands_literal_dollar_and_rejects_unknown_placeholder_and_missing_representation_id() {
        assert_eq!(
            expand_template("a$$b$Number$", Some("r"), 100, 7, 0).unwrap(),
            "a$b7"
        );
        let err = expand_template("$Foo$", Some("r"), 0, 1, 0).unwrap_err();
        assert!(
            err.contains("unsupported DASH template placeholder: $Foo$"),
            "{err}"
        );
        let err = expand_template("$RepresentationID$.m4s", None, 0, 1, 0).unwrap_err();
        assert!(
            err.contains("DASH Representation missing id for $RepresentationID$"),
            "{err}"
        );
        let err = expand_template("$Number%033d$", Some("r"), 0, 1, 0).unwrap_err();
        assert!(
            err.contains("unsupported DASH template format: %033d"),
            "{err}"
        );
        let err = expand_template("$Number", Some("r"), 0, 1, 0).unwrap_err();
        assert!(
            err.contains("unterminated DASH template placeholder"),
            "{err}"
        );
    }

    #[test]
    fn rejects_empty_representation_id_for_representation_id_placeholder() {
        let mpd = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="" bandwidth="1"><SegmentTemplate timescale="1000" duration="2000" initialization="$RepresentationID$-init.mp4" media="seg-$Number$.m4s"/></Representation></AdaptationSet></Period></MPD>"#;
        let err = parse(mpd).unwrap_err();
        assert!(
            err.contains("DASH Representation missing id for $RepresentationID$"),
            "{err}"
        );
    }

    #[test]
    fn parses_iso_durations_and_rejects_invalid_forms() {
        assert_eq!(parse_duration_ns("PT4S").unwrap(), 4_000_000_000);
        assert_eq!(parse_duration_ns("PT1M30.5S").unwrap(), 90_500_000_000);
        assert_eq!(parse_duration_ns("P1DT2H3M4S").unwrap(), 93_784_000_000_000);
        for invalid in ["P1M", "-PT4S", "PT4.1234567890S", "PT", "P1W"] {
            let err = parse_duration_ns(invalid).unwrap_err();
            assert!(err.contains("invalid DASH duration"), "{invalid}: {err}");
        }
    }

    #[test]
    fn rejects_dynamic_segment_base_timeline_drm_and_multiple_periods() {
        let dynamic = r#"<MPD type="dynamic" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentList><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet></Period></MPD>"#;
        assert!(parse(dynamic).unwrap_err().contains("dynamic"));

        let segment_base = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentBase indexRange="0-100"/></Representation></AdaptationSet></Period></MPD>"#;
        assert!(parse(segment_base).unwrap_err().contains("SegmentBase"));

        let timeline = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><SegmentTemplate timescale="1000" duration="2000" media="seg-$Number$.m4s"><SegmentTimeline><S t="0" d="2000"/></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period></MPD>"#;
        assert!(parse(timeline).unwrap_err().contains("SegmentTimeline"));

        let drm = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period><AdaptationSet><Representation id="v" bandwidth="1"><ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011"/><SegmentList><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet></Period></MPD>"#;
        assert!(parse(drm).unwrap_err().contains("ContentProtection"));

        let multiple = r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period></Period><Period></Period></MPD>"#;
        assert!(parse(multiple).unwrap_err().contains("multiple periods"));
    }
}
