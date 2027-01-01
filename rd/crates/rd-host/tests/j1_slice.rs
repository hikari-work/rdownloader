//! M1 exit-slice J1 integration test (docs/rust-gpui/21-roadmap.md §4).
//!
//! Drives the real host composition with the real reqwest transport against a loopback
//! fixture server: paste URL -> crawl/linkcheck -> linkgrabber -> confirm -> download
//! (chunks=2) -> final file + hash, plus mid-download restart resume and slot limits.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rd_core::testkit::TempHome;
use rd_core::{
    topics, Availability, EventBus, FinalLinkState, HashKind, LinkId, LinkOrigin, LinkStatus,
};
use rd_engine::compute_bytes_hash;
use rd_host::{resolve_home, Host, RuntimeBuilder};
use serde_json::{json, Value};

const FIVE_MIB: usize = 5 * 1024 * 1024;

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
        .collect()
}

/// Writes the `general` namespace envelope before host startup so the engine spawn
/// reads the overrides (docs/rust-gpui/06 §6.1, §13).
fn write_general(home: &TempHome, values: Value) {
    let doc = json!({ "schema_version": 1, "values": values });
    let bytes = serde_json::to_vec(&doc).expect("serialize general config");
    std::fs::write(home.cfg_dir().join("general.json"), bytes).expect("write general.json");
}

async fn start_host(home: &TempHome, bus: Arc<EventBus>) -> Host {
    RuntimeBuilder::new()
        .home(home.root())
        .with_event_bus(bus)
        .build()
        .await
        .expect("host starts")
}

async fn wait_for(timeout: Duration, label: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// Loopback fixture server: 5 MiB deterministic body, HEAD, Range (a-b / a-),
// Content-Range 206, ETag, optional throttling, request log.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ServedRequest {
    method: String,
    path: String,
    range: Option<String>,
    range_start: Option<u64>,
    bytes: u64,
}

struct RequestSlot {
    method: String,
    path: String,
    range: Option<String>,
    range_start: Option<u64>,
    bytes: AtomicU64,
}

struct FixtureState {
    data: Vec<u8>,
    etag: String,
    chunk_size: usize,
    chunk_delay: Duration,
    requests: Arc<Mutex<Vec<Arc<RequestSlot>>>>,
    bytes_sent: AtomicU64,
    stop: AtomicBool,
}

struct FixtureServer {
    port: u16,
    state: Arc<FixtureState>,
    accept: Option<JoinHandle<()>>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl FixtureServer {
    fn start(data: Vec<u8>, chunk_size: usize, chunk_delay: Duration) -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").expect("bind fixture server");
        let port = listener.local_addr().expect("local addr").port();
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let digest = compute_bytes_hash(&data, HashKind::Sha256).expect("sha256");
        let state = Arc::new(FixtureState {
            data,
            etag: format!("\"{}\"", &digest[..16]),
            chunk_size: chunk_size.max(1),
            chunk_delay,
            requests: Arc::new(Mutex::new(Vec::new())),
            bytes_sent: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });
        let connections: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let accept_state = state.clone();
        let accept_conns = connections.clone();
        let accept = thread::spawn(move || {
            while !accept_state.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let conn_state = accept_state.clone();
                        let handle = thread::spawn(move || handle_connection(stream, &conn_state));
                        accept_conns
                            .lock()
                            .expect("connection list lock")
                            .push(handle);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            state,
            accept: Some(accept),
            connections,
        }
    }

    fn url(&self, host: &str, path: &str) -> String {
        format!(
            "http://{host}:{}/{}",
            self.port,
            path.trim_start_matches('/')
        )
    }

    fn requests(&self) -> Vec<ServedRequest> {
        self.state
            .requests
            .lock()
            .expect("requests lock")
            .iter()
            .map(|slot| ServedRequest {
                method: slot.method.clone(),
                path: slot.path.clone(),
                range: slot.range.clone(),
                range_start: slot.range_start,
                bytes: slot.bytes.load(Ordering::SeqCst),
            })
            .collect()
    }

    fn clear_requests(&self) {
        self.state.requests.lock().expect("requests lock").clear();
    }

    fn bytes_sent(&self) -> u64 {
        self.state.bytes_sent.load(Ordering::SeqCst)
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let handles: Vec<JoinHandle<()>> = self
            .connections
            .lock()
            .expect("connection list lock")
            .drain(..)
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    }
}

fn parse_range(header: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let (start_raw, end_raw) = spec.split_once('-')?;
    let start: u64 = start_raw.trim().parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_raw.trim().is_empty() {
        total - 1
    } else {
        end_raw.trim().parse::<u64>().ok()?.min(total - 1)
    };
    (end >= start).then_some((start, end))
}

fn handle_connection(stream: TcpStream, state: &FixtureState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return,
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let total = state.data.len() as u64;
    let range_header = headers.get("range").cloned();
    let is_head = method == "HEAD";
    let parsed_range = if is_head || method != "GET" {
        None
    } else {
        range_header
            .as_deref()
            .and_then(|value| parse_range(value, total))
    };
    let range_invalid =
        !is_head && method == "GET" && range_header.is_some() && parsed_range.is_none();

    let (status, content_range, slice): (&str, Option<String>, Option<(u64, u64)>) =
        if range_invalid {
            (
                "416 Range Not Satisfiable",
                Some(format!("bytes */{total}")),
                None,
            )
        } else if let Some((start, end)) = parsed_range {
            (
                "206 Partial Content",
                Some(format!("bytes {start}-{end}/{total}")),
                Some((start, end)),
            )
        } else if is_head {
            ("200 OK", None, None)
        } else {
            ("200 OK", None, Some((0, total.saturating_sub(1))))
        };

    let body_len = match slice {
        Some((start, end)) => end - start + 1,
        None if is_head => total,
        None => 0,
    };
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {body_len}\r\nAccept-Ranges: bytes\r\nETag: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n",
        state.etag
    );
    if let Some(cr) = &content_range {
        head.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    head.push_str("\r\n");

    let range_start = parsed_range.map(|(start, _)| start);
    let slot = Arc::new(RequestSlot {
        method,
        path,
        range: range_header,
        range_start,
        bytes: AtomicU64::new(0),
    });
    state
        .requests
        .lock()
        .expect("requests lock")
        .push(slot.clone());

    let mut out = reader.get_ref();
    if out.write_all(head.as_bytes()).is_err() {
        return;
    }

    if !is_head {
        if let Some((start, end)) = slice {
            let mut offset = start;
            while offset <= end {
                let take = ((end - offset + 1) as usize).min(state.chunk_size);
                let end_idx = (offset as usize + take).min(state.data.len());
                let chunk = &state.data[offset as usize..end_idx];
                if out.write_all(chunk).is_err() {
                    break;
                }
                slot.bytes.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                state
                    .bytes_sent
                    .fetch_add(chunk.len() as u64, Ordering::SeqCst);
                offset += take as u64;
                if offset <= end && !state.chunk_delay.is_zero() {
                    thread::sleep(state.chunk_delay);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// J1: paste -> crawl -> linkcheck -> linkgrabber -> confirm -> chunked download.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn j1_paste_crawl_confirm_download_chunks_two_hash_matches() {
    let home = TempHome::new().expect("temp home");
    let downloads = home.path("downloads");
    write_general(
        &home,
        json!({
            "MaxChunksPerFile": 2,
            "MaxSimultaneDownloads": 3,
            "MaxSimultaneDownloadsPerHost": 1,
            "DefaultDownloadFolder": downloads.to_string_lossy(),
        }),
    );

    let data = pattern_bytes(FIVE_MIB);
    let expected_sha = compute_bytes_hash(&data, HashKind::Sha256).expect("sha256");
    let server = FixtureServer::start(data, 32 * 1024, Duration::from_millis(2));
    let host = start_host(&home, EventBus::new(2048)).await;

    let url = server.url("127.0.0.1", "file.bin");
    let job = host
        .add_links_text(url.clone(), LinkOrigin::AddLinksDialog)
        .await
        .expect("job accepted");
    assert!(job.0 > 0);
    assert!(
        host.wait_crawl_settle(Duration::from_secs(5)).await,
        "crawl settles"
    );

    let snapshot = host.snapshot();
    assert_eq!(
        snapshot.linkgrabber.links.len(),
        1,
        "one crawled link; jobs={:?} unhandled={:?}",
        snapshot.linkgrabber.jobs,
        snapshot.linkgrabber.unhandled
    );
    let crawled = &snapshot.linkgrabber.links[0];
    assert_eq!(crawled.url, url);
    assert_eq!(crawled.name, "file.bin");
    assert_eq!(crawled.size, Some(FIVE_MIB as i64));
    assert_eq!(crawled.hoster, "127.0.0.1");
    assert_eq!(crawled.availability, Availability::Online);
    assert_eq!(crawled.plugin_id.as_str(), "hoster:directhttp");
    let package_id = crawled.package_id.expect("link grouped into a package");
    assert!(
        snapshot
            .linkgrabber
            .packages
            .iter()
            .any(|pkg| pkg.id == package_id),
        "linkgrabber package present"
    );

    let added = host
        .confirm_crawl(vec![crawled.id])
        .await
        .expect("confirm crawl");
    assert_eq!(added.len(), 1);
    let link_id = added[0];
    assert!(
        host.snapshot().linkgrabber.links.is_empty(),
        "link moved out of linkgrabber"
    );
    assert_eq!(host.snapshot().downloads.links.len(), 1);

    host.start_downloads().await.expect("start downloads");
    wait_for(Duration::from_secs(10), "download completion", || {
        host.snapshot()
            .downloads
            .links
            .get(&link_id)
            .is_some_and(|link| link.final_state.is_some() || link.skip_reason.is_some())
    })
    .await;

    let done = host
        .snapshot()
        .downloads
        .links
        .get(&link_id)
        .cloned()
        .expect("download link in snapshot");
    assert_eq!(
        done.skip_reason, None,
        "status info: {:?}",
        done.status_info
    );
    assert!(
        matches!(
            done.final_state,
            Some(FinalLinkState::Finished)
                | Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        ),
        "unexpected final_state {:?}",
        done.final_state
    );
    assert_eq!(done.bytes_loaded, FIVE_MIB as i64);
    assert_eq!(done.status, LinkStatus::FINISHED);

    let final_path = downloads.join("file.bin");
    let bytes = std::fs::read(&final_path).expect("final file present");
    assert_eq!(bytes.len(), FIVE_MIB);
    assert_eq!(
        compute_bytes_hash(&bytes, HashKind::Sha256).expect("file sha256"),
        expected_sha
    );
    let mut leftovers: Vec<String> = std::fs::read_dir(&downloads)
        .expect("downloads dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    leftovers.sort();
    assert_eq!(
        leftovers,
        vec!["file.bin".to_string()],
        "no .part/.resume leftovers"
    );

    wait_for(Duration::from_secs(1), "fixture served full body", || {
        server
            .requests()
            .iter()
            .filter(|req| req.method == "GET")
            .map(|req| req.bytes)
            .sum::<u64>()
            == FIVE_MIB as u64
    })
    .await;
    let gets: Vec<ServedRequest> = server
        .requests()
        .into_iter()
        .filter(|req| req.method == "GET")
        .collect();
    assert_eq!(gets.len(), 2, "chunks=2 issues two range GETs: {gets:?}");
    let chunk = (FIVE_MIB as u64).div_ceil(2);
    assert_eq!(
        gets[0].range,
        Some(format!("bytes=0-{}", chunk - 1)),
        "first chunk range"
    );
    assert_eq!(
        gets[1].range,
        Some(format!("bytes={}-{}", chunk, FIVE_MIB as u64 - 1)),
        "second chunk range"
    );
    assert_eq!(gets[0].range_start, Some(0));
    assert_eq!(gets[1].range_start, Some(chunk));
    assert!(gets.iter().all(|req| req.path == "/file.bin"));
    assert_eq!(
        gets.iter().map(|req| req.bytes).sum::<u64>(),
        FIVE_MIB as u64,
        "served bytes equal file size"
    );

    let report = host.shutdown().await;
    assert!(report.clean, "clean shutdown: {report:?}");

    let paths = resolve_home(Some(home.root())).expect("paths");
    let store = rd_store::Store::open(&paths).expect("reopen store");
    let stored = store
        .get_link(link_id)
        .expect("read link row")
        .expect("link row exists");
    assert_eq!(stored.bytes_loaded, FIVE_MIB as i64);
    assert_eq!(stored.final_state, done.final_state);
    assert!(stored.final_state.is_some(), "final_state persisted");
}

// ---------------------------------------------------------------------------
// J1: restart mid-download resumes by Range with replay <= 1 chunk.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn j1_restart_mid_download_resumes_with_range_and_matching_hash() {
    let home = TempHome::new().expect("temp home");
    let downloads = home.path("downloads");
    write_general(
        &home,
        json!({
            "MaxChunksPerFile": 2,
            "DefaultDownloadFolder": downloads.to_string_lossy(),
        }),
    );

    let data = pattern_bytes(FIVE_MIB);
    let expected_sha = compute_bytes_hash(&data, HashKind::Sha256).expect("sha256");
    let server = FixtureServer::start(data, 32 * 1024, Duration::from_millis(15));

    let bus = EventBus::new(4096);
    let mut events = bus.subscribe();
    let host = start_host(&home, bus).await;
    let url = server.url("127.0.0.1", "file.bin");
    host.add_links_text(url, LinkOrigin::AddLinksDialog)
        .await
        .expect("job accepted");
    assert!(
        host.wait_crawl_settle(Duration::from_secs(5)).await,
        "crawl settles"
    );
    let crawled_id = host.snapshot().linkgrabber.links[0].id;
    let added = host
        .confirm_crawl(vec![crawled_id])
        .await
        .expect("confirm crawl");
    let link_id = added[0];
    host.start_downloads().await.expect("start downloads");

    let progress_bytes = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await {
                Ok(event)
                    if event.topic == topics::DOWNLOADS_PROGRESS
                        && event.payload["link_id"].as_u64() == Some(link_id.0)
                        && event.payload["bytes_loaded"].as_i64().unwrap_or(0) > 0 =>
                {
                    return event.payload["bytes_loaded"].as_i64().unwrap_or(0) as u64;
                }
                Ok(_) => {}
                Err(_) => panic!("event bus closed while waiting for progress"),
            }
        }
    })
    .await
    .expect("progress event with bytes loaded");
    assert!(progress_bytes > 0);

    let report = host.shutdown().await;
    assert!(report.clean, "first shutdown clean: {report:?}");

    let part_path = downloads.join("file.bin.part");
    let sidecar_path = downloads.join("file.bin.part.resume.json");
    assert!(part_path.exists(), ".part kept for resume");
    assert!(sidecar_path.exists(), "resume sidecar written on shutdown");

    let paths = resolve_home(Some(home.root())).expect("paths");
    let loaded_before = {
        let store = rd_store::Store::open(&paths).expect("reopen store");
        let row = store
            .get_link(link_id)
            .expect("read link row")
            .expect("link row exists");
        assert_eq!(
            row.final_state, None,
            "download not finished before restart"
        );
        assert!(
            row.bytes_loaded > 0,
            "durable bytes_loaded {}",
            row.bytes_loaded
        );
        let ranges = store
            .get_link_resume_ranges(link_id)
            .expect("read resume ranges");
        assert!(
            ranges.is_some_and(|ranges| !ranges.is_empty()),
            "resume ranges persisted"
        );
        row.bytes_loaded as u64
    };
    let phase1_bytes = server.bytes_sent();
    assert!(phase1_bytes > 0, "first attempt served bytes");
    server.clear_requests();

    let host2 = start_host(&home, EventBus::new(2048)).await;
    let restored = host2
        .snapshot()
        .downloads
        .links
        .get(&link_id)
        .cloned()
        .expect("link restored from store");
    assert_eq!(restored.final_state, None);
    host2
        .start_downloads()
        .await
        .expect("start downloads again");
    wait_for(
        Duration::from_secs(15),
        "resumed download completion",
        || {
            host2
                .snapshot()
                .downloads
                .links
                .get(&link_id)
                .is_some_and(|link| link.final_state.is_some() || link.skip_reason.is_some())
        },
    )
    .await;

    let done = host2
        .snapshot()
        .downloads
        .links
        .get(&link_id)
        .cloned()
        .expect("resumed link in snapshot");
    assert_eq!(
        done.skip_reason, None,
        "status info: {:?}",
        done.status_info
    );
    assert!(
        matches!(
            done.final_state,
            Some(FinalLinkState::Finished)
                | Some(FinalLinkState::FinishedChecksum(HashKind::Sha256))
        ),
        "unexpected final_state {:?}",
        done.final_state
    );
    assert_eq!(done.bytes_loaded, FIVE_MIB as i64);

    let final_path = downloads.join("file.bin");
    let bytes = std::fs::read(&final_path).expect("final file present");
    assert_eq!(bytes.len(), FIVE_MIB);
    assert_eq!(
        compute_bytes_hash(&bytes, HashKind::Sha256).expect("file sha256"),
        expected_sha
    );
    assert!(!part_path.exists(), ".part removed after rename");
    assert!(!sidecar_path.exists(), "sidecar removed after rename");

    let remaining = FIVE_MIB as u64 - loaded_before;
    wait_for(
        Duration::from_secs(1),
        "fixture logged resumed bytes",
        || {
            server
                .requests()
                .iter()
                .filter(|req| req.method == "GET")
                .map(|req| req.bytes)
                .sum::<u64>()
                >= remaining
        },
    )
    .await;
    let gets: Vec<ServedRequest> = server
        .requests()
        .into_iter()
        .filter(|req| req.method == "GET")
        .collect();
    assert!(!gets.is_empty(), "resume issued GET requests");
    assert!(
        gets.iter().all(|req| req.range_start.is_some()),
        "every resumed GET carries a Range: {gets:?}"
    );
    let first_start = gets[0].range_start.expect("range start");
    assert!(
        first_start > 0,
        "resume Range must start after 0, got {first_start}; loaded_before={loaded_before} gets={gets:?}"
    );
    assert_eq!(
        first_start, loaded_before,
        "resume starts at the durable loaded offset"
    );
    let phase2_bytes: u64 = gets.iter().map(|req| req.bytes).sum();
    let chunk = (FIVE_MIB as u64).div_ceil(2);
    let replay = phase2_bytes.saturating_sub(remaining);
    assert!(
        replay <= chunk,
        "re-served overlap {replay} exceeds one chunk {chunk} (phase2 {phase2_bytes}, remaining {remaining})"
    );

    let report2 = host2.shutdown().await;
    assert!(report2.clean, "second shutdown clean: {report2:?}");
    let store = rd_store::Store::open(&paths).expect("reopen store");
    let stored = store
        .get_link(link_id)
        .expect("read link row")
        .expect("link row exists");
    assert_eq!(stored.bytes_loaded, FIVE_MIB as i64);
    assert_eq!(stored.final_state, done.final_state);
}

// ---------------------------------------------------------------------------
// J1: slot limits (max 3 global / 1 per host) and forced start above global cap.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn j1_slot_limits_one_per_host_and_forced_link_starts() {
    let home = TempHome::new().expect("temp home");
    let downloads = home.path("downloads");
    write_general(
        &home,
        json!({
            "MaxSimultaneDownloads": 3,
            "MaxSimultaneDownloadsPerHost": 1,
            "MaxChunksPerFile": 1,
            "DefaultDownloadFolder": downloads.to_string_lossy(),
        }),
    );

    let server = FixtureServer::start(
        pattern_bytes(1024 * 1024),
        32 * 1024,
        Duration::from_millis(40),
    );
    let host = start_host(&home, EventBus::new(2048)).await;

    let urls = [
        server.url("127.0.0.1", "a1.bin"),
        server.url("127.0.0.1", "a2.bin"),
        server.url("127.0.0.1", "a3.bin"),
        server.url("127.0.0.1", "a4.bin"),
        server.url("127.0.0.1", "a5.bin"),
        server.url("127.0.0.2", "b.bin"),
        server.url("127.0.0.3", "c.bin"),
        server.url("127.0.0.4", "d.bin"),
    ];
    host.add_links_text(urls.join("\n"), LinkOrigin::AddLinksDialog)
        .await
        .expect("job accepted");
    assert!(
        host.wait_crawl_settle(Duration::from_secs(5)).await,
        "crawl settles"
    );
    let crawled_ids: Vec<LinkId> = host
        .snapshot()
        .linkgrabber
        .links
        .iter()
        .map(|link| link.id)
        .collect();
    assert_eq!(crawled_ids.len(), 8, "8 links crawled");
    let added = host
        .confirm_crawl(crawled_ids)
        .await
        .expect("confirm crawl");
    assert_eq!(added.len(), 8);
    let forced_id = host
        .snapshot()
        .downloads
        .links
        .values()
        .find(|link| link.url.ends_with("/d.bin"))
        .expect("d.bin link")
        .id;

    host.start_downloads().await.expect("start downloads");
    wait_for(
        Duration::from_secs(5),
        "3 global normal slots filled",
        || host.snapshot().watchdog.active_normal == 3,
    )
    .await;
    let wd = host.snapshot().watchdog;
    assert_eq!(wd.active.len(), 3, "global cap 3: {:?}", wd.active);
    assert_eq!(wd.active_forced, 0);
    assert_eq!(
        wd.active
            .iter()
            .filter(|active| active.host == "127.0.0.1")
            .count(),
        1,
        "per-host cap 1 on 127.0.0.1: {:?}",
        wd.active
    );
    assert!(wd.active.iter().any(|active| active.host == "127.0.0.2"));
    assert!(wd.active.iter().any(|active| active.host == "127.0.0.3"));
    assert!(
        !wd.active.iter().any(|active| active.link_id == forced_id),
        "d.bin waits for a global slot"
    );
    assert_eq!(wd.pending_normal, 5, "5 queued links wait");

    host.engine_handle()
        .force(vec![forced_id])
        .await
        .expect("force d.bin");
    wait_for(Duration::from_secs(5), "forced link starts", || {
        let wd = host.snapshot().watchdog;
        wd.active_forced == 1
            && wd
                .active
                .iter()
                .any(|active| active.link_id == forced_id && active.forced)
    })
    .await;
    let wd = host.snapshot().watchdog;
    assert_eq!(wd.active_normal, 3, "normal slots stay capped at 3");
    assert_eq!(wd.active.len(), 4, "forced link starts above global cap");
    assert_eq!(
        wd.active
            .iter()
            .filter(|active| active.host == "127.0.0.1")
            .count(),
        1,
        "per-host limit still holds"
    );

    let report = host.shutdown().await;
    assert!(report.clean, "clean shutdown: {report:?}");
}
