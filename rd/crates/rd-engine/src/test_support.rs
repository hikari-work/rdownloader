//! Shared test fixture: local ephemeral TCP HTTP server (never touches the public network).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Deterministic byte pattern used by download fixtures.
pub fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
        .collect()
}

/// Recorded request line metadata.
#[derive(Debug, Clone)]
pub struct RequestLog {
    pub method: String,
    pub path: String,
    pub range: Option<String>,
}

impl RequestLog {
    /// Parsed inclusive start of a `Range: bytes=a-b` / `bytes=a-` header.
    pub fn range_start(&self) -> Option<u64> {
        let value = self.range.as_deref()?;
        let rest = value.trim().strip_prefix("bytes=")?;
        let (start, _) = rest.split_once('-')?;
        start.trim().parse().ok()
    }
}

struct ServerState {
    data: Arc<Vec<u8>>,
    ignore_ranges: bool,
    chunk_size: usize,
    chunk_delay: Duration,
    status: u16,
    stop: AtomicBool,
    requests: Mutex<Vec<RequestLog>>,
    bytes_sent: AtomicU64,
}

/// Local HTTP/1.1 fixture server supporting HEAD, GET, `Range: bytes=a-b` / `a-`, 206,
/// and optional range-ignoring mode.
pub struct FixtureServer {
    addr: String,
    state: Arc<ServerState>,
    join: Option<thread::JoinHandle<()>>,
}

impl FixtureServer {
    pub fn start(data: Vec<u8>, ignore_ranges: bool) -> Self {
        Self::with_throttle(data, ignore_ranges, 32 * 1024, Duration::ZERO)
    }

    /// Start a server that writes body chunks of `chunk_size` with `chunk_delay` between them.
    pub fn with_throttle(
        data: Vec<u8>,
        ignore_ranges: bool,
        chunk_size: usize,
        chunk_delay: Duration,
    ) -> Self {
        Self::start_with(data, ignore_ranges, chunk_size, chunk_delay, 200)
    }

    /// Start a server that answers every request with `status` and an empty body.
    pub fn status(status: u16) -> Self {
        Self::start_with(Vec::new(), true, 32 * 1024, Duration::ZERO, status)
    }

    fn start_with(
        data: Vec<u8>,
        ignore_ranges: bool,
        chunk_size: usize,
        chunk_delay: Duration,
        status: u16,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr").to_string();
        let state = Arc::new(ServerState {
            data: Arc::new(data),
            ignore_ranges,
            chunk_size: chunk_size.max(1),
            chunk_delay,
            status,
            stop: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            bytes_sent: AtomicU64::new(0),
        });
        let thread_state = state.clone();
        let join = thread::spawn(move || {
            while !thread_state.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_connection(stream, &thread_state),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            join: Some(join),
        }
    }

    pub fn url(&self, name: &str) -> String {
        format!("http://{}/{}", self.addr, name.trim_start_matches('/'))
    }

    /// Recorded requests in arrival order.
    pub fn requests(&self) -> Vec<RequestLog> {
        self.state.requests.lock().expect("requests lock").clone()
    }

    /// Total body bytes written to sockets so far.
    pub fn bytes_sent(&self) -> u64 {
        self.state.bytes_sent.load(Ordering::SeqCst)
    }

    pub fn clear_requests(&self) {
        self.state.requests.lock().expect("requests lock").clear();
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct RequestHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

fn read_request(stream: &mut TcpStream) -> Option<RequestHead> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some(RequestHead {
        method,
        path,
        headers,
    })
}

fn handle_connection(mut stream: TcpStream, state: &ServerState) {
    let Some(RequestHead {
        method,
        path,
        headers,
    }) = read_request(&mut stream)
    else {
        return;
    };
    let range_header = headers
        .iter()
        .find(|(k, _)| k == "range")
        .map(|(_, v)| v.clone());
    state
        .requests
        .lock()
        .expect("requests lock")
        .push(RequestLog {
            method: method.clone(),
            path,
            range: range_header.clone(),
        });
    if state.status != 200 {
        let response = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            state.status,
            reason_phrase(state.status)
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        return;
    }
    let total = state.data.len() as u64;
    let mut status = 200u16;
    let mut content_range: Option<String> = None;
    let mut body: &[u8] = &state.data;
    if !state.ignore_ranges {
        if let Some(range) = range_header.as_deref() {
            if let Some((start, end)) = parse_range(range, total) {
                status = 206;
                content_range = Some(format!("bytes {start}-{end}/{total}"));
                body = &state.data[start as usize..=(end as usize)];
            } else {
                status = 416;
                body = &[];
                content_range = Some(format!("bytes */{total}"));
            }
        }
    }
    let mut response = String::new();
    response.push_str(&format!(
        "HTTP/1.1 {} {}\r\n",
        status,
        if status == 206 {
            "Partial Content"
        } else {
            "OK"
        }
    ));
    response.push_str("Content-Type: application/octet-stream\r\n");
    if let Some(cr) = &content_range {
        response.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    if !state.ignore_ranges {
        response.push_str("Accept-Ranges: bytes\r\n");
    }
    response.push_str(&format!("Content-Length: {}\r\n", body.len()));
    response.push_str("Connection: close\r\n\r\n");
    if stream.write_all(response.as_bytes()).is_err() {
        return;
    }
    if method.eq_ignore_ascii_case("HEAD") {
        return;
    }
    let mut sent = 0usize;
    while sent < body.len() {
        let end = (sent + state.chunk_size).min(body.len());
        if stream.write_all(&body[sent..end]).is_err() {
            return;
        }
        state
            .bytes_sent
            .fetch_add((end - sent) as u64, Ordering::SeqCst);
        sent = end;
        if !state.chunk_delay.is_zero() && sent < body.len() {
            thread::sleep(state.chunk_delay);
        }
    }
    let _ = stream.flush();
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn parse_range(header: &str, total: u64) -> Option<(u64, u64)> {
    let rest = header.trim().strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start = start.trim().parse::<u64>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end.trim().is_empty() {
        total - 1
    } else {
        end.trim().parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}
