//! Single-instance guard and loopback argument forwarding (docs/rust-gpui/17 §7.2, 03 §6.8).
//!
//! The running instance holds an exclusive OS file lock on `<home>/rd.lock`, listens on an
//! ephemeral loopback port and publishes `{port, token}` to `<home>/ipc.json` (mode 0600).
//! A second launch posts `{token, args}` to `/forward` and exits after the acknowledgement.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};

/// IPC description file name under `<home>`.
pub const IPC_FILE: &str = "ipc.json";
/// Lock file name under `<home>`.
pub const LOCK_FILE: &str = "rd.lock";
/// Forwarding connect/read budget.
pub const FORWARD_TIMEOUT: Duration = Duration::from_secs(2);

/// Failure to acquire the single-instance guard.
#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    #[error("another instance already holds the lock for {0}")]
    LockHeld(String),
    #[error("single-instance lock is not supported on this platform")]
    Unsupported,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Payload persisted to `<home>/ipc.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcInfo {
    /// Loopback listener port.
    pub port: u16,
    /// Random per-instance forwarding token.
    pub token: String,
    /// Owning process id (diagnostics).
    pub pid: u32,
}

/// Acknowledgement from a running instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardResult {
    /// True when the instance accepted and queued the arguments.
    pub ok: bool,
    /// Error text when `ok` is false.
    pub message: Option<String>,
}

/// Callback receiving forwarded arguments from a second launch.
pub type ForwardCallback = Arc<dyn Fn(Vec<String>) -> Result<(), String> + Send + Sync>;

fn random_token() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> Result<bool, InstanceError> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: fd is valid for the lifetime of `file`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(InstanceError::Io(err))
    }
}

#[cfg(not(unix))]
fn try_lock_exclusive(_file: &File) -> Result<bool, InstanceError> {
    Err(InstanceError::Unsupported)
}

fn write_ipc(home: &Path, info: &IpcInfo) -> Result<(), InstanceError> {
    let path = home.join(IPC_FILE);
    let bytes = serde_json::to_vec(info).map_err(|e| InstanceError::Io(e.into()))?;
    rd_store::atomic_write(&path, &bytes)
        .map_err(|e| InstanceError::Io(std::io::Error::other(e.to_string())))
}

/// Reads `<home>/ipc.json`, if present and parseable.
pub fn read_ipc(home: &Path) -> Option<IpcInfo> {
    let bytes = std::fs::read(home.join(IPC_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Running-instance guard. Dropping it releases the OS lock and removes `ipc.json`.
pub struct InstanceGuard {
    home: PathBuf,
    lock: File,
    port: u16,
    token: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl InstanceGuard {
    /// Acquires the exclusive lock, starts the loopback listener and publishes `ipc.json`.
    ///
    /// Stale `ipc.json` left by a crashed instance is replaced once the OS lock is acquired.
    pub fn acquire(home: &Path, on_forward: ForwardCallback) -> Result<Self, InstanceError> {
        std::fs::create_dir_all(home)?;
        let lock_path = home.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        if !try_lock_exclusive(&lock)? {
            return Err(InstanceError::LockHeld(home.display().to_string()));
        }
        // Lock is ours: any previous ipc.json belongs to a dead instance.
        let _ = std::fs::remove_file(home.join(IPC_FILE));

        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let token = random_token();
        write_ipc(
            home,
            &IpcInfo {
                port,
                token: token.clone(),
                pid: std::process::id(),
            },
        )?;

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_token = token.clone();
        let thread = std::thread::Builder::new()
            .name("rd-instance-ipc".to_string())
            .spawn(move || accept_loop(listener, &thread_token, &on_forward, &thread_stop))?;

        Ok(Self {
            home: home.to_path_buf(),
            lock,
            port,
            token,
            stop,
            thread: Some(thread),
        })
    }

    /// Bound loopback port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Forwarding token published in `ipc.json`.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Home directory protected by this guard.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept loop.
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(self.home.join(IPC_FILE));
        // Closing the file handle releases the flock.
        let _ = &self.lock;
    }
}

fn accept_loop(
    listener: TcpListener,
    token: &str,
    on_forward: &ForwardCallback,
    stop: &AtomicBool,
) {
    for incoming in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut stream) = incoming else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(FORWARD_TIMEOUT));
        let _ = stream.set_write_timeout(Some(FORWARD_TIMEOUT));
        let _ = handle_connection(&mut stream, token, on_forward);
        if stop.load(Ordering::SeqCst) {
            break;
        }
    }
}

#[derive(Debug, Deserialize)]
struct ForwardRequest {
    token: String,
    args: Vec<String>,
}

fn handle_connection(
    stream: &mut TcpStream,
    token: &str,
    on_forward: &ForwardCallback,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1024 * 1024 {
            return reply(stream, 413, r#"{"ok":false,"error":"request too large"}"#);
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_length > 1024 * 1024 {
        return reply(stream, 413, r#"{"ok":false,"error":"request too large"}"#);
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = &buf[body_start..buf.len().min(body_start + content_length)];
    let Ok(request) = serde_json::from_slice::<ForwardRequest>(body) else {
        return reply(stream, 400, r#"{"ok":false,"error":"invalid request"}"#);
    };
    if !rd_security::constant_time_eq(token.as_bytes(), request.token.as_bytes()) {
        return reply(stream, 401, r#"{"ok":false,"error":"unauthorized"}"#);
    }
    match on_forward(request.args) {
        Ok(()) => reply(stream, 200, r#"{"ok":true}"#),
        Err(message) => {
            let body = serde_json::json!({"ok": false, "error": message}).to_string();
            reply(stream, 200, &body)
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn reply(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

/// Attempts to forward arguments to a running instance for `home`.
///
/// Returns `None` when there is no `ipc.json` or the listener does not answer within the
/// forwarding budget (stale instance). Never blocks longer than ~2 s.
pub fn try_forward(home: &Path, args: &[String]) -> Option<ForwardResult> {
    let info = read_ipc(home)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut stream = TcpStream::connect_timeout(&addr, FORWARD_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(FORWARD_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FORWARD_TIMEOUT));
    let body = serde_json::json!({"token": info.token, "args": args}).to_string();
    let request = format!(
        "POST /forward HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let (head, body) = response.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())?;
    let payload: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    let ok = payload
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        && status == 200;
    Some(ForwardResult {
        ok,
        message: payload
            .get("error")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
    })
}

/// Removes a stale `ipc.json` when no instance answers for `home`.
pub fn clear_stale_ipc(home: &Path) -> bool {
    if try_forward(home, &[]).is_some() {
        return false;
    }
    std::fs::remove_file(home.join(IPC_FILE)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::testkit::TempHome;
    use std::sync::Mutex;

    fn noop() -> ForwardCallback {
        Arc::new(|_| Ok(()))
    }

    #[test]
    fn second_instance_forwards_args_and_releases_lock() {
        let home = TempHome::new().expect("home");
        let received: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        let guard = InstanceGuard::acquire(
            home.root(),
            Arc::new(move |args| {
                sink.lock().expect("lock").push(args);
                Ok(())
            }),
        )
        .expect("acquire");

        assert!(read_ipc(home.root()).is_some(), "ipc.json published");
        let forwarded = try_forward(
            home.root(),
            &["--add-links".into(), "http://a.test/1".into()],
        )
        .expect("running instance answers");
        assert!(forwarded.ok);
        assert_eq!(
            received.lock().expect("lock").as_slice(),
            &[vec![
                "--add-links".to_string(),
                "http://a.test/1".to_string()
            ]]
        );

        // Lock contention: a second guard cannot acquire the same home.
        let err = InstanceGuard::acquire(home.root(), noop())
            .err()
            .expect("lock held");
        assert!(matches!(err, InstanceError::LockHeld(_)), "{err}");

        drop(guard);
        assert!(read_ipc(home.root()).is_none(), "ipc removed on drop");
        let guard2 = InstanceGuard::acquire(home.root(), noop()).expect("lock released");
        assert!(try_forward(home.root(), &["x".into()]).expect("ack").ok);
        drop(guard2);
    }

    #[test]
    fn wrong_token_is_rejected_without_callback() {
        let home = TempHome::new().expect("home");
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        let guard = InstanceGuard::acquire(
            home.root(),
            Arc::new(move |_| {
                flag.store(true, Ordering::SeqCst);
                Ok(())
            }),
        )
        .expect("acquire");
        let info = read_ipc(home.root()).expect("ipc");
        let body = serde_json::json!({"token": "wrong-token", "args": ["--focus"]}).to_string();
        let request = format!(
            "POST /forward HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(("127.0.0.1", info.port)).expect("connect");
        stream.write_all(request.as_bytes()).expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        assert!(response.contains("401"), "{response}");
        assert!(response.contains("unauthorized"), "{response}");
        assert!(!called.load(Ordering::SeqCst), "callback must not run");
        drop(guard);
    }

    #[test]
    fn stale_ipc_is_ignored_and_replaced() {
        let home = TempHome::new().expect("home");
        // Dead listener port recorded as stale ipc (no lock held).
        let stale = IpcInfo {
            port: 1,
            token: "stale".into(),
            pid: 999_999,
        };
        write_ipc(home.root(), &stale).expect("write stale ipc");
        assert!(try_forward(home.root(), &["--focus".into()]).is_none());

        let guard = InstanceGuard::acquire(home.root(), noop()).expect("acquire");
        let fresh = read_ipc(home.root()).expect("ipc replaced");
        assert_ne!(fresh.token, "stale");
        assert!(
            try_forward(home.root(), &["--focus".into()])
                .expect("ack")
                .ok
        );
        drop(guard);
    }

    #[test]
    fn forwarding_callback_error_is_reported() {
        let home = TempHome::new().expect("home");
        let guard =
            InstanceGuard::acquire(home.root(), Arc::new(|_| Err("unknown flag".to_string())))
                .expect("acquire");
        let result = try_forward(home.root(), &["--bad".into()]).expect("response");
        assert!(!result.ok);
        assert_eq!(result.message.as_deref(), Some("unknown flag"));
        drop(guard);
    }
}
