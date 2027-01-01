//! End-to-end daemon binary test: startup, forwarding, persistence, Ctrl-C flush (21 §3 demo).

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rd-daemon")
}

fn wait_line(rx: &Receiver<String>, needle: &str, timeout: Duration) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            panic!("timed out waiting for `{needle}`; seen: {seen:?}");
        }
        match rx.recv_timeout(left) {
            Ok(line) => {
                seen.push(line.clone());
                if line.contains(needle) {
                    return seen;
                }
            }
            Err(_) => panic!("daemon closed stdout before `{needle}`; seen: {seen:?}"),
        }
    }
}

fn spawn_reader(child: &mut Child) -> Receiver<String> {
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn poll<F: FnMut() -> bool>(mut check: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn daemon_demo_flow_and_exit_codes() {
    // Unknown flags are rejected with exit code 2 before any runtime starts.
    let unknown = Command::new(bin())
        .args(["--definitely-not-a-flag"])
        .output()
        .expect("run unknown flag");
    assert_eq!(unknown.status.code(), Some(2));

    let home = tempfile::tempdir().expect("temp home");
    let home_path = home.path().to_path_buf();

    let mut daemon = Command::new(bin())
        .args(["--home", home_path.to_str().expect("utf8")])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let rx = spawn_reader(&mut daemon);

    // Startup prints config summary and crate versions, then `ready`.
    let lines = wait_line(&rx, "ready", Duration::from_secs(5));
    let joined = lines.join("\n");
    assert!(joined.contains("config:"), "{joined}");
    assert!(joined.contains("MaxSimultaneDownloads"), "{joined}");
    assert!(joined.contains("crates:"), "{joined}");
    assert!(joined.contains(rd_core::VERSION), "{joined}");
    assert!(home_path.join("state.db").exists());
    assert!(home_path.join("cfg").is_dir());

    // Second launch forwards --add-links and exits 0.
    let second = Command::new(bin())
        .args([
            "--home",
            home_path.to_str().expect("utf8"),
            "--add-links",
            "http://127.0.0.1:1/pending.bin",
        ])
        .output()
        .expect("second daemon");
    assert!(
        second.status.success(),
        "second daemon exit: {:?} stderr={}",
        second.status.code(),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        String::from_utf8_lossy(&second.stdout).contains("forwarded"),
        "stdout={}",
        String::from_utf8_lossy(&second.stdout)
    );

    // Third launch forwards a config change and exits 0.
    let config_set = Command::new(bin())
        .args([
            "--home",
            home_path.to_str().expect("utf8"),
            "--config",
            "general.MaxChunksPerFile=2",
        ])
        .output()
        .expect("forward config");
    assert!(
        config_set.status.success(),
        "config forward failed: {}",
        String::from_utf8_lossy(&config_set.stderr)
    );

    // Crawled link row becomes durable through the flush path.
    let db_path = home_path.join("state.db");
    let crawled = poll(
        || {
            let Ok(conn) = rusqlite::Connection::open_with_flags(
                &db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) else {
                return false;
            };
            conn.query_row("SELECT COUNT(*) FROM crawled_links", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|count| count >= 1)
            .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    assert!(crawled, "pending linkgrabber link persisted");

    // Ctrl-C flushes config and exits cleanly within the budget.
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGINT);
    }
    let status = wait_exit(&mut daemon, Duration::from_secs(5)).expect("daemon exits on SIGINT");
    assert!(status.success(), "clean exit: {status:?}");
    let rest: Vec<String> = rx.try_iter().collect();
    assert!(
        rest.iter()
            .any(|line| line.contains("shutdown: clean=true")),
        "shutdown line missing: {rest:?}"
    );
    let cfg_path = home_path.join("cfg").join("general.json");
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cfg_path).expect("general.json flushed"))
            .expect("json");
    assert_eq!(raw["values"]["MaxChunksPerFile"], serde_json::json!(2));

    // Direct invocation with an invalid config value exits 3.
    let home2 = tempfile::tempdir().expect("temp home 2");
    let invalid = Command::new(bin())
        .args([
            "--home",
            home2.path().to_str().expect("utf8"),
            "--new-instance",
            "--config",
            "general.MaxSimultaneDownloads=999",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("run invalid config");
    assert_eq!(
        invalid.status.code(),
        Some(3),
        "config validation exit code"
    );
}
