#!/usr/bin/env bash
# M0 smoke: daemon start/forward/add-links/config/shutdown + xtask inventory.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
HOME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rd-smoke-XXXXXX")"
LOG="$HOME_DIR/daemon.log"
BIN="$ROOT/target/debug/rd-daemon"
cleanup() {
  if [[ -n "${DAEMON_PID:-}" ]]; then kill -INT "$DAEMON_PID" 2>/dev/null || true; fi
  rm -rf "$HOME_DIR"
}
trap cleanup EXIT

cargo build -q -p rd-daemon -p xtask

echo "== xtask inventory =="
cargo run -q -p xtask -- inventory --out "$ROOT/plugins/inventory.json"
test -s "$ROOT/plugins/inventory.json"

echo "== daemon start =="
"$BIN" --home "$HOME_DIR/home" --add-links "https://example.com/file.bin" >"$LOG" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 100); do
  if grep -q '^ready' "$LOG" 2>/dev/null; then break; fi
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then cat "$LOG"; exit 1; fi
  sleep 0.1
done
grep -q '^ready' "$LOG" || { cat "$LOG"; exit 1; }
grep -q 'RDownloader' "$LOG"

echo "== second instance forwards =="
"$BIN" --home "$HOME_DIR/home" --add-links "https://example.com/second.bin"
"$BIN" --home "$HOME_DIR/home" --config "general.MaxChunksPerFile=2"

echo "== state.db has linkgrabber link =="
test -s "$HOME_DIR/home/state.db"
COUNT=$(python3 - "$HOME_DIR/home/state.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
print(con.execute("select count(*) from crawled_links").fetchone()[0])
PY
)
test "$COUNT" -ge 1

echo "== shutdown flushes config =="
kill -INT "$DAEMON_PID"
wait "$DAEMON_PID"
DAEMON_PID=""
grep -q 'MaxChunksPerFile' "$HOME_DIR/home/cfg/general.json"
test -f "$HOME_DIR/home/key.pass"
test "$(stat -c '%a' "$HOME_DIR/home/key.pass")" = "600"

echo "PASS: M0 smoke"
