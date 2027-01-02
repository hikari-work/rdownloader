#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "usage: $(basename "$0") [dest-dir]" >&2
}

if [[ $# -gt 1 ]]; then
    usage
    exit 2
fi

DEST="${1:-$HOME/.local/bin}"
OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
    Linux) OS="Linux" ;;
    Darwin) OS="Darwin" ;;
    *)
        echo "unsupported OS: $OS_RAW (cf-solve prebuilt supports Linux and Darwin)" >&2
        exit 1
        ;;
esac

case "$OS:$ARCH_RAW" in
    Linux:x86_64) ARCH="x86_64" ;;
    Linux:aarch64 | Linux:arm64) ARCH="aarch64" ;;
    Darwin:arm64 | Darwin:aarch64) ARCH="arm64" ;;
    Darwin:x86_64)
        echo "no prebuilt cf-solve for macOS x86_64" >&2
        exit 1
        ;;
    *)
        echo "unsupported architecture: $OS $ARCH_RAW" >&2
        exit 1
        ;;
esac

URL="https://github.com/proofofbots/cloudflare-challenge-solver/releases/latest/download/cloudflare-challenge-solver-${OS}-${ARCH}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

install_binary() {
    local src="$1"
    mkdir -p "$DEST"
    install -m 0755 "$src" "$DEST/cf-solve"
    echo "installed $DEST/cf-solve"
}

if curl -fL --retry 2 --max-time 120 -o "$TMP_DIR/cf-solve.tar.gz" "$URL" \
    && tar -xzf "$TMP_DIR/cf-solve.tar.gz" -C "$TMP_DIR" \
    && FOUND="$(find "$TMP_DIR" -type f -name cf-solve | head -n 1)" \
    && [[ -n "$FOUND" ]]; then
    install_binary "$FOUND"
    exit 0
fi

echo "prebuilt download failed for $URL; trying source build" >&2
if [[ -f /tmp/cf-solver/Cargo.toml ]]; then
    BUILD_TARGET="${CARGO_TARGET_DIR:-/tmp/cf-solver/target}"
    CARGO_TARGET_DIR="$BUILD_TARGET" cargo build --release --manifest-path /tmp/cf-solver/Cargo.toml
    install_binary "$BUILD_TARGET/release/cf-solve"
    echo "built from source /tmp/cf-solver into $DEST/cf-solve"
    exit 0
fi

echo "cf-solve install failed: prebuilt download failed and /tmp/cf-solver/Cargo.toml not found" >&2
exit 1
