---
name: rd-workspace
description: Panduan kerja workspace Rust RDownloader (layout crate, gate verifikasi, xtask, aturan legacy Java read-only, worktree). Pakai saat mengubah kode di rd/**, menjalankan check/build, atau menambah crate/subcommand.
---

# Workspace RDownloader

Sumber kebenaran desain: `docs/rust-gpui/README.md`, `docs/rust-gpui/_research/00-design-contract.md`, `docs/rust-gpui/UI-PARITY-PROMPT.md`, `docs/rust-gpui/CRAWLER-PORT-PROMPT.md`. Baca bagian terkait sebelum mengubah perilaku.

## Layout

- `rd/Cargo.toml` — workspace (members `crates/rd-*`, `apps/rd-gpui`, `apps/rd-daemon`, `xtask`), resolver 2.
- `rd/apps/rd-gpui` — binary `rdownloader`, UI GPUI; feature default `gpui-ui` (headless bila `--no-default-features`).
- `rd/apps/rd-daemon` — binary `rd-daemon`, service headless.
- `rd/xtask` — workspace tasks via `cargo xtask`.
- `rd/plugins/inventory.json` — inventory plugin legacy hasil scan.
- `rd/tests/fixtures` — fixture (`plugin_urls/`).
- `rd/assets` — asset tracked (ikon); isi hanya yang direferensikan.
- `rd/scripts` — script bantu workspace.
- Direktori Java legacy (`JDownloader/`, `AppWorkUtils/`, `JDBrowser/`, `MyJDownloaderClient/`) — lokal, git-ignored, read-only evidence.

## Tanggung jawab crate

Wording ini berdasarkan nama crate dan konteks; perilaku persis ikuti dokumen desain.

- `rd-core` — tipe dan utilitas bersama.
- `rd-host` — runtime host, CLI, dan API builder.
- `rd-engine` — engine download.
- `rd-crawler` — linkgrabber/crawler.
- `rd-plugins`, `rd-plugin-api`, `rd-plugin-decl`, `rd-plugin-wasm` — sistem plugin dan API-nya.
- `rd-store` — penyimpanan SQLite.
- `rd-config` — konfigurasi.
- `rd-api` — permukaan API.
- `rd-security` — primitif keamanan.
- `rd-accounts`, `rd-captcha`, `rd-automation`, `rd-extract`, `rd-reconnect` — akun, captcha, otomasi, ekstraksi, reconnect.
- `rd-extensions`, `rd-i18n`, `rd-theme`, `rd-update`, `rd-http` — ekstensi, i18n, tema, update, HTTP client.
- `rd-gpui` — proyeksi UI tipis (lihat skill `rd-gpui`).

## Command & gate

Jalankan dari `rd/`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --no-default-features
cargo test --workspace
cargo test -p rd-gpui --features gpui-ui
cargo build -p rd-gpui --features gpui-ui
cargo build --release -p rd-gpui -p rd-daemon
```

- Build/verify di VPS `/root/RDownloader` (Debian 12); jangan build lokal kecuali user minta.
- GitHub Actions terblokir billing lock — jangan menunggu CI.

## xtask

Subcommand (`rd/xtask/src/main.rs`):

```bash
cargo xtask inventory          # scan @HostPlugin/@DecrypterPlugin legacy → inventory JSON
cargo xtask verify-manifests   # validasi manifest plugin; non-zero bila invalid
cargo xtask fixtures-verify    # cek presence/readability tests/fixtures
cargo xtask crawler-report     # validasi katalog crawler offline
```

## Aturan

- Legacy Java never: jangan modifikasi, build, atau hapus. Runtime tidak boleh membaca dari direktori itu. Ikon yang dibutuhkan di-vendor ke `rd/assets` (tracked) saja.
- Secret tidak masuk repo.
- Perubahan behavior = update tes yang ada; tes menguji perilaku, bukan teks sumber.
- Perubahan hanya di worktree task (`../RDownloader-<scope>-wt`, branch `feat/<scope>` atau `fix/<scope>` dari `origin/main`); working tree utama tidak disentuh.

Checklist sebelum selesai:
1. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check --workspace --no-default-features`, `cargo test --workspace`, `cargo test -p rd-gpui --features gpui-ui` (dari `rd/`, di VPS).
2. Working tree utama bersih dari perubahan task.
