# CLAUDE.md

**RDownloader** (RustDownloader): download manager Rust + GPUI pengganti legacy JDownloader. Workspace Rust di `rd/`, dua binary: `rdownloader` (GPUI desktop, `rd/apps/rd-gpui`, feature default `gpui-ui`) dan `rd-daemon` (headless service, `rd/apps/rd-daemon`). Direktori Java legacy (`JDownloader/`, `AppWorkUtils/`, `JDBrowser/`, `MyJDownloaderClient/`) hanya ada lokal, git-ignored, read-only evidence. Bagian status di repo `README.md` sudah basi (masih bilang workspace belum diimplementasi); acuan desain: `docs/rust-gpui/`.

## Orchestration

- Lead mendelegasikan eksplorasi dan perubahan multi-file ke 4 agent project di `.claude/agents/`:
  - `repo-explorer` — pertanyaan eksplorasi, pencarian simbol, trace alur, konfigurasi; read-only.
  - `feature-coder` — implementasi/refactor/fix bila file target sudah jelas.
  - `rust-reviewer` — audit correctness, safety, idiom, dan error handling Rust.
  - `reviewer` — pass kualitas, keamanan, dan regresi pasca-diff.
- Pipeline: `repo-explorer` → `feature-coder` → `rust-reviewer` → `reviewer`.
- Jangan pakai agent generik bila agent project di atas cocok.
- Setiap handoff wajib menyebut: path worktree, branch, file target, requirement, dan command bukti.
- Setelah subagent selesai: lead memeriksa sendiri `git diff` dan output pembuktian sebelum menyimpulkan.
- Design non-trivial (modul, API, skema) dibandingkan dalam dua opsi — dua agent/model bila memungkinkan — lalu pilih sadar.
- Kesalahan sama yang dikoreksi dua kali → tambahkan pengecekan permanen (tes/lint/assert) di perubahan yang sama.

## Worktree rule (hard requirement)

- SEBELUM memanggil `feature-coder`, lead WAJIB membuat worktree khusus task:
  `git fetch origin && git worktree add -b <feat|fix>/<scope> ../RDownloader-<scope>-wt origin/main`
- `feature-coder` harus bekerja di worktree task sendiri. Cek `git worktree list` + branch aktif. Kalau tidak berada di worktree task, berhenti dan minta lead.
- Semua edit, commit, dan verifikasi terjadi di worktree task. Working tree utama tidak boleh berubah.
- `reviewer` dan `rust-reviewer` audit di worktree task. Perubahan di working tree utama = blocker.

## Layout

| Path | Content |
|------|---------|
| `rd/Cargo.toml` | Workspace Cargo (`rd/*`, resolver 2) |
| `rd/crates/rd-*` | Crate inti: `rd-core`, `rd-host`, `rd-engine`, `rd-crawler`, `rd-plugins`, `rd-plugin-api`, `rd-plugin-decl`, `rd-plugin-wasm`, `rd-store`, `rd-config`, `rd-api`, `rd-security`, `rd-accounts`, `rd-captcha`, `rd-automation`, `rd-extract`, `rd-reconnect`, `rd-extensions`, `rd-i18n`, `rd-theme`, `rd-update`, `rd-http` |
| `rd/apps/rd-gpui` | Binary `rdownloader`; desktop GPUI (`src/views/`); feature default `gpui-ui`, headless dengan `--no-default-features` |
| `rd/apps/rd-daemon` | Binary `rd-daemon`; headless service |
| `rd/xtask` | Workspace tasks (`cargo xtask` alias) |
| `rd/plugins/inventory.json` | Inventory plugin legacy hasil scan |
| `rd/tests/fixtures` | Fixture tes (`plugin_urls/`) |
| `rd/assets` | Asset tracked (ikon hasil vendoring) |
| `rd/scripts` | Script bantu workspace |
| `docs/rust-gpui/` | Sumber kebenaran desain: `README.md`, `_research/00-design-contract.md`, `UI-PARITY-PROMPT.md`, `CRAWLER-PORT-PROMPT.md`, `_generated/`, `ui-evidence/` |
| `JDownloader/`, `AppWorkUtils/`, `JDBrowser/`, `MyJDownloaderClient/` | Legacy Java read-only, git-ignored; jangan diubah/dibuild |

## Commands

Semua dari `rd/`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --no-default-features
cargo test --workspace
cargo test -p rd-gpui --features gpui-ui
cargo build -p rd-gpui --features gpui-ui              # desktop build
cargo build --release -p rd-gpui -p rd-daemon         # release kedua binary
cargo xtask inventory                                  # scan anotasi plugin legacy → inventory.json
cargo xtask verify-manifests                           # validasi manifest plugin
cargo xtask fixtures-verify                            # cek fixture tests/fixtures
cargo xtask crawler-report                             # validasi katalog crawler offline
```

- Build/verify di VPS `/root/RDownloader` (Debian 12) sesuai `docs/rust-gpui/UI-PARITY-PROMPT.md`; jangan build lokal kecuali user minta.
- GitHub Actions sedang terblokir billing lock — jangan menunggu CI.

## Rules

- Sumber kebenaran desain: `docs/rust-gpui/README.md`, `_research/00-design-contract.md`, `UI-PARITY-PROMPT.md`, `CRAWLER-PORT-PROMPT.md`. Catatan desain di `docs/rust-gpui/`; ikuti dokumen sebelum mengubah perilaku.
- UI GPUI adalah proyeksi tipis: UI thread tidak boleh SQLite/HTTP; tidak ada data palsu di view produksi.
- Tes menguji perilaku, bukan assertion teks sumber. Perilaku berubah → update tes terkait.
- Tanpa placeholder/TODO/stub; diff terkecil yang lengkap; tanpa dependency baru tanpa justifikasi.
- Secret tidak pernah masuk repo; validasi di trust boundary.
- Legacy Java tidak pernah diubah, dibuild, atau dibaca runtime. Ikon hanya di-vendor ke `rd/assets` (tracked) bila dibutuhkan.
- Command/path/error verbatim di komentar dan dokumen.

## Skills

- `rd-workspace` — peta workspace, tanggung jawab crate, gate verifikasi, xtask, aturan legacy/worktree.
- `rd-gpui` — kerja UI GPUI (`rd/apps/rd-gpui`), aturan proyeksi, verifikasi visual, vendoring asset.
