---
name: rd-gpui
description: Panduan kerja UI desktop GPUI RDownloader di rd/apps/rd-gpui (proyeksi tipis, command via rd-host, verifikasi visual, vendoring ikon, gate check). Pakai saat mengubah view, tabel, theme, shortcut, i18n, atau aset ikon.
---

# UI GPUI RDownloader

Sumber kebenaran: `docs/rust-gpui/UI-PARITY-PROMPT.md`, `docs/rust-gpui/_research/00-design-contract.md`, `docs/rust-gpui/_generated/`, dan dokumen desain di `docs/rust-gpui/`. Baca bagian terkait sebelum mengubah UI.

## Struktur

`rd/apps/rd-gpui`:

- `src/gpui_app.rs` — entry/root aplikasi GPUI.
- `src/views/` — view per layar (`shell`, `downloads`, `linkgrabber`, `settings`, `dialogs`, `advanced_settings`, `myjd`, `os_integration`).
- `src/table.rs`, `src/state.rs`, `src/bridge.rs`, `src/host_backend.rs` — tabel, state view, jembatan ke host.
- `src/theme.rs`, `src/shortcuts.rs`, `src/icons.rs`, `src/i18n_keys.rs`, `src/search.rs` — tema, shortcut, ikon, key i18n, pencarian.

Feature `gpui-ui` adalah default (`dep:gpui`, `dep:gpui_platform`). Build headless: `cargo check --workspace --no-default-features`.

## Aturan proyeksi

- UI thread hanya memegang view-model. Mutasi lewat `UiCommand`/`AppBackend`/`rd-host`.
- Tidak ada SQLite atau HTTP di UI thread.
- Tidak ada data palsu di view produksi.
- Tes menguji perilaku, bukan teks sumber.

## Verifikasi visual

- Verifikasi visual butuh display asli (mesin Arch/Hyprland user, `grim`) atau Xvfb + lavapipe (`VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.x86_64.json`, capture dengan `import`).
- Simpan bukti PNG di `docs/rust-gpui/ui-evidence/` (tracked, kecil).
- Tanpa display: state eksplisit bahwa verifikasi visual dilewati. Jangan mengklaim verifikasi visual tanpa screenshot.

## Asset & ikon

- Vendor hanya ikon yang direferensikan ke `rd/assets` (tracked).
- Runtime tidak boleh membaca `JDownloader/` atau direktori legacy lain.

## Check

Jalankan dari `rd/`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --no-default-features
cargo test --workspace
cargo test -p rd-gpui --features gpui-ui
cargo build -p rd-gpui --features gpui-ui
```

Build/verify di VPS `/root/RDownloader`; jangan build lokal kecuali user minta. GitHub Actions terblokir billing lock.
