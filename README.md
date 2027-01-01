# RDownloader (RustDownloader)

RDownloader is a Rust + GPUI download manager that replaces the legacy JDownloader Java product: link collection and crawling, availability checks, hoster/decrypter plugins, premium/multihost accounts, captcha handling, chunked and resumable downloads, archive extraction, automation, and local/remote APIs.

This repository currently contains the complete planning and design document set; the Rust workspace is not implemented yet. Start with the documentation index and the implementation prompt:

- [Documentation index](docs/rust-gpui/README.md) — reading order, conventions, known gaps
- [Product requirements (PRD)](docs/rust-gpui/01-PRD.md) — scope tiers P0/P1/P2, `FR-*`/`NFR-*`, release criteria
- [Architecture](docs/rust-gpui/03-architecture.md) — Cargo workspace, Tokio service model, state ownership, ADRs
- [Implementation prompt](docs/rust-gpui/IMPLEMENTATION-PROMPT.md) — copy-paste prompt for an omp agent (skills, M0→M1 plan, git/push rules, verification gates)

## Repository layout

| Path | Contents |
|---|---|
| `README.md` | This file |
| `docs/rust-gpui/` | 23 design documents (`01-PRD.md` … `23-glossary.md`), `README.md`, `IMPLEMENTATION-PROMPT.md` |
| `docs/rust-gpui/_research/` | Raw subsystem evidence notes and the canonical design contract (`00-design-contract.md`) |
| `rd/` (planned) | Rust workspace: `crates/rd-*`, `apps/rd-gpui` (`rdownloader`), `apps/rd-daemon`, `xtask` |

The legacy Java reference checkout (`JDownloader/`, `AppWorkUtils/`, `JDBrowser/`, `MyJDownloaderClient/`) is kept only locally as read-only migration evidence and is git-ignored; it is not part of this repository.

## Status and source baseline

- Documentation: Draft v1, measured against a legacy Java checkout of 6,607 `.java` files / 1,316,531 lines, 1,135 hoster + 662 decrypter plugin files, 19 extension directories, and 46 entries under `translations/translations/` (43 progress-stat JSON files + 3 directories; 1,137 `.lng` strings).
- Implementation: not started. The next step is M0 in [docs/rust-gpui/21-roadmap.md](docs/rust-gpui/21-roadmap.md) using the skill protocol in `IMPLEMENTATION-PROMPT.md`.

## Contributing / workflow

- Product name is **RDownloader** (full name **RustDownloader**); binaries `rdownloader` and `rd-daemon`; crate prefix `rd`.
- Commit the smallest self-contained change once it passes its checks; push `main` after each task/checkpoint.
- Design decisions are fixed by `docs/rust-gpui/_research/00-design-contract.md`; unresolved design claims are marked `[INFERENCE]`.
