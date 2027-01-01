# RDownloader (RustDownloader) — Design & PRD Documentation

Purpose: the complete planning document set for **RDownloader** (full name **RustDownloader**), a Rust + GPUI download manager that replaces the legacy JDownloader Java product. This directory contains the PRD, scope/parity matrix, architecture, domain model, subsystem specifications, and delivery plans needed to build the product from scratch.

Status: Draft v1 · 2027-01-01 · documentation only (no Rust workspace exists yet).

## Read in this order

| # | Document | What it answers |
|---|---|---|
| 00 | [PRD](./01-PRD.md) | Why RDownloader exists, users, P0/P1/P2 scope, user journeys, 146 `FR-*`, 15 `NFR-*`, release criteria |
| 01 | [Scope and parity](./02-scope-and-parity.md) | Every legacy capability mapped to a tier, crate, and owner doc; dead/stripped code excluded; repo inventory |
| 02 | [Architecture](./03-architecture.md) | Cargo workspace, Tokio service model, state ownership, event/snapshot protocol, error model, ADRs |
| 03 | [Domain model](./04-domain-model.md) | Canonical entities/enums (`LinkStatus`, `FinalLinkState`, packages, accounts, rules, captcha), state machines, retry policy, invariants |
| 04 | [Persistence and migration](./05-persistence-and-migration.md) | SQLite schema, config files, save semantics, one-way legacy import (`downloadList*.zip`, `linkcollector*.zip`) |
| 05 | [Download engine](./06-download-engine.md) | Watchdog/slot scheduler, candidate selection, retry policy, chunked range engine, resume, hashing, speed limit, mirrors, HLS/HDS/DASH |
| 06 | [Linkgrabber and crawler](./07-linkgrabber-and-crawler.md) | Crawl jobs, crawler rules, deep inspector, decrypter contract, containers, linkchecker, dupes, packages, auto-confirm/start |
| 07 | [Plugin system](./08-plugin-system.md) | Manifest + `PluginId`, host/decrypter/container traits, registry/matching, generic cores, config, WASM/declarative hosts, test harness |
| 08 | [Plugin migration](./09-plugin-migration.md) | Verified plugin inventory, annotation scan (`xtask`), 5-tier strategy, 20-plugin first-wave backlog, coverage metrics, risks |
| 09 | [Accounts and hoster rules](./10-accounts-and-hoster-rules.md) | Account/AccountInfo model, AccountChecker queues, cookies, multihost, hoster rule precedence, domain rules |
| 10 | [Captcha](./11-captcha.md) | Challenge flow, solver types/order, JAC-lite, dialog/browser/MyJD/external solvers, wizard, timeout actions, privacy |
| 11 | [Networking and HTTP](./12-networking-http.md) | Browser profiles, proxies, auth, cookies, redirects, ranges, TLS, block detection, throttling hooks, error taxonomy |
| 12 | [Automation](./13-automation.md) | Packagizer rules + tags, link filters/views, scheduler, folderwatch/`.crawljob`, EventScripter sandbox, polling |
| 13 | [Extensions and post-download](./14-extension-system.md) | Extension framework + 19-dir inventory, extraction/archive/password engine, afterdownload, reconnect, shutdown/media/chat |
| 14 | [MyJD protocol and external APIs](./15-myjdownloader-api.md) | MyJDownloader client/device protocol + crypto, local RemoteAPI namespaces, events/diff, CNL2/FlashGot, Premium API |
| 15 | [GPUI desktop UI](./16-gpui-desktop-ui.md) | Window/tabs/toolbar/status bar, download/linkgrabber views, columns, menus, ~34 dialogs, shortcuts, search/history, tray, theming |
| 16 | [Config, settings, startup, updates, i18n, themes](./17-config-and-settings.md) | Config namespaces + key registry, advanced settings, legacy key mapping, `.lng` i18n, icon sets/LAF, CLI, single-instance, updater |
| 17 | [Security and privacy](./18-security-privacy.md) | Threat model, legacy defects not to carry over, secrets at rest, sandboxing, archive/API/CNL2 hardening, `SEC-*` requirements |
| 18 | [Performance and resources](./19-performance-and-resources.md) | Targets, budgets, 100k-link list design, virtualization, SQLite batching, benchmark plan, `PERF-*` |
| 19 | [Testing and QA](./20-testing-and-qa.md) | Test pyramid, fixtures/mocks, plugin harness, 40 test cases, OS/UI matrix, CI gates, release DoD |
| 20 | [Roadmap](./21-roadmap.md) | M0–M5 milestones with scope, deliverables, exit criteria, effort ranges, first 10 tasks, staffing |
| 21 | [Risks and open questions](./22-risks-and-open-questions.md) | 31 risks, PO/ENG/UX open questions, 24 verification unknowns, assumptions, early-warning indicators |
| 22 | [Glossary](./23-glossary.md) | ~110 legacy terms mapped to RDownloader names + doc-set index + naming rules |
| — | [Implementation prompt](./IMPLEMENTATION-PROMPT.md) | Copy-paste prompt for an omp agent: mandatory skill usage, M0→M1 execution order, constraints, verification gates, report format |

`_research/` holds the raw evidence notes produced before writing (10 subsystem scout reports + the canonical [design contract](./_research/00-design-contract.md)). They are reference material, not normative; where a doc and the contract disagree, fix the doc.

## Suggested reading paths

- **Product / scope review:** `01-PRD.md` → `02-scope-and-parity.md` → `21-roadmap.md` → `22-risks-and-open-questions.md`.
- **New engineer:** `03-architecture.md` → `04-domain-model.md` → `05-persistence-and-migration.md` → the subsystem doc you will touch → `20-testing-and-qa.md`.
- **Plugin contributor:** `08-plugin-system.md` → `09-plugin-migration.md` → `12-networking-http.md` → `20-testing-and-qa.md` (plugin harness).
- **UI contributor:** `16-gpui-desktop-ui.md` → `03-architecture.md` (§6 UI bridge) → `19-performance-and-resources.md`.
- **QA / release:** `20-testing-and-qa.md` → `01-PRD.md` (§7 release criteria) → `22-risks-and-open-questions.md`.

## Naming and conventions

- Product name is **RDownloader** (full name **RustDownloader**); binaries `rdownloader` (GPUI) and `rd-daemon` (headless); crate prefix `rd`.
- Legacy Java classes and paths are cited by their exact names as source evidence only (e.g. `JDownloader/src/jd/plugins/PluginForHost.java`). Protocol names such as MyJDownloader/MyJD and `api.jdownloader.org` stay as external identifiers.
- Only `01-PRD.md` defines requirement IDs (`FR-*`, `NFR-*`); subsystem docs use MUST/SHOULD/MAY bullets. Security uses `SEC-*`, performance uses `PERF-*`, risks `R-*`, open questions `PO-*`/`ENG-*`/`UX-*`, unknowns `U-*`.
- Claims not readable from the legacy source are marked `[INFERENCE]`. Defaults marked in `_research/00-design-contract.md` §6 are preserved from the Java source unless a doc states otherwise.

## Source baseline (measured in this repository)

| Item | Measured value |
|---|---|
| Java modules | `JDownloader`, `AppWorkUtils`, `JDBrowser`, `MyJDownloaderClient` |
| Java files / lines | 6,607 / 1,316,531 |
| Hoster plugins | 1,135 `.java` files (`hoster/` also has an empty `youtube/` dir): 714 `PluginForHost`, 203 `XFileSharingProBasic`, 87 `KernelVideoSharingComV2`, 49 `YetiShareCore` |
| Decrypter plugins | 662 `.java` files (`613` direct `PluginForDecrypt`) |
| Extensions | 19 dirs: 10 with Java code, `webinterface` assets only, 8 empty/stripped |
| Translations | 46 entries in `translations/translations/` (43 progress-stat JSONs + 3 dirs); 1,137 `.lng` string files |
| Icon themes | `standard`, `flat`, `simple` |

## Known gaps (not present in this checkout or not verifiable here)

- The updater engine (`JDownloaderUpdater`/`UpdateHandler`), the closed MyJD relay server, the `webinterface` server sources, and compiled plugin/LAF jars are absent from the checkout; specs for them are designed from interfaces and callers and marked `[INFERENCE]`.
- No plugin usage/popularity statistics exist in the checkout, so Tier-2 top-plugin selection is an explicit configurable list (`09-plugin-migration.md`).
- The MyJD wire protocol, GPUI widget/tray/menu strategy, `rquickjs` compatibility, RAR engine choice, and 100k-link SQLite/UI benchmarks are planned verification items (`22-risks-and-open-questions.md`, `U-*`), not measurements.
- Docs describe the target implementation; no Rust workspace, tests, or builds exist yet.

## Next step

Start with M0 from `21-roadmap.md` (§ "First 10 engineering tasks"): scaffold the Cargo workspace from `03-architecture.md`, the core types from `04-domain-model.md`, and the test harness from `20-testing-and-qa.md`; resolve `U-1..U-4` (GPUI build on this toolchain, Wayland drag-drop/IME, tray icon, 100k-row virtualization) plus the SQLite 100k-link benchmark and `rquickjs` EventScripter prototype before committing to M1.
