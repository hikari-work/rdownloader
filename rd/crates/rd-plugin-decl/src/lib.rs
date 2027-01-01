//! Declarative plugin manifests and crawler rules for RDownloader
//! (docs/rust-gpui/08-plugin-system.md §5 §9 §10 §15, 07-linkgrabber-and-crawler.md §4).
//!
//! The crate has two halves:
//! - a directory loader and bounded DSL interpreter for `entry.kind = "declarative"` plugins
//!   (`manifest.json` + `plugin.decl.json`), with `HostPlugin`/`DecrypterPlugin` adapters;
//! - a `LinkCrawlerRule` engine for `REWRITE`, `DIRECTHTTP`, `DEEPDECRYPT`, `FOLLOWREDIRECT`
//!   and `SUBMITFORM` rules, plus regex-based HTML link/form helpers.

pub mod dsl;
pub mod error;
pub mod html;
pub mod manifest;
pub mod plugin;
pub mod rules;

pub use dsl::{
    DslEngine, DslLimits, DslOutput, DslOutputSpec, DslProgram, Step, DEFAULT_TIMEOUT_MS,
    MAX_REDIRECT_HOPS, MAX_REGEX_BYTES, MAX_REGEX_COUNT, MAX_RESPONSE_BYTES, MAX_STEPS,
    MAX_TEMPLATE_BYTES, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
};
pub use error::DeclError;
pub use html::{
    detect_media_kind, extract_html_links, parse_html_form, parse_html_form_matching,
    ExtractedLink, LinkAttr, LinkKind, ParsedForm,
};
pub use manifest::{
    load_plugins_dir, DeclarativeLoadError, DeclarativePlugin, LoadedDeclarative,
    DECLARATIVE_ENTRY_FILE, MANIFEST_FILE_NAME,
};
pub use plugin::{DeclarativeDecrypterPlugin, DeclarativeHostPlugin};
pub use rules::{
    CrawlRuleEngine, DecryptOutcome, LinkCrawlerRule, RedirectOutcome, RewriteOutcome, RuleMatch,
    RuleType, SubmitFormOutcome,
};
