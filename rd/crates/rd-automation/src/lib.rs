//! Automation subsystem: packagizer rules, link filters, `.crawljob`, scheduler math (docs 13).

pub mod crawljob;
pub mod error;
pub mod filter;
pub mod packagizer;
pub mod props;
pub mod scheduler_math;
pub mod service;

pub use crawljob::{parse_crawljob, parse_crawljobs, BooleanStatus, CrawlJob, EventTrigger};
pub use error::AutomationError;
pub use filter::rule::{LinkFilterEngine, LinkFilterRule, QuickFilterCounts, BUILTIN_FILTER_IDS};
pub use packagizer::engine::{BrokenRule, PackagizerEngine, PreviewResult, DEFAULT_DOWNLOAD_TAG};
pub use packagizer::rule::{
    BooleanFilter, BooleanMatchType, BooleanStatusFilter, FilesizeFilter, FiletypeFilter,
    FilterMatchType, MatchType, MoveToDownloadlistMode, OnlineStatus, OnlineStatusFilter,
    OriginFilter, PackagizerActions, PackagizerRule, PluginStatus, PluginStatusFilter, RegexError,
    RegexFilter, RuleCondition, SizeMatchType, TypeMatchType,
};
pub use packagizer::tags::{expand_tags, expand_tags_for, TagContext, TagField};
pub use scheduler_math::{
    due_entries, first_delay_seconds, needs_run, ScheduleSpec, TimeType, Weekday,
};
pub use service::PackagizerHandle;
