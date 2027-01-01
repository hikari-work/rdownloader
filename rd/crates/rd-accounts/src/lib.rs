//! Accounts, hoster rules, domain rules, per-host account checks, cookies and the
//! multihost host cache (`docs/rust-gpui/10-accounts-and-hoster-rules.md`).

#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

pub mod account;
pub mod cache;
pub mod checker;
pub mod cookies;
pub mod domain_rule;
pub mod hoster_rule;
pub mod info;
pub mod manager;
pub mod multihost;
pub mod repo;

pub use account::{
    account_type_label, parse_account_type, Account, AUTO_REFRESH_INITIAL_DELAY_MS,
    AUTO_REFRESH_INTERVAL_MS, DEFAULT_REFRESH_TIMEOUT_MS, DEFAULT_TEMP_DISABLE_MS,
    DEFAULT_TEMP_DISABLE_ON_ERROR_MINUTES, GENERAL_TEMP_DISABLED_DEFAULT_TIMEOUT_MS,
    MIN_REFRESH_TIMEOUT_MS, PROPERTY_ACCOUNT_TYPE, PROPERTY_REFRESH_TIMEOUT, PROPERTY_VALID_UNTIL,
};
pub use cache::{
    account_permission, AccountCache, CacheRequest, CachedAccount, CachedAccountGroup,
    CachedAccountKind,
};
pub use checker::{
    auto_refresh_due, should_enqueue, AccountCheckerPlugin, CheckOutcome, CheckState,
};
pub use cookies::{
    clear_account_cookies, cookies_timestamp, export_account_cookies, export_cookies,
    import_account_cookies, import_cookies, is_antiddos_cookie, latest_cookies_timestamp,
    load_account_cookies, open_cookie_jar, parse_user_cookies, save_account_cookies,
    seal_cookie_jar, CookiesError, COOKIE_STORAGE_PREFIX, COOKIE_STORAGE_TS_PREFIX,
};
pub use domain_rule::{CompiledDomainRule, DomainRuleController, DomainRuleSet, RuleCompileError};
pub use hoster_rule::{
    HosterRuleController, PluginRuleSupport, RuleValidity, DEFAULT_FREE_GROUP_NAME,
    DEFAULT_MULTI_GROUP_NAME, DEFAULT_SINGLE_GROUP_NAME,
};
pub use info::{
    AccountInfo, MultiHostHost, MultiHostHostStatus, BALANCE_UNSET, MAX_UNAVAILABLE_MS,
    TRAFFIC_MAX_UNSET, TRAFFIC_RESET_UNKNOWN, VALID_UNTIL_NEVER,
};
pub use manager::{
    events, AccountCommand, AccountHandle, AccountManager, AccountSnapshot, AccountsError,
    AccountsSnapshot, ManagerDeps, MultiHostSummary,
};
pub use multihost::{convert_multihost_offline, HostSupport, MultiHostCache, MultiHostStatus};
pub use repo::{AccountRepository, InMemoryAccountRepository, RepoError};

/// Shared contract types re-exported for callers.
pub use rd_core::{
    AccountError, AccountGroup, AccountId, AccountProvider, AccountReference, AccountType,
    DomainRule, HosterRule, HosterRuleMode, PluginId, RuleId,
};
