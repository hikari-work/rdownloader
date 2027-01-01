//! Account selection cache (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §7.2).

use std::collections::{BTreeMap, HashSet};

use rand::Rng;
use rd_core::{
    AccountCacheEntry, AccountCacheSnapshot, AccountError, AccountId, AccountPermission,
    AccountType, HosterRule, HosterRuleMode, PluginId,
};

use crate::account::Account;
use crate::hoster_rule::HosterRuleController;
use crate::multihost::MultiHostCache;

/// How a cached entry relates to the requested download host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedAccountKind {
    /// Account belongs to the download hoster.
    Original,
    /// Multihost account supporting the download hoster.
    Multi,
    /// No account (free download).
    None,
}

/// One account candidate in a selection group.
#[derive(Debug, Clone)]
pub struct CachedAccount {
    pub host: String,
    pub account: Option<AccountId>,
    pub plugin: PluginId,
    pub kind: CachedAccountKind,
    pub account_type: AccountType,
    pub permission: AccountPermission,
    pub traffic_left: Option<i64>,
    pub max_downloads: i32,
    pub concurrent_use_possible: bool,
}

/// Ordered candidate group with a selection mode.
#[derive(Debug, Clone)]
pub struct CachedAccountGroup {
    pub mode: HosterRuleMode,
    pub entries: Vec<CachedAccount>,
}

/// Per-host candidate cache.
#[derive(Debug, Clone, Default)]
pub struct AccountCache {
    pub host: String,
    pub groups: Vec<CachedAccountGroup>,
    /// True when an enabled hoster rule supplied the groups.
    pub ordered_by_hoster_rule: bool,
}

/// Inputs for building a cache snapshot.
pub struct CacheRequest<'a> {
    pub host: &'a str,
    pub plugin: &'a PluginId,
    pub accounts: &'a BTreeMap<AccountId, Account>,
    pub multihost: &'a MultiHostCache,
    pub rules: &'a [HosterRule],
    pub use_available_accounts: bool,
    pub now_ms: i64,
}

/// Permission of an account from resolved error state.
pub fn account_permission(account: &Account, now_ms: i64) -> AccountPermission {
    if !account.enabled {
        return AccountPermission::Disabled;
    }
    match account.resolved_error(now_ms) {
        None => AccountPermission::Ok,
        Some(AccountError::TempDisabled) => AccountPermission::TempDisabled,
        Some(AccountError::Invalid | AccountError::Expired | AccountError::PluginError) => {
            AccountPermission::Impossible
        }
        Some(AccountError::None) => AccountPermission::Ok,
    }
}

fn premium_sort_key(account: &Account) -> (i64, i64, u64) {
    let expiry = account
        .info
        .as_ref()
        .map(|i| {
            if i.valid_until > 0 {
                i.valid_until
            } else {
                i64::MAX
            }
        })
        .unwrap_or(i64::MAX);
    let traffic = account
        .info
        .as_ref()
        .map(|i| i.traffic_left.unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX);
    (expiry, traffic, account.id.0)
}

fn free_entry(host: &str, plugin: &PluginId) -> CachedAccount {
    CachedAccount {
        host: host.to_string(),
        account: None,
        plugin: plugin.clone(),
        kind: CachedAccountKind::None,
        account_type: AccountType::Unknown,
        permission: AccountPermission::Ok,
        traffic_left: None,
        max_downloads: 0,
        concurrent_use_possible: true,
    }
}

fn account_entry(account: &Account, host: &str, now_ms: i64) -> CachedAccount {
    let host_lower = host.to_ascii_lowercase();
    let kind = if account.hoster.eq_ignore_ascii_case(&host_lower) {
        CachedAccountKind::Original
    } else {
        CachedAccountKind::Multi
    };
    let plugin = account
        .plugin_id
        .clone()
        .unwrap_or_else(|| PluginId::hoster(&account.hoster));
    CachedAccount {
        host: host.to_string(),
        account: Some(account.id),
        plugin,
        kind,
        account_type: account.type_at(now_ms),
        permission: account_permission(account, now_ms),
        traffic_left: account.info.as_ref().and_then(|i| i.traffic_left),
        max_downloads: account.max_downloads,
        concurrent_use_possible: account.concurrent_use_possible,
    }
}

fn selectable(account: &Account, now_ms: i64) -> bool {
    account.enabled && account.is_valid_at(now_ms) && !account.is_expired_at(now_ms)
}

impl AccountCache {
    /// Builds the cache for `request.host`: hoster rules first, else default groups
    /// (single-host premium/lifetime, multihost, other single-host, no-account).
    pub fn build(request: &CacheRequest<'_>) -> Self {
        let host = request.host.trim().to_ascii_lowercase();
        let now_ms = request.now_ms;

        if !request.use_available_accounts {
            return Self {
                host: host.clone(),
                groups: vec![CachedAccountGroup {
                    mode: HosterRuleMode::Order,
                    entries: vec![free_entry(&host, request.plugin)],
                }],
                ordered_by_hoster_rule: false,
            };
        }

        if let Some(rule) = HosterRuleController::find_enabled_rule(request.rules, &host) {
            let mut groups = Vec::new();
            let mut seen_accounts: HashSet<AccountId> = HashSet::new();
            let mut seen_free = false;
            for group in &rule.groups {
                if group.mode == HosterRuleMode::Disabled {
                    continue;
                }
                let mut entries = Vec::new();
                for r in &group.refs {
                    if !r.enabled {
                        continue;
                    }
                    if r.is_free || r.account_id.is_none() {
                        if !seen_free {
                            seen_free = true;
                            entries.push(free_entry(&host, request.plugin));
                        }
                        continue;
                    }
                    let Some(id) = r.account_id else { continue };
                    if !seen_accounts.insert(id) {
                        continue;
                    }
                    let Some(account) = request.accounts.get(&id) else {
                        continue;
                    };
                    if !selectable(account, now_ms) {
                        continue;
                    }
                    entries.push(account_entry(account, &host, now_ms));
                }
                if !entries.is_empty() {
                    groups.push(CachedAccountGroup {
                        mode: group.mode,
                        entries,
                    });
                }
            }
            return Self {
                host,
                groups,
                ordered_by_hoster_rule: true,
            };
        }

        let mut groups = Vec::new();
        let mut seen: HashSet<AccountId> = HashSet::new();

        // 1. Single-host premium/lifetime accounts, sorted by expiry then traffic.
        let mut premium: Vec<&Account> = request
            .accounts
            .values()
            .filter(|a| {
                a.hoster.eq_ignore_ascii_case(&host)
                    && selectable(a, now_ms)
                    && a.type_at(now_ms).is_premium()
            })
            .collect();
        premium.sort_by_key(|a| premium_sort_key(a));
        if !premium.is_empty() {
            let entries = premium
                .iter()
                .map(|a| {
                    seen.insert(a.id);
                    account_entry(a, &host, now_ms)
                })
                .collect();
            groups.push(CachedAccountGroup {
                mode: HosterRuleMode::Order,
                entries,
            });
        }

        // 2. Multihost accounts supporting the host, same sorter.
        let mut multihost: Vec<&Account> = request
            .multihost
            .accounts_for_host(&host)
            .into_iter()
            .filter(|id| !seen.contains(id))
            .filter_map(|id| request.accounts.get(&id))
            .filter(|a| selectable(a, now_ms))
            .collect();
        multihost.sort_by_key(|a| premium_sort_key(a));
        let premium_count = premium.len() + multihost.len();
        if !multihost.is_empty() {
            let entries = multihost
                .iter()
                .map(|a| {
                    seen.insert(a.id);
                    account_entry(a, &host, now_ms)
                })
                .collect();
            groups.push(CachedAccountGroup {
                mode: HosterRuleMode::Order,
                entries,
            });
        }

        // 3. Single-host free/unknown accounts in one RANDOM group.
        let mut other: Vec<&Account> = request
            .accounts
            .values()
            .filter(|a| {
                a.hoster.eq_ignore_ascii_case(&host)
                    && !seen.contains(&a.id)
                    && selectable(a, now_ms)
                    && !a.type_at(now_ms).is_premium()
            })
            .collect();
        other.sort_by_key(|a| a.id.0);
        if !other.is_empty() {
            let entries = other
                .iter()
                .map(|a| {
                    seen.insert(a.id);
                    account_entry(a, &host, now_ms)
                })
                .collect();
            groups.push(CachedAccountGroup {
                mode: HosterRuleMode::Random,
                entries,
            });
        }

        // 4. No-account entry, suppressed when a premium or multihost account is available.
        if premium_count == 0 {
            groups.push(CachedAccountGroup {
                mode: HosterRuleMode::Order,
                entries: vec![free_entry(&host, request.plugin)],
            });
        }

        Self {
            host,
            groups,
            ordered_by_hoster_rule: false,
        }
    }

    /// Live candidate order, re-filtering removed/disabled/invalid accounts and shuffling
    /// `Random` groups with `rng`. Duplicate accounts are never emitted twice.
    pub fn iter_with_rng<R: Rng>(
        &self,
        accounts: &BTreeMap<AccountId, Account>,
        now_ms: i64,
        rng: &mut R,
    ) -> Vec<CachedAccount> {
        let mut out = Vec::new();
        let mut seen: HashSet<AccountId> = HashSet::new();
        let mut seen_free = false;
        for group in &self.groups {
            if group.mode == HosterRuleMode::Disabled {
                continue;
            }
            let mut entries: Vec<CachedAccount> = Vec::new();
            for entry in &group.entries {
                let Some(id) = entry.account else {
                    if !seen_free {
                        seen_free = true;
                        entries.push(entry.clone());
                    }
                    continue;
                };
                if seen.contains(&id) {
                    continue;
                }
                let Some(account) = accounts.get(&id) else {
                    continue;
                };
                if !selectable(account, now_ms) {
                    continue;
                }
                seen.insert(id);
                let mut live = entry.clone();
                live.permission = account_permission(account, now_ms);
                entries.push(live);
            }
            if group.mode == HosterRuleMode::Random && entries.len() > 1 {
                rand::seq::SliceRandom::shuffle(&mut entries[..], rng);
            }
            out.extend(entries);
        }
        out
    }

    /// Live candidate order with thread RNG.
    pub fn iter(&self, accounts: &BTreeMap<AccountId, Account>, now_ms: i64) -> Vec<CachedAccount> {
        let mut rng = rand::rng();
        self.iter_with_rng(accounts, now_ms, &mut rng)
    }

    /// Live candidate order without shuffling `Random` groups (deterministic testing).
    pub fn iter_deterministic(
        &self,
        accounts: &BTreeMap<AccountId, Account>,
        now_ms: i64,
    ) -> Vec<CachedAccount> {
        let mut out = Vec::new();
        let mut seen: HashSet<AccountId> = HashSet::new();
        let mut seen_free = false;
        for group in &self.groups {
            if group.mode == HosterRuleMode::Disabled {
                continue;
            }
            for entry in &group.entries {
                let Some(id) = entry.account else {
                    if !seen_free {
                        seen_free = true;
                        out.push(entry.clone());
                    }
                    continue;
                };
                if seen.contains(&id) {
                    continue;
                }
                let Some(account) = accounts.get(&id) else {
                    continue;
                };
                if !selectable(account, now_ms) {
                    continue;
                }
                seen.insert(id);
                let mut live = entry.clone();
                live.permission = account_permission(account, now_ms);
                out.push(live);
            }
        }
        out
    }

    /// Simplified cross-service snapshot used by `rd_core::AccountProvider`.
    pub fn to_core_snapshot(
        &self,
        accounts: &BTreeMap<AccountId, Account>,
        now_ms: i64,
    ) -> AccountCacheSnapshot {
        let entries = self
            .iter_deterministic(accounts, now_ms)
            .into_iter()
            .map(|e| AccountCacheEntry {
                account_id: e.account.unwrap_or(AccountId(0)),
                host: e.host,
                account_type: e.account_type,
                permission: e.permission,
                traffic_left: e.traffic_left,
                max_simultaneous_downloads: if e.max_downloads >= 1 {
                    Some(e.max_downloads as u32)
                } else {
                    None
                },
                concurrent_use_possible: e.concurrent_use_possible,
            })
            .collect();
        AccountCacheSnapshot {
            host: self.host.clone(),
            entries,
            ordered_by_hoster_rule: self.ordered_by_hoster_rule,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{AccountInfo, MultiHostHost, MultiHostHostStatus};
    use rd_core::{AccountError, RuleId};

    fn account(id: u64, hoster: &str) -> Account {
        Account::new(AccountId(id), hoster, "u", "p", 0)
    }

    fn with_info(mut a: Account, valid_until: i64, traffic_left: Option<i64>) -> Account {
        let mut info = AccountInfo::default();
        info.valid_until = valid_until;
        info.traffic_left = traffic_left;
        a.set_account_info(info, 0);
        a
    }

    fn premium(id: u64, hoster: &str, valid_until: i64, traffic_left: Option<i64>) -> Account {
        let mut a = with_info(account(id, hoster), valid_until, traffic_left);
        a.set_account_type(AccountType::Premium);
        a
    }

    fn map(accounts: Vec<Account>) -> BTreeMap<AccountId, Account> {
        accounts.into_iter().map(|a| (a.id, a)).collect()
    }

    fn plugin(host: &str) -> PluginId {
        PluginId::hoster(host)
    }

    #[test]
    fn default_order_premium_multihost_free_and_no_account_suppression() {
        let now = 1_000;
        let mut accounts = vec![
            premium(1, "host.test", 5_000, Some(100)), // expires soon
            premium(2, "host.test", 9_000, Some(100)), // later
            premium(3, "host.test", 9_000, Some(50)),  // same expiry, less traffic -> before 2
            premium(4, "host.test", -1, None),         // lifetime never expires -> last in premium
            with_info(account(5, "host.test"), -1, None), // free account
        ];
        accounts[3].set_account_type(AccountType::Lifetime);

        let mut multi = account(6, "multi.test");
        let mut info = AccountInfo::default();
        info.valid_until = 8_000;
        info.multihost = vec![MultiHostHost::new(
            "m",
            vec!["host.test".into()],
            MultiHostHostStatus::Working,
        )];
        multi.set_account_info(info, 0);
        multi.set_account_type(AccountType::Premium);
        accounts.push(multi);

        let map = map(accounts);
        let mut mh_cache = MultiHostCache::new();
        mh_cache.update_account(&map[&AccountId(6)]);
        let req = CacheRequest {
            host: "HOST.TEST",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh_cache,
            rules: &[],
            use_available_accounts: true,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        assert!(!cache.ordered_by_hoster_rule);
        assert_eq!(
            cache.groups.len(),
            3,
            "premium, multihost, free; no-account suppressed"
        );
        assert_eq!(cache.groups[0].mode, HosterRuleMode::Order);
        assert_eq!(cache.groups[1].mode, HosterRuleMode::Order);
        assert_eq!(cache.groups[2].mode, HosterRuleMode::Random);

        let order: Vec<u64> = cache
            .iter_deterministic(&map, now)
            .into_iter()
            .map(|e| e.account.unwrap().0)
            .collect();
        // premium sorted: earliest expiry (1), then expiry 9000 with less traffic (3, 2), then lifetime (4);
        // then multihost (6); then free (5).
        assert_eq!(order, vec![1, 3, 2, 4, 6, 5]);

        let kinds: Vec<CachedAccountKind> = cache
            .iter_deterministic(&map, now)
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                CachedAccountKind::Original,
                CachedAccountKind::Original,
                CachedAccountKind::Original,
                CachedAccountKind::Original,
                CachedAccountKind::Multi,
                CachedAccountKind::Original,
            ]
        );

        // Multihost entry resolves to the multihost account's hoster plugin.
        let multi_entry = cache
            .iter_deterministic(&map, now)
            .into_iter()
            .find(|e| e.account == Some(AccountId(6)))
            .unwrap();
        assert_eq!(multi_entry.plugin, plugin("multi.test"));
    }

    #[test]
    fn no_account_entry_present_when_no_premium_or_multihost() {
        let now = 1_000;
        let mut free = account(1, "host.test");
        free.account_type = AccountType::Free;
        let map = map(vec![free]);
        let mh = MultiHostCache::new();
        let req = CacheRequest {
            host: "host.test",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh,
            rules: &[],
            use_available_accounts: true,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        let entries = cache.iter_deterministic(&map, now);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].account, Some(AccountId(1)));
        assert_eq!(entries[1].account, None);
        assert_eq!(entries[1].kind, CachedAccountKind::None);
        assert_eq!(entries[1].plugin, plugin("host.test"));

        // Empty accounts -> only no-account entry.
        let empty = BTreeMap::new();
        let req = CacheRequest {
            accounts: &empty,
            ..req
        };
        let cache = AccountCache::build(&req);
        let entries = cache.iter_deterministic(&empty, now);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].account, None);
    }

    #[test]
    fn accounts_disabled_uses_free_only_cache() {
        let now = 1_000;
        let map = map(vec![premium(1, "host.test", 9_000, Some(10))]);
        let mh = MultiHostCache::new();
        let req = CacheRequest {
            host: "host.test",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh,
            rules: &[],
            use_available_accounts: false,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        assert_eq!(cache.groups.len(), 1);
        assert_eq!(cache.groups[0].mode, HosterRuleMode::Order);
        let entries = cache.iter_deterministic(&map, now);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].account.is_none());
    }

    #[test]
    fn disabled_and_invalid_accounts_are_filtered() {
        let now = 1_000;
        let mut disabled = premium(1, "host.test", 9_000, Some(10));
        disabled.enabled = false;
        let mut invalid = premium(2, "host.test", 9_000, Some(10));
        invalid.set_error(AccountError::Invalid, 0, None, 0);
        let expired = premium(3, "host.test", 0, Some(10));
        let mut temp = premium(4, "host.test", 9_000, Some(10));
        temp.set_error(AccountError::TempDisabled, 5_000, None, now);
        let map = map(vec![disabled, invalid, expired, temp.clone()]);
        let mh = MultiHostCache::new();
        let req = CacheRequest {
            host: "host.test",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh,
            rules: &[],
            use_available_accounts: true,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        let entries = cache.iter_deterministic(&map, now);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].account, Some(AccountId(4)));
        assert_eq!(entries[0].permission, AccountPermission::TempDisabled);
    }

    fn rule(host: &str, groups: Vec<(HosterRuleMode, Vec<AccountReference>)>) -> HosterRule {
        HosterRule {
            id: RuleId(format!("rule:{host}")),
            hoster: host.to_string(),
            enabled: true,
            groups: groups
                .into_iter()
                .map(|(mode, refs)| rd_core::AccountGroup {
                    name: "g".into(),
                    mode,
                    refs,
                })
                .collect(),
            modified: 0,
        }
    }

    use rd_core::AccountReference;
    fn a(id: u64, enabled: bool) -> AccountReference {
        AccountReference {
            enabled,
            account_id: Some(AccountId(id)),
            is_free: false,
        }
    }
    fn free(enabled: bool) -> AccountReference {
        AccountReference {
            enabled,
            account_id: None,
            is_free: true,
        }
    }

    #[test]
    fn hoster_rule_replaces_default_order_modes_and_no_duplicates() {
        let now = 1_000;
        let map = map(vec![
            premium(1, "host.test", 9_000, Some(10)),
            premium(2, "host.test", 9_000, Some(10)),
            premium(3, "host.test", 9_000, Some(10)),
            premium(4, "host.test", 9_000, Some(10)),
            premium(5, "host.test", 9_000, Some(10)),
        ]);
        let mh = MultiHostCache::new();
        let r = rule(
            "HOST.test",
            vec![
                (HosterRuleMode::Disabled, vec![a(5, true)]),
                (
                    HosterRuleMode::Order,
                    vec![a(2, true), a(1, true), a(2, true)],
                ),
                (HosterRuleMode::Balanced, vec![a(3, true)]),
                (HosterRuleMode::Random, vec![a(4, true)]),
                (HosterRuleMode::Order, vec![free(true)]),
            ],
        );
        let req = CacheRequest {
            host: "host.test",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh,
            rules: &[r],
            use_available_accounts: true,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        assert!(cache.ordered_by_hoster_rule);
        // Disabled group is excluded entirely.
        assert!(cache
            .groups
            .iter()
            .all(|g| g.mode != HosterRuleMode::Disabled));

        let order: Vec<Option<u64>> = cache
            .iter_deterministic(&map, now)
            .into_iter()
            .map(|e| e.account.map(|id| id.0))
            .collect();
        // 5 disabled group excluded; Order group 2,1; Balanced behaves as Order (3); Random (4); free.
        assert_eq!(order, vec![Some(2), Some(1), Some(3), Some(4), None]);

        // Duplicate account across groups is emitted once.
        let dup_rule = rule(
            "host.test",
            vec![
                (HosterRuleMode::Order, vec![a(1, true)]),
                (HosterRuleMode::Order, vec![a(1, true), a(2, true)]),
            ],
        );
        let req = CacheRequest {
            rules: &[dup_rule],
            ..req
        };
        let cache = AccountCache::build(&req);
        let ids: Vec<u64> = cache
            .iter_deterministic(&map, now)
            .into_iter()
            .filter_map(|e| e.account.map(|id| id.0))
            .collect();
        assert_eq!(ids, vec![1, 2]);

        // Rule matching host case-insensitively with zero enabled refs is still authoritative.
        let empty_rule = rule(
            "host.test",
            vec![(HosterRuleMode::Order, vec![a(1, false)])],
        );
        let req = CacheRequest {
            rules: &[empty_rule],
            ..req
        };
        let cache = AccountCache::build(&req);
        assert!(cache.ordered_by_hoster_rule);
        assert!(cache.iter_deterministic(&map, now).is_empty());
    }

    #[test]
    fn disabled_rule_falls_back_to_default_cache() {
        let now = 1_000;
        let map = map(vec![premium(1, "host.test", 9_000, Some(10))]);
        let mh = MultiHostCache::new();
        let mut r = rule("host.test", vec![(HosterRuleMode::Order, vec![free(true)])]);
        r.enabled = false;
        let req = CacheRequest {
            host: "host.test",
            plugin: &plugin("host.test"),
            accounts: &map,
            multihost: &mh,
            rules: &[r],
            use_available_accounts: true,
            now_ms: now,
        };
        let cache = AccountCache::build(&req);
        assert!(!cache.ordered_by_hoster_rule);
        assert_eq!(
            cache.iter_deterministic(&map, now)[0].account,
            Some(AccountId(1))
        );
    }

    #[test]
    fn core_snapshot_maps_free_entry_and_permissions() {
        let now = 1_000;
        let mut acc = premium(1, "host.test", 9_000, Some(10));
        acc.max_downloads = 4;
        acc.concurrent_use_possible = false;
        acc.set_error(AccountError::TempDisabled, 5_000, None, now);
        let map = map(vec![acc]);
        let cache = AccountCache {
            host: "host.test".into(),
            groups: vec![CachedAccountGroup {
                mode: HosterRuleMode::Order,
                entries: vec![account_entry(&map[&AccountId(1)], "host.test", now)],
            }],
            ordered_by_hoster_rule: false,
        };
        let snap = cache.to_core_snapshot(&map, now);
        assert_eq!(snap.entries.len(), 1);
        let e = &snap.entries[0];
        assert_eq!(e.account_id, AccountId(1));
        assert_eq!(e.permission, AccountPermission::TempDisabled);
        assert_eq!(e.max_simultaneous_downloads, Some(4));
        assert!(!e.concurrent_use_possible);
        assert_eq!(e.traffic_left, Some(10));
    }
}
