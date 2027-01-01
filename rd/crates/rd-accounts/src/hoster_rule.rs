//! Hoster rule validation and injection (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §7.1).

use std::collections::HashSet;

use rd_core::{AccountGroup, AccountId, AccountReference, HosterRule, HosterRuleMode};

use crate::account::Account;
use crate::multihost::MultiHostCache;

/// Name of the auto-created single-host group.
pub const DEFAULT_SINGLE_GROUP_NAME: &str = "single-hoster accounts";
/// Name of the auto-created multihost group.
pub const DEFAULT_MULTI_GROUP_NAME: &str = "multihost accounts";
/// Name of the auto-created no-account group.
pub const DEFAULT_FREE_GROUP_NAME: &str = "free";

/// Host plugin support for usage rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PluginRuleSupport {
    #[default]
    Allowed,
    Unassigned,
    Offline,
}

/// Result of validating one hoster rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleValidity {
    Keep,
    Remove,
}

fn free_ref() -> AccountReference {
    AccountReference {
        enabled: true,
        account_id: None,
        is_free: true,
    }
}

/// Rule validation, injection, and lookup helpers.
pub struct HosterRuleController;

impl HosterRuleController {
    /// Validates and normalizes rules loaded from storage; offline-plugin rules are removed.
    pub fn load(
        mut rules: Vec<HosterRule>,
        accounts: &[Account],
        multihost: &MultiHostCache,
        mut support: impl FnMut(&str) -> PluginRuleSupport,
    ) -> Vec<HosterRule> {
        let mut out = Vec::with_capacity(rules.len());
        for rule in &mut rules {
            let s = support(&rule.hoster);
            if Self::validate_rule(rule, accounts, multihost, s) == RuleValidity::Keep {
                out.push(rule.clone());
            }
        }
        out
    }

    /// Validates one rule in place: prunes dead/duplicate refs and empty groups, injects
    /// unreferenced single-host/multihost accounts, creates the free group (disabled when
    /// the hoster has accounts), and applies plugin support.
    pub fn validate_rule(
        rule: &mut HosterRule,
        accounts: &[Account],
        multihost: &MultiHostCache,
        support: PluginRuleSupport,
    ) -> RuleValidity {
        rule.hoster = rule.hoster.trim().to_ascii_lowercase();
        let host = rule.hoster.clone();

        // 1. Prune references to missing accounts and drop duplicates within each group.
        for group in &mut rule.groups {
            let mut seen = HashSet::new();
            let mut saw_free = false;
            group.refs.retain(|r| {
                if r.is_free || r.account_id.is_none() {
                    if saw_free {
                        return false;
                    }
                    saw_free = true;
                    return true;
                }
                let Some(id) = r.account_id else {
                    return false;
                };
                if !seen.insert(id) {
                    return false;
                }
                accounts.iter().any(|a| a.id == id)
            });
        }
        rule.groups.retain(|g| !g.refs.is_empty());

        let mut referenced: HashSet<AccountId> = HashSet::new();
        for group in &rule.groups {
            for r in &group.refs {
                if let Some(id) = r.account_id {
                    if !r.is_free {
                        referenced.insert(id);
                    }
                }
            }
        }

        // 2. Append unreferenced single-host accounts to the default single-host group.
        let host_accounts: Vec<&Account> = accounts
            .iter()
            .filter(|a| a.hoster.eq_ignore_ascii_case(&host))
            .collect();
        let missing_single: Vec<AccountId> = host_accounts
            .iter()
            .filter(|a| !referenced.contains(&a.id))
            .map(|a| a.id)
            .collect();
        let default_single = find_group_index(&rule.groups, accounts, &host, GroupClass::Single);
        if !missing_single.is_empty() {
            let idx = match default_single {
                Some(i) => i,
                None => {
                    rule.groups.insert(
                        0,
                        AccountGroup {
                            name: DEFAULT_SINGLE_GROUP_NAME.to_string(),
                            mode: HosterRuleMode::Random,
                            refs: Vec::new(),
                        },
                    );
                    0
                }
            };
            for id in missing_single {
                referenced.insert(id);
                rule.groups[idx].refs.push(AccountReference {
                    enabled: true,
                    account_id: Some(id),
                    is_free: false,
                });
            }
        }

        // 3. Append unreferenced multihost accounts supporting this host.
        let missing_multi: Vec<AccountId> = multihost
            .accounts_for_host(&host)
            .into_iter()
            .filter(|id| !referenced.contains(id) && host_accounts.iter().all(|a| a.id != *id))
            .collect();
        if !missing_multi.is_empty() {
            let default_multi = find_group_index(&rule.groups, accounts, &host, GroupClass::Multi);
            let idx = match default_multi {
                Some(i) => i,
                None => {
                    let free_idx =
                        find_group_index(&rule.groups, accounts, &host, GroupClass::Free);
                    let insert_at = free_idx.unwrap_or(rule.groups.len());
                    rule.groups.insert(
                        insert_at,
                        AccountGroup {
                            name: DEFAULT_MULTI_GROUP_NAME.to_string(),
                            mode: HosterRuleMode::Random,
                            refs: Vec::new(),
                        },
                    );
                    insert_at
                }
            };
            for id in missing_multi {
                referenced.insert(id);
                rule.groups[idx].refs.push(AccountReference {
                    enabled: true,
                    account_id: Some(id),
                    is_free: false,
                });
            }
        }

        // 4. Free/no-account group: create when missing, disabled when the hoster has accounts.
        if find_group_index(&rule.groups, accounts, &host, GroupClass::Free).is_none() {
            let mut r = free_ref();
            if !host_accounts.is_empty() {
                r.enabled = false;
            }
            rule.groups.push(AccountGroup {
                name: DEFAULT_FREE_GROUP_NAME.to_string(),
                mode: HosterRuleMode::Random,
                refs: vec![r],
            });
        }

        // 5. Plugin support.
        match support {
            PluginRuleSupport::Offline => {
                rule.enabled = false;
                return RuleValidity::Remove;
            }
            PluginRuleSupport::Unassigned => rule.enabled = false,
            PluginRuleSupport::Allowed => {}
        }
        if rule.groups.is_empty() {
            rule.enabled = false;
        }
        RuleValidity::Keep
    }

    /// Removes rules whose hoster ends with `domain` (case-insensitive); returns removed rules.
    pub fn remove_rules_by_domain(rules: &mut Vec<HosterRule>, domain: &str) -> Vec<HosterRule> {
        let needle = domain.trim().trim_start_matches('.').to_ascii_lowercase();
        let mut removed = Vec::new();
        rules.retain(|r| {
            if !needle.is_empty() && r.hoster.to_ascii_lowercase().ends_with(&needle) {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        removed
    }

    /// First enabled rule whose hoster equals `host` case-insensitively.
    pub fn find_enabled_rule<'a>(rules: &'a [HosterRule], host: &str) -> Option<&'a HosterRule> {
        rules
            .iter()
            .find(|r| r.enabled && r.hoster.eq_ignore_ascii_case(host))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupClass {
    Single,
    Multi,
    Free,
}

fn find_group_index(
    groups: &[AccountGroup],
    accounts: &[Account],
    host: &str,
    class: GroupClass,
) -> Option<usize> {
    groups.iter().enumerate().rev().find_map(|(i, g)| {
        let has_free = g.refs.iter().any(|r| r.is_free || r.account_id.is_none());
        match class {
            GroupClass::Free => has_free.then_some(i),
            GroupClass::Single | GroupClass::Multi => {
                if has_free || g.refs.is_empty() {
                    return None;
                }
                let all_single = g.refs.iter().all(|r| {
                    r.account_id
                        .and_then(|id| accounts.iter().find(|a| a.id == id))
                        .is_some_and(|a| a.hoster.eq_ignore_ascii_case(host))
                });
                if class == GroupClass::Single {
                    all_single.then_some(i)
                } else {
                    (!all_single).then_some(i)
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{AccountInfo, MultiHostHost, MultiHostHostStatus};
    use rd_core::RuleId;

    fn account(id: u64, hoster: &str) -> Account {
        Account::new(AccountId(id), hoster, "user", "pass", 0)
    }

    fn rule(hoster: &str, groups: Vec<AccountGroup>) -> HosterRule {
        HosterRule {
            id: RuleId(format!("rule:{hoster}")),
            hoster: hoster.to_string(),
            enabled: true,
            groups,
            modified: 0,
        }
    }

    fn group(name: &str, mode: HosterRuleMode, refs: Vec<AccountReference>) -> AccountGroup {
        AccountGroup {
            name: name.to_string(),
            mode,
            refs,
        }
    }

    fn aref(id: Option<u64>, enabled: bool) -> AccountReference {
        AccountReference {
            enabled,
            account_id: id.map(AccountId),
            is_free: id.is_none(),
        }
    }

    fn multihost_cache_for(acc: &Account) -> MultiHostCache {
        let mut cache = MultiHostCache::new();
        cache.update_account(acc);
        cache
    }

    #[test]
    fn validation_prunes_dead_and_duplicate_refs_and_disables_new_free_group() {
        let a = account(1, "host.test");
        let accounts = vec![a];
        let cache = MultiHostCache::new();
        let mut r = rule(
            "Host.Test",
            vec![
                group(
                    "manual",
                    HosterRuleMode::Order,
                    vec![
                        aref(Some(2), true),
                        aref(Some(1), true),
                        aref(Some(1), true),
                    ],
                ),
                group("empty", HosterRuleMode::Random, vec![]),
                group("dead", HosterRuleMode::Order, vec![aref(Some(999), true)]),
            ],
        );
        assert_eq!(
            HosterRuleController::validate_rule(
                &mut r,
                &accounts,
                &cache,
                PluginRuleSupport::Allowed
            ),
            RuleValidity::Keep
        );
        assert_eq!(r.hoster, "host.test");
        assert_eq!(r.groups.len(), 2);
        // manual group kept with one deduped ref; dead and empty groups removed.
        assert_eq!(r.groups[0].name, "manual");
        assert_eq!(r.groups[0].refs.len(), 1);
        assert_eq!(r.groups[0].refs[0].account_id, Some(AccountId(1)));
        // auto-created free group is disabled because the hoster has accounts.
        let free = r
            .groups
            .iter()
            .find(|g| g.name == DEFAULT_FREE_GROUP_NAME)
            .unwrap();
        assert_eq!(free.refs.len(), 1);
        assert!(free.refs[0].is_free);
        assert!(!free.refs[0].enabled);
    }

    #[test]
    fn validation_injects_missing_accounts_and_multihost_group() {
        let a = account(1, "host.test");
        let mut multi = account(2, "multi.test");
        let mut info = AccountInfo::default();
        info.multihost = vec![MultiHostHost::new(
            "m",
            vec!["host.test".into()],
            MultiHostHostStatus::Working,
        )];
        multi.info = Some(info);
        let accounts = vec![a, multi];
        let cache = multihost_cache_for(&accounts[1]);

        let mut r = rule(
            "host.test",
            vec![group(
                "only-free",
                HosterRuleMode::Random,
                vec![aref(None, true)],
            )],
        );
        assert_eq!(
            HosterRuleController::validate_rule(
                &mut r,
                &accounts,
                &cache,
                PluginRuleSupport::Allowed
            ),
            RuleValidity::Keep
        );
        // single-host group inserted at 0, multihost group before free group.
        let names: Vec<&str> = r.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                DEFAULT_SINGLE_GROUP_NAME,
                DEFAULT_MULTI_GROUP_NAME,
                "only-free"
            ]
        );
        assert_eq!(r.groups[0].refs[0].account_id, Some(AccountId(1)));
        assert_eq!(r.groups[1].refs[0].account_id, Some(AccountId(2)));
        // existing free ref keeps its user-set enabled flag.
        assert!(r.groups[2].refs[0].enabled);
        // original free group was not considered single/multi.
        assert_eq!(
            find_group_index(&r.groups, &accounts, "host.test", GroupClass::Single),
            Some(0)
        );
        assert_eq!(
            find_group_index(&r.groups, &accounts, "host.test", GroupClass::Multi),
            Some(1)
        );
        assert_eq!(
            find_group_index(&r.groups, &accounts, "host.test", GroupClass::Free),
            Some(2)
        );
    }

    #[test]
    fn plugin_support_disables_or_removes_rules() {
        let accounts = Vec::new();
        let cache = MultiHostCache::new();
        let mut r = rule("off.test", vec![]);
        assert_eq!(
            HosterRuleController::validate_rule(
                &mut r,
                &accounts,
                &cache,
                PluginRuleSupport::Offline
            ),
            RuleValidity::Remove
        );
        assert!(!r.enabled);

        let mut r = rule("unassigned.test", vec![]);
        assert_eq!(
            HosterRuleController::validate_rule(
                &mut r,
                &accounts,
                &cache,
                PluginRuleSupport::Unassigned
            ),
            RuleValidity::Keep
        );
        assert!(!r.enabled);
        // free group still added so enabled rules always have at least one group.
        assert_eq!(r.groups.len(), 1);
        assert!(r.groups[0].refs[0].enabled);
    }

    #[test]
    fn disabled_rule_stays_disabled_and_rule_with_only_remote_accounts() {
        let target = account(5, "target.test");
        let mut multi = account(6, "multi.test");
        let mut info = AccountInfo::default();
        info.multihost = vec![MultiHostHost::new(
            "m",
            vec!["target.test".into()],
            MultiHostHostStatus::Working,
        )];
        multi.info = Some(info);
        let accounts = vec![target, multi];
        let cache = multihost_cache_for(&accounts[1]);

        let mut r = rule(
            "target.test",
            vec![group(
                "disabled",
                HosterRuleMode::Disabled,
                vec![aref(Some(5), true)],
            )],
        );
        r.enabled = false;
        assert_eq!(
            HosterRuleController::validate_rule(
                &mut r,
                &accounts,
                &cache,
                PluginRuleSupport::Allowed
            ),
            RuleValidity::Keep
        );
        assert!(!r.enabled);
        // multihost account injected; free group disabled because target has a single-host account.
        let free = r
            .groups
            .iter()
            .find(|g| g.name == DEFAULT_FREE_GROUP_NAME)
            .unwrap();
        assert!(!free.refs[0].enabled);
        assert!(r.groups.iter().any(|g| g.name == DEFAULT_MULTI_GROUP_NAME
            && g.refs.iter().any(|x| x.account_id == Some(AccountId(6)))));
    }

    #[test]
    fn load_and_remove_by_domain() {
        let accounts = Vec::new();
        let cache = MultiHostCache::new();
        let rules = vec![
            rule("a.example.com", vec![]),
            rule("b.example.com", vec![]),
            rule("other.test", vec![]),
        ];
        let kept = HosterRuleController::load(rules, &accounts, &cache, |host| {
            if host == "b.example.com" {
                PluginRuleSupport::Offline
            } else {
                PluginRuleSupport::Allowed
            }
        });
        assert_eq!(
            kept.iter().map(|r| r.hoster.as_str()).collect::<Vec<_>>(),
            vec!["a.example.com", "other.test"]
        );

        let mut rules = kept;
        let removed = HosterRuleController::remove_rules_by_domain(&mut rules, "example.com");
        assert_eq!(removed.len(), 1);
        assert_eq!(rules.len(), 1);
        assert!(HosterRuleController::find_enabled_rule(&rules, "OTHER.TEST").is_some());
    }
}
