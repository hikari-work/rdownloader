//! Transient multihost host cache (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §6).

use std::collections::HashMap;

use rd_core::AccountId;

use crate::account::Account;
use crate::info::MultiHostHostStatus;

/// Host-level support status stored in the transient cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MultiHostStatus {
    Working,
    WorkingUnstable,
    Unknown,
    TempUnavailable,
    Offline,
}

impl MultiHostStatus {
    /// Only working statuses are exposed as supported accounts for a host.
    pub fn is_working(self) -> bool {
        matches!(self, Self::Working | Self::WorkingUnstable)
    }

    /// Ascii status name for events/snapshots.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "WORKING",
            Self::WorkingUnstable => "WORKING_UNSTABLE",
            Self::Unknown => "UNKNOWN",
            Self::TempUnavailable => "TEMP_UNAVAILABLE",
            Self::Offline => "OFFLINE",
        }
    }
}

impl From<MultiHostHostStatus> for MultiHostStatus {
    fn from(status: MultiHostHostStatus) -> Self {
        match status {
            MultiHostHostStatus::Working => Self::Working,
            MultiHostHostStatus::WorkingUnstable => Self::WorkingUnstable,
            MultiHostHostStatus::Unknown => Self::Unknown,
            MultiHostHostStatus::DeactivatedJdownloader
            | MultiHostHostStatus::DeactivatedJdownloaderUnsupported
            | MultiHostHostStatus::DeactivatedJdownloaderNotAllowedByOriginalPlugin
            | MultiHostHostStatus::DeactivatedMultihost
            | MultiHostHostStatus::DeactivatedMultihostNotForThisAccountType => Self::Offline,
        }
    }
}

/// One host supported by a multihost account with its transient status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSupport {
    pub host: String,
    pub status: MultiHostStatus,
}

/// Offline claim helper: when the original host is known online, an `Offline` claim from a
/// multihost entry is not trusted and is downgraded to `Unknown`.
pub fn convert_multihost_offline(
    status: MultiHostStatus,
    original_online: bool,
) -> MultiHostStatus {
    if original_online && status == MultiHostStatus::Offline {
        MultiHostStatus::Unknown
    } else {
        status
    }
}

/// Transient map `account_id -> supported hosts with status`.
#[derive(Debug, Clone, Default)]
pub struct MultiHostCache {
    accounts: HashMap<AccountId, Vec<HostSupport>>,
}

impl MultiHostCache {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes all entries for the account and rebuilds them from `account.info`.
    pub fn update_account(&mut self, account: &Account) {
        self.accounts.remove(&account.id);
        let Some(info) = &account.info else {
            return;
        };
        let mut entries: Vec<HostSupport> = Vec::new();
        for mh in &info.multihost {
            let status = MultiHostStatus::from(mh.status);
            for domain in mh.host_domains() {
                if !mh.is_enabled_for_domain(&account.properties, &domain) {
                    continue;
                }
                push_unique(
                    &mut entries,
                    HostSupport {
                        host: domain,
                        status,
                    },
                );
            }
        }
        if !entries.is_empty() {
            self.accounts.insert(account.id, entries);
        }
    }

    /// Removes the account from the cache.
    pub fn remove_account(&mut self, id: AccountId) {
        self.accounts.remove(&id);
    }

    /// Removes an account entry built from `MultiHostHost` list without an account record.
    pub fn account_hosts(&self, id: AccountId) -> &[HostSupport] {
        self.accounts.get(&id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Replaces one host status for an account (transient offline/temp-unavailable updates).
    pub fn set_status(&mut self, id: AccountId, host: &str, status: MultiHostStatus) {
        let host = host.to_ascii_lowercase();
        let list = self.accounts.entry(id).or_default();
        if let Some(existing) = list.iter_mut().find(|e| e.host == host) {
            existing.status = status;
        } else {
            list.push(HostSupport { host, status });
        }
        list.sort_by(|a, b| a.host.cmp(&b.host));
    }

    /// Accounts that currently report `host` as working (`Working`/`WorkingUnstable`).
    pub fn accounts_for_host(&self, host: &str) -> Vec<AccountId> {
        let host = host.trim().to_ascii_lowercase();
        let mut ids: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(_, hosts)| {
                hosts
                    .iter()
                    .any(|h| h.host == host && h.status.is_working())
            })
            .map(|(id, _)| *id)
            .collect();
        ids.sort_by_key(|id| id.0);
        ids
    }

    /// Working hosts exposed for the account snapshot (sorted, deduped).
    pub fn exposed_supported_hosts(&self, id: AccountId) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .account_hosts(id)
            .iter()
            .filter(|h| h.status.is_working())
            .map(|h| h.host.clone())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    /// True when the account supports `host` with a working status.
    pub fn account_supports_host(&self, id: AccountId, host: &str) -> bool {
        let host = host.trim().to_ascii_lowercase();
        self.account_hosts(id)
            .iter()
            .any(|h| h.host == host && h.status.is_working())
    }
}

fn push_unique(entries: &mut Vec<HostSupport>, entry: HostSupport) {
    if let Some(existing) = entries.iter_mut().find(|e| e.host == entry.host) {
        if entry.status.is_working() && !existing.status.is_working() {
            existing.status = entry.status;
        }
    } else {
        entries.push(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::MultiHostHostStatus::{
        DeactivatedJdownloaderUnsupported, DeactivatedMultihost, Working, WorkingUnstable,
    };
    use crate::info::{AccountInfo, MultiHostHost};

    fn multihost_account(id: u64) -> Account {
        let mut a = Account::new(AccountId(id), "multi.test", "u", "p", 0);
        let mut info = AccountInfo::default();
        info.multihost = vec![
            MultiHostHost::new("hoster-a", vec!["a.test".into()], Working),
            MultiHostHost::new("hoster-b", vec!["b.test".into()], WorkingUnstable),
            MultiHostHost::new("hoster-c", vec!["c.test".into()], DeactivatedMultihost),
            MultiHostHost::new(
                "hoster-d",
                vec!["d.test".into()],
                DeactivatedJdownloaderUnsupported,
            ),
            MultiHostHost::new("hoster-e", vec!["e.test".into(), "E2.test".into()], Working),
        ];
        a.info = Some(info);
        a
    }

    #[test]
    fn cache_exposes_only_working_hosts() {
        let mut cache = MultiHostCache::new();
        let a = multihost_account(7);
        cache.update_account(&a);
        assert_eq!(cache.accounts_for_host("A.TEST"), vec![AccountId(7)]);
        assert_eq!(cache.accounts_for_host("b.test"), vec![AccountId(7)]);
        assert!(cache.accounts_for_host("c.test").is_empty());
        assert!(cache.accounts_for_host("d.test").is_empty());
        assert_eq!(cache.accounts_for_host("e2.test"), vec![AccountId(7)]);
        assert_eq!(
            cache.exposed_supported_hosts(AccountId(7)),
            vec!["a.test", "b.test", "e.test", "e2.test"]
        );
        assert!(cache.account_supports_host(AccountId(7), "a.test"));
        assert!(!cache.account_supports_host(AccountId(7), "c.test"));
    }

    #[test]
    fn account_property_can_disable_multihost_domain() {
        let mut a = multihost_account(3);
        a.properties
            .insert("multihost_a.test_enabled".into(), serde_json::json!(false));
        let mut cache = MultiHostCache::new();
        cache.update_account(&a);
        assert!(cache.accounts_for_host("a.test").is_empty());
        assert_eq!(cache.accounts_for_host("b.test"), vec![AccountId(3)]);
    }

    #[test]
    fn transient_status_updates_and_remove() {
        let mut cache = MultiHostCache::new();
        cache.update_account(&multihost_account(1));
        cache.set_status(AccountId(1), "a.test", MultiHostStatus::TempUnavailable);
        assert!(cache.accounts_for_host("a.test").is_empty());
        assert_eq!(cache.accounts_for_host("b.test"), vec![AccountId(1)]);
        cache.set_status(AccountId(1), "a.test", MultiHostStatus::Working);
        assert_eq!(cache.accounts_for_host("a.test"), vec![AccountId(1)]);
        cache.remove_account(AccountId(1));
        assert!(cache.accounts_for_host("b.test").is_empty());
    }

    #[test]
    fn offline_claim_reversed_when_original_online() {
        assert_eq!(
            convert_multihost_offline(MultiHostStatus::Offline, true),
            MultiHostStatus::Unknown
        );
        assert_eq!(
            convert_multihost_offline(MultiHostStatus::Offline, false),
            MultiHostStatus::Offline
        );
        assert_eq!(
            convert_multihost_offline(MultiHostStatus::TempUnavailable, true),
            MultiHostStatus::TempUnavailable
        );
        assert_eq!(
            convert_multihost_offline(MultiHostStatus::Working, true),
            MultiHostStatus::Working
        );
    }
}
