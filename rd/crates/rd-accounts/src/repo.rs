//! Persistence boundary for accounts and hoster rules. The host wires the `rd-store`
//! adapter; this crate ships an in-memory implementation for tests and headless use.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rd_core::{AccountId, HosterRule};

use crate::account::Account;

/// Repository failure.
#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error("storage error: {0}")]
    Storage(String),
}

/// Account and hoster-rule persistence adapter.
pub trait AccountRepository: Send + Sync {
    /// All persisted accounts ordered by id.
    fn list_all(&self) -> Result<Vec<Account>, RepoError>;
    /// One account by id.
    fn get(&self, id: AccountId) -> Result<Option<Account>, RepoError>;
    /// Inserts or replaces an account.
    fn upsert(&self, account: &Account) -> Result<(), RepoError>;
    /// Deletes an account.
    fn delete(&self, id: AccountId) -> Result<(), RepoError>;
    /// All persisted hoster rules in order.
    fn load_rules(&self) -> Result<Vec<HosterRule>, RepoError> {
        Ok(Vec::new())
    }
    /// Inserts or replaces one hoster rule (keyed by hoster).
    fn save_rule(&self, rule: &HosterRule) -> Result<(), RepoError> {
        let _ = rule;
        Ok(())
    }
    /// Deletes the rule for `hoster`.
    fn delete_rule(&self, hoster: &str) -> Result<(), RepoError> {
        let _ = hoster;
        Ok(())
    }
}

#[derive(Default)]
struct MemoryState {
    accounts: BTreeMap<AccountId, Account>,
    rules: Vec<HosterRule>,
}

/// In-memory repository shared by clones (tests, fallback when no store is attached).
#[derive(Clone, Default)]
pub struct InMemoryAccountRepository {
    state: Arc<Mutex<MemoryState>>,
}

impl InMemoryAccountRepository {
    /// Empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl AccountRepository for InMemoryAccountRepository {
    fn list_all(&self) -> Result<Vec<Account>, RepoError> {
        Ok(lock(&self.state).accounts.values().cloned().collect())
    }

    fn get(&self, id: AccountId) -> Result<Option<Account>, RepoError> {
        Ok(lock(&self.state).accounts.get(&id).cloned())
    }

    fn upsert(&self, account: &Account) -> Result<(), RepoError> {
        lock(&self.state)
            .accounts
            .insert(account.id, account.clone());
        Ok(())
    }

    fn delete(&self, id: AccountId) -> Result<(), RepoError> {
        lock(&self.state).accounts.remove(&id);
        Ok(())
    }

    fn load_rules(&self) -> Result<Vec<HosterRule>, RepoError> {
        Ok(lock(&self.state).rules.clone())
    }

    fn save_rule(&self, rule: &HosterRule) -> Result<(), RepoError> {
        let mut state = lock(&self.state);
        if let Some(existing) = state
            .rules
            .iter_mut()
            .find(|r| r.hoster.eq_ignore_ascii_case(&rule.hoster))
        {
            *existing = rule.clone();
        } else {
            state.rules.push(rule.clone());
        }
        Ok(())
    }

    fn delete_rule(&self, hoster: &str) -> Result<(), RepoError> {
        let mut state = lock(&self.state);
        state
            .rules
            .retain(|r| !r.hoster.eq_ignore_ascii_case(hoster));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{AccountGroup, HosterRuleMode, RuleId};

    #[test]
    fn accounts_roundtrip_and_delete() {
        let repo = InMemoryAccountRepository::new();
        let a = Account::new(AccountId(2), "b.test", "u", "p", 0);
        let b = Account::new(AccountId(1), "a.test", "u", "p", 0);
        repo.upsert(&a).unwrap();
        repo.upsert(&b).unwrap();
        let all = repo.list_all().unwrap();
        assert_eq!(
            all.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![AccountId(1), AccountId(2)]
        );
        assert_eq!(repo.get(AccountId(2)).unwrap().unwrap().hoster, "b.test");
        repo.delete(AccountId(2)).unwrap();
        assert!(repo.get(AccountId(2)).unwrap().is_none());
    }

    #[test]
    fn rules_replace_by_hoster_and_keep_order() {
        let repo = InMemoryAccountRepository::new();
        let rule = |host: &str, enabled: bool| HosterRule {
            id: RuleId(format!("rule:{host}")),
            hoster: host.to_string(),
            enabled,
            groups: vec![AccountGroup {
                name: "g".into(),
                mode: HosterRuleMode::Order,
                refs: vec![],
            }],
            modified: 0,
        };
        repo.save_rule(&rule("a.test", true)).unwrap();
        repo.save_rule(&rule("b.test", true)).unwrap();
        repo.save_rule(&rule("a.test", false)).unwrap();
        let rules = repo.load_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].hoster, "a.test");
        assert!(!rules[0].enabled);
        repo.delete_rule("a.test").unwrap();
        assert_eq!(repo.load_rules().unwrap().len(), 1);
    }
}
