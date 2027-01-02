//! Single-owner `AccountManager` actor: command mailbox, watch snapshot, per-host check
//! queue, multihost cache and hoster/domain rule state.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use rd_core::{
    topics, AccountError, AccountId, AccountInfoPatch, AccountProvider, AccountType, Clock,
    CoreEvent, DomainRule, EventBus, HosterRule, IdGen, PluginId, SharedClock,
};
use rd_security::SecretString;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::account::{Account, DEFAULT_TEMP_DISABLE_MS};
use crate::cache::{AccountCache, CacheRequest};
use crate::checker::{
    auto_refresh_due, should_enqueue, AccountCheckerPlugin, CheckOutcome, CheckState,
};
use crate::cookies::latest_cookies_timestamp;
use crate::domain_rule::DomainRuleController;
use crate::hoster_rule::{HosterRuleController, PluginRuleSupport, RuleValidity};
use crate::multihost::MultiHostCache;
use crate::repo::{AccountRepository, RepoError};

/// Event topics for `accounts.*` (`docs/rust-gpui/10-accounts-and-hoster-rules.md` §10).
pub mod events {
    pub const ACCOUNTS_ADDED: &str = "accounts.added";
    pub const ACCOUNTS_REMOVED: &str = "accounts.removed";
    pub const ACCOUNTS_PROPERTY_CHANGED: &str = "accounts.property_changed";
    pub const ACCOUNTS_CHECKED: &str = "accounts.checked";
    pub const ACCOUNTS_CHECK_STARTED: &str = "accounts.check_started";
    pub const ACCOUNTS_CHECK_STOPPED: &str = "accounts.check_stopped";
    pub const ACCOUNTS_CHECK_STATE: &str = "accounts.check_state";
    pub const ACCOUNTS_HOSTER_RULE_ADDED: &str = "accounts.hoster_rule.added";
    pub const ACCOUNTS_HOSTER_RULE_DATA_UPDATE: &str = "accounts.hoster_rule.data_update";
    pub const ACCOUNTS_HOSTER_RULE_REMOVED: &str = "accounts.hoster_rule.removed";
    pub const ACCOUNTS_HOSTER_RULE_STRUCTURE_UPDATE: &str = "accounts.hoster_rule.structure_update";
    pub const ACCOUNTS_DOMAIN_RULES_UPDATED: &str = "accounts.domain_rules_updated";
}

/// Manager/handle failure.
#[derive(Debug, thiserror::Error)]
pub enum AccountsError {
    #[error("accounts service is shutting down")]
    Shutdown,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<RepoError> for AccountsError {
    fn from(e: RepoError) -> Self {
        Self::Storage(e.to_string())
    }
}

/// Secret-free multihost summary entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MultiHostSummary {
    pub host: String,
    pub status: String,
}

/// Secret-free account view for UI/API/events.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AccountSnapshot {
    pub id: AccountId,
    pub hoster: String,
    pub user: String,
    pub account_type: AccountType,
    pub error: AccountError,
    pub error_string: Option<String>,
    pub enabled: bool,
    pub active: bool,
    pub traffic_unlimited: bool,
    pub traffic_left: Option<i64>,
    pub traffic_max: Option<i64>,
    pub traffic_reset_time: Option<i64>,
    pub valid_until: Option<i64>,
    pub status: Option<String>,
    pub multihost: Vec<MultiHostSummary>,
    pub supported_hosts: Vec<String>,
    pub cookie_timestamp: i64,
    pub checking: bool,
    pub tmp_disabled_until: Option<i64>,
    pub last_update: i64,
    pub max_downloads: i32,
    pub concurrent_use_possible: bool,
    pub plugin_id: Option<PluginId>,
}

/// Observable read-only manager state.
#[derive(Debug, Clone)]
pub struct AccountsSnapshot {
    pub accounts: Vec<AccountSnapshot>,
    pub rules: Vec<HosterRule>,
    pub domain_rules: Arc<DomainRuleController>,
    pub use_available_accounts: bool,
    pub checker_running: bool,
    pub jobs_requested: u64,
    pub jobs_done: u64,
}

impl Default for AccountsSnapshot {
    fn default() -> Self {
        Self {
            accounts: Vec::new(),
            rules: Vec::new(),
            domain_rules: Arc::new(DomainRuleController::default()),
            use_available_accounts: true,
            checker_running: false,
            jobs_requested: 0,
            jobs_done: 0,
        }
    }
}

/// Public commands accepted by the account manager.
pub enum AccountCommand {
    Upsert(Box<Account>),
    Remove(Vec<AccountId>),
    SetEnabled {
        ids: Vec<AccountId>,
        enabled: bool,
    },
    SetCredentials {
        id: AccountId,
        user: Option<String>,
        pass: Option<SecretString>,
    },
    Refresh {
        ids: Vec<AccountId>,
        force: bool,
    },
    ReplaceRules(Vec<HosterRule>),
    UpdateDomainRules(Vec<DomainRule>),
    SetUseAvailableAccounts(bool),
    AutoRefreshSweep,
    ReportState {
        id: AccountId,
        error: AccountError,
        patch: Option<AccountInfoPatch>,
    },
    Shutdown,
}

enum Mailbox {
    Command {
        cmd: AccountCommand,
        ack: Option<oneshot::Sender<()>>,
    },
    QueryCache {
        host: String,
        plugin: PluginId,
        reply: oneshot::Sender<rd_core::AccountCacheSnapshot>,
    },
    WaitIdle {
        reply: oneshot::Sender<()>,
    },
    CheckFinished {
        host: String,
        account_id: AccountId,
        aborted: bool,
        outcome: Option<CheckOutcome>,
    },
}

/// Dependencies for spawning the account manager.
pub struct ManagerDeps {
    pub clock: SharedClock,
    pub events: Arc<EventBus>,
    pub repo: Arc<dyn AccountRepository>,
    pub checker: Option<Arc<dyn AccountCheckerPlugin>>,
    pub ids: Arc<dyn IdGen>,
}

impl ManagerDeps {
    /// Minimum dependencies; default sequential id generator and no checker plugin.
    pub fn new(
        clock: SharedClock,
        events: Arc<EventBus>,
        repo: Arc<dyn AccountRepository>,
    ) -> Self {
        Self {
            clock,
            events,
            repo,
            checker: None,
            ids: Arc::new(rd_core::SeqIdGen::seeded(1)),
        }
    }

    pub fn with_checker(mut self, checker: Arc<dyn AccountCheckerPlugin>) -> Self {
        self.checker = Some(checker);
        self
    }

    pub fn with_ids(mut self, ids: Arc<dyn IdGen>) -> Self {
        self.ids = ids;
        self
    }
}

#[derive(Debug, Clone)]
struct CheckJob {
    account_id: AccountId,
}

struct RunningJob {
    account_id: AccountId,
    old_tmp_timeout: i64,
    cancel: CancellationToken,
}

/// Owner-task handle for account state. Cheap to clone; mutates only via commands.
#[derive(Clone)]
pub struct AccountHandle {
    tx: mpsc::Sender<Mailbox>,
    snapshot: watch::Receiver<AccountsSnapshot>,
    clock: SharedClock,
    ids: Arc<dyn IdGen>,
}

impl AccountHandle {
    /// Sends a command and waits until the manager applied it.
    pub async fn execute(&self, cmd: AccountCommand) -> Result<(), AccountsError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(Mailbox::Command {
                cmd,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| AccountsError::Shutdown)?;
        ack_rx.await.map_err(|_| AccountsError::Shutdown)
    }

    /// Sends a command without waiting for acknowledgement.
    pub fn try_send(&self, cmd: AccountCommand) -> Result<(), AccountsError> {
        self.tx
            .try_send(Mailbox::Command { cmd, ack: None })
            .map_err(|_| AccountsError::Shutdown)
    }

    /// Current snapshot (cloned from the watch channel).
    pub fn snapshot(&self) -> AccountsSnapshot {
        self.snapshot.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<AccountsSnapshot> {
        self.snapshot.clone()
    }

    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    pub async fn upsert_account(&self, account: Account) -> Result<(), AccountsError> {
        self.execute(AccountCommand::Upsert(Box::new(account)))
            .await
    }

    /// Creates an account with a generated id and trimmed fields.
    pub async fn add_account(
        &self,
        hoster: &str,
        user: &str,
        pass: &str,
    ) -> Result<AccountId, AccountsError> {
        let id = self.ids.next_account();
        let account = Account::new(id, hoster, user, pass, self.clock.now_ms());
        self.upsert_account(account).await?;
        Ok(id)
    }

    pub async fn remove_account(&self, id: AccountId) -> Result<(), AccountsError> {
        self.execute(AccountCommand::Remove(vec![id])).await
    }

    /// Removes accounts and aborts their checks.
    pub async fn remove_accounts(&self, ids: Vec<AccountId>) -> Result<(), AccountsError> {
        self.execute(AccountCommand::Remove(ids)).await
    }

    /// Enables or disables accounts; disabling aborts checks, enabling invalid accounts rechecks.
    pub async fn set_enabled(
        &self,
        ids: Vec<AccountId>,
        enabled: bool,
    ) -> Result<(), AccountsError> {
        self.execute(AccountCommand::SetEnabled { ids, enabled })
            .await
    }

    /// Updates credentials; resets account info and triggers a forced recheck when enabled.
    pub async fn set_credentials(
        &self,
        id: AccountId,
        user: Option<String>,
        pass: Option<SecretString>,
    ) -> Result<(), AccountsError> {
        self.execute(AccountCommand::SetCredentials { id, user, pass })
            .await
    }

    /// Queues checks; `force` bypasses refresh-timeout and invalid/expired guards.
    pub async fn refresh(&self, ids: Vec<AccountId>, force: bool) -> Result<(), AccountsError> {
        self.execute(AccountCommand::Refresh { ids, force }).await
    }

    /// Runs the auto-refresh sweep (enabled, valid, timeout-reached accounts).
    pub async fn auto_refresh_sweep(&self) -> Result<(), AccountsError> {
        self.execute(AccountCommand::AutoRefreshSweep).await
    }

    /// Replaces hoster rules (validated and persisted).
    pub async fn replace_rules(&self, rules: Vec<HosterRule>) -> Result<(), AccountsError> {
        self.execute(AccountCommand::ReplaceRules(rules)).await
    }

    /// Replaces domain rules (recompiled).
    pub async fn update_domain_rules(&self, rules: Vec<DomainRule>) -> Result<(), AccountsError> {
        self.execute(AccountCommand::UpdateDomainRules(rules)).await
    }

    /// Toggles the `USE_AVAILABLE_ACCOUNTS` selection switch.
    pub async fn set_use_available_accounts(&self, enabled: bool) -> Result<(), AccountsError> {
        self.execute(AccountCommand::SetUseAvailableAccounts(enabled))
            .await
    }

    /// Blocks until no queued/running checks remain.
    pub async fn wait_idle(&self) -> Result<(), AccountsError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Mailbox::WaitIdle { reply: reply_tx })
            .await
            .map_err(|_| AccountsError::Shutdown)?;
        reply_rx.await.map_err(|_| AccountsError::Shutdown)
    }

    /// True while any check job is queued or running.
    pub fn is_checking(&self) -> bool {
        let s = self.snapshot.borrow();
        s.jobs_requested != s.jobs_done
    }

    pub async fn shutdown(&self) -> Result<(), AccountsError> {
        self.execute(AccountCommand::Shutdown).await
    }
}

#[async_trait]
impl AccountProvider for AccountHandle {
    async fn account_cache(&self, host: &str, plugin: &PluginId) -> rd_core::AccountCacheSnapshot {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(Mailbox::QueryCache {
                host: host.to_string(),
                plugin: plugin.clone(),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return rd_core::AccountCacheSnapshot {
                host: host.to_string(),
                ..Default::default()
            };
        }
        reply_rx
            .await
            .unwrap_or_else(|_| rd_core::AccountCacheSnapshot {
                host: host.to_string(),
                ..Default::default()
            })
    }

    async fn report_account_state(
        &self,
        id: AccountId,
        err: AccountError,
        info: Option<AccountInfoPatch>,
    ) {
        let _ = self
            .tx
            .send(Mailbox::Command {
                cmd: AccountCommand::ReportState {
                    id,
                    error: err,
                    patch: info,
                },
                ack: None,
            })
            .await;
    }
}

/// Account manager owner actor.
pub struct AccountManager;

impl AccountManager {
    /// Loads persisted accounts/rules and spawns the owner task; returns its handle.
    pub fn spawn(deps: ManagerDeps) -> AccountHandle {
        let now = deps.clock.now_ms();
        let mut accounts: BTreeMap<AccountId, Account> = BTreeMap::new();
        if let Ok(list) = deps.repo.list_all() {
            for a in list {
                accounts.insert(a.id, a);
            }
        }
        let mut multihost = MultiHostCache::new();
        for a in accounts.values() {
            multihost.update_account(a);
        }
        let account_list: Vec<Account> = accounts.values().cloned().collect();
        let raw_rules = match deps.repo.load_rules() {
            Ok(rules) => rules,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load hoster rules");
                Vec::new()
            }
        };
        let checker = deps.checker.clone();
        let support = |host: &str| -> PluginRuleSupport {
            match &checker {
                None => PluginRuleSupport::Allowed,
                Some(c) => {
                    if c.is_offline_plugin(host) {
                        PluginRuleSupport::Offline
                    } else if !c.plugin_exists(host) {
                        PluginRuleSupport::Unassigned
                    } else {
                        PluginRuleSupport::Allowed
                    }
                }
            }
        };
        let rules = HosterRuleController::load(raw_rules, &account_list, &multihost, support);
        let domain_rules = Arc::new(DomainRuleController::default());
        let initial = build_snapshot(
            &accounts,
            &rules,
            &domain_rules,
            true,
            &multihost,
            now,
            0,
            0,
            false,
        );
        let (snapshot_tx, snapshot_rx) = watch::channel(initial);
        let (tx, rx) = mpsc::channel(512);
        let manager = AccountManagerState {
            accounts,
            rules,
            multihost,
            domain_rules,
            use_available_accounts: true,
            repo: deps.repo,
            checker: deps.checker,
            clock: deps.clock.clone(),
            events: deps.events,
            queued: HashMap::new(),
            running: HashMap::new(),
            jobs_requested: 0,
            jobs_done: 0,
            idle_waiters: Vec::new(),
            snapshot_tx,
            self_tx: tx.clone(),
        };
        tokio::spawn(async move {
            manager.run(rx).await;
        });
        AccountHandle {
            tx,
            snapshot: snapshot_rx,
            clock: deps.clock,
            ids: deps.ids,
        }
    }
}

struct AccountManagerState {
    accounts: BTreeMap<AccountId, Account>,
    rules: Vec<HosterRule>,
    multihost: MultiHostCache,
    domain_rules: Arc<DomainRuleController>,
    use_available_accounts: bool,
    repo: Arc<dyn AccountRepository>,
    checker: Option<Arc<dyn AccountCheckerPlugin>>,
    clock: SharedClock,
    events: Arc<EventBus>,
    queued: HashMap<String, VecDeque<CheckJob>>,
    running: HashMap<String, RunningJob>,
    jobs_requested: u64,
    jobs_done: u64,
    idle_waiters: Vec<oneshot::Sender<()>>,
    snapshot_tx: watch::Sender<AccountsSnapshot>,
    self_tx: mpsc::Sender<Mailbox>,
}

impl AccountManagerState {
    async fn run(mut self, mut rx: mpsc::Receiver<Mailbox>) {
        while let Some(msg) = rx.recv().await {
            match msg {
                Mailbox::Command { cmd, ack } => {
                    let shutdown = self.handle_command(cmd).await;
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                    if shutdown {
                        break;
                    }
                }
                Mailbox::QueryCache {
                    host,
                    plugin,
                    reply,
                } => {
                    let snap = self.build_core_cache(&host, &plugin);
                    let _ = reply.send(snap);
                }
                Mailbox::WaitIdle { reply } => {
                    if self.is_idle() {
                        let _ = reply.send(());
                    } else {
                        self.idle_waiters.push(reply);
                    }
                }
                Mailbox::CheckFinished {
                    host,
                    account_id,
                    aborted,
                    outcome,
                } => {
                    self.on_check_finished(&host, account_id, aborted, outcome);
                }
            }
        }
        for running in self.running.values() {
            running.cancel.cancel();
        }
    }

    fn is_idle(&self) -> bool {
        self.jobs_done >= self.jobs_requested
    }

    fn publish(&self, topic: &str, payload: Value) {
        self.events
            .publish(CoreEvent::new(topic, payload).with_ts(self.clock.now_ms()));
    }

    fn publish_snapshot(&self) {
        let _ = self.snapshot_tx.send_replace(self.build_snapshot());
    }

    fn build_snapshot(&self) -> AccountsSnapshot {
        build_snapshot(
            &self.accounts,
            &self.rules,
            &self.domain_rules,
            self.use_available_accounts,
            &self.multihost,
            self.clock.now_ms(),
            self.jobs_requested,
            self.jobs_done,
            !self.running.is_empty(),
        )
    }

    fn account_snapshot(&self, account: &Account, now_ms: i64) -> AccountSnapshot {
        let error = account.resolved_error(now_ms).unwrap_or(AccountError::None);
        let error_string = if error == AccountError::None {
            None
        } else {
            account.error_string.clone()
        };
        let info = account.info.as_ref();
        let multihost: Vec<MultiHostSummary> = if info.is_some() {
            self.multihost
                .account_hosts(account.id)
                .iter()
                .map(|h| MultiHostSummary {
                    host: h.host.clone(),
                    status: h.status.as_str().to_string(),
                })
                .collect()
        } else {
            Vec::new()
        };
        let supported_hosts = self.multihost.exposed_supported_hosts(account.id);
        AccountSnapshot {
            id: account.id,
            hoster: account.hoster.clone(),
            user: account.user.clone(),
            account_type: account.type_at(now_ms),
            error,
            error_string,
            enabled: account.enabled,
            active: account.active,
            traffic_unlimited: info.is_none_or(|i| i.is_unlimited_traffic()),
            traffic_left: info.and_then(|i| i.traffic_left),
            traffic_max: info.map(|i| i.get_traffic_max()),
            traffic_reset_time: info.map(|i| i.traffic_reset_time).filter(|t| *t >= 0),
            valid_until: info.map(|i| i.valid_until),
            status: info.and_then(|i| i.status.clone()),
            multihost,
            supported_hosts,
            cookie_timestamp: latest_cookies_timestamp(account),
            checking: account.checking,
            tmp_disabled_until: (account.error == Some(AccountError::TempDisabled)
                && account.tmp_disabled_timeout >= 0)
                .then_some(account.tmp_disabled_timeout),
            last_update: account.last_update,
            max_downloads: account.max_downloads,
            concurrent_use_possible: account.concurrent_use_possible,
            plugin_id: account.plugin_id.clone(),
        }
    }

    fn publish_account(&self, topic: &str, id: AccountId) {
        if let Some(account) = self.accounts.get(&id) {
            let snap = self.account_snapshot(account, self.clock.now_ms());
            if let Ok(value) = serde_json::to_value(&snap) {
                self.publish(topic, value);
            }
        }
    }

    fn property_changed(&self, id: AccountId, property: &str, value: Value) {
        self.publish(
            events::ACCOUNTS_PROPERTY_CHANGED,
            json!({ "id": id, "property": property, "value": value }),
        );
    }

    async fn handle_command(&mut self, cmd: AccountCommand) -> bool {
        match cmd {
            AccountCommand::Upsert(account) => {
                self.on_upsert(*account);
            }
            AccountCommand::Remove(ids) => {
                self.on_remove(&ids);
            }
            AccountCommand::SetEnabled { ids, enabled } => {
                self.on_set_enabled(&ids, enabled);
            }
            AccountCommand::SetCredentials { id, user, pass } => {
                self.on_set_credentials(id, user, pass);
            }
            AccountCommand::Refresh { ids, force } => {
                self.on_refresh(&ids, force);
            }
            AccountCommand::ReplaceRules(rules) => {
                self.on_replace_rules(rules);
            }
            AccountCommand::UpdateDomainRules(rules) => {
                self.domain_rules = Arc::new(DomainRuleController::compile(&rules));
                self.publish(events::ACCOUNTS_DOMAIN_RULES_UPDATED, Value::Null);
                self.publish_snapshot();
            }
            AccountCommand::SetUseAvailableAccounts(enabled) => {
                self.use_available_accounts = enabled;
                self.publish_snapshot();
            }
            AccountCommand::AutoRefreshSweep => {
                self.on_auto_refresh_sweep();
            }
            AccountCommand::ReportState { id, error, patch } => {
                self.on_report_state(id, error, patch);
            }
            AccountCommand::Shutdown => {
                for running in self.running.values() {
                    running.cancel.cancel();
                }
                return true;
            }
        }
        false
    }

    fn plugin_support(&self, host: &str) -> PluginRuleSupport {
        match &self.checker {
            None => PluginRuleSupport::Allowed,
            Some(c) => {
                if c.is_offline_plugin(host) {
                    PluginRuleSupport::Offline
                } else if !c.plugin_exists(host) {
                    PluginRuleSupport::Unassigned
                } else {
                    PluginRuleSupport::Allowed
                }
            }
        }
    }

    fn on_upsert(&mut self, mut account: Account) {
        let now = self.clock.now_ms();
        account.modified = now;
        let existed = self.accounts.insert(account.id, account.clone()).is_some();
        if let Err(e) = self.repo.upsert(&account) {
            tracing::warn!(error = %e, "failed to persist account");
        }
        self.multihost.update_account(&account);
        self.revalidate_rules();
        if !account.enabled {
            self.abort_account_checks(account.id);
        }
        self.publish_account(
            if existed {
                topics::ACCOUNTS_STATE
            } else {
                events::ACCOUNTS_ADDED
            },
            account.id,
        );
        self.publish_snapshot();
        self.notify_idle();
    }

    fn on_remove(&mut self, ids: &[AccountId]) {
        let mut any = false;
        for id in ids {
            if self.accounts.remove(id).is_some() {
                any = true;
                self.multihost.remove_account(*id);
                if let Err(e) = self.repo.delete(*id) {
                    tracing::warn!(error = %e, "failed to delete account");
                }
                self.abort_account_checks(*id);
                self.publish(events::ACCOUNTS_REMOVED, json!(id));
            }
        }
        if any {
            self.revalidate_rules();
            self.publish_snapshot();
        }
        self.notify_idle();
    }

    fn on_set_enabled(&mut self, ids: &[AccountId], enabled: bool) {
        let now = self.clock.now_ms();
        let mut force_ids = Vec::new();
        for id in ids {
            let Some(account) = self.accounts.get_mut(id) else {
                continue;
            };
            let force = account.set_enabled(enabled, now);
            if !enabled {
                self.abort_account_checks(*id);
            } else if force {
                force_ids.push(*id);
            }
            let snapshot = self.accounts.get(id).cloned();
            if let Some(acc) = snapshot {
                if let Err(e) = self.repo.upsert(&acc) {
                    tracing::warn!(error = %e, "failed to persist account");
                }
            }
            self.property_changed(*id, "Enabled", json!(enabled));
        }
        for id in force_ids {
            self.enqueue_check(id);
        }
        if !ids.is_empty() {
            self.revalidate_rules();
            self.publish_snapshot();
        }
    }

    fn on_set_credentials(
        &mut self,
        id: AccountId,
        user: Option<String>,
        pass: Option<SecretString>,
    ) {
        let now = self.clock.now_ms();
        let changed = match self.accounts.get_mut(&id) {
            Some(account) => account.set_credentials(user, pass, now),
            None => false,
        };
        if !changed {
            return;
        }
        if let Some(account) = self.accounts.get(&id).cloned() {
            if let Err(e) = self.repo.upsert(&account) {
                tracing::warn!(error = %e, "failed to persist account");
            }
            self.multihost.update_account(&account);
            self.property_changed(id, "Credentials", json!(true));
            if account.enabled {
                self.enqueue_check(id);
            }
        }
        self.revalidate_rules();
        self.publish_snapshot();
    }

    fn on_refresh(&mut self, ids: &[AccountId], force: bool) {
        let now = self.clock.now_ms();
        for id in ids {
            let Some(account) = self.accounts.get_mut(id) else {
                continue;
            };
            let was_temp_disabled = account.error == Some(AccountError::TempDisabled);
            let (resolved, cleared) = account.resolve_error(now);
            if cleared {
                let snap_account = account.clone();
                if let Err(e) = self.repo.upsert(&snap_account) {
                    tracing::warn!(error = %e, "failed to persist account");
                }
            }
            // An elapsed TempDisabled auto-rechecks even within the refresh timeout.
            let enqueue = if was_temp_disabled && resolved.is_none() {
                account.enabled
            } else {
                should_enqueue(account, force, now)
            };
            if cleared {
                self.property_changed(*id, "Error", Value::Null);
            }
            if enqueue {
                self.enqueue_check(*id);
            }
        }
        self.publish_snapshot();
        self.notify_idle();
    }

    fn on_auto_refresh_sweep(&mut self) {
        let now = self.clock.now_ms();
        let ids: Vec<AccountId> = self
            .accounts
            .values()
            .filter(|a| auto_refresh_due(a, now))
            .map(|a| a.id)
            .collect();
        for id in ids {
            if let Some(account) = self.accounts.get(&id) {
                if should_enqueue(account, false, now) {
                    self.enqueue_check(id);
                }
            }
        }
        self.publish_snapshot();
        self.notify_idle();
    }

    fn on_replace_rules(&mut self, rules: Vec<HosterRule>) {
        let old_hosters: Vec<String> = self.rules.iter().map(|r| r.hoster.clone()).collect();
        let accounts: Vec<Account> = self.accounts.values().cloned().collect();
        let mut kept = Vec::new();
        let mut new_hosters = Vec::new();
        for mut rule in rules {
            let support = self.plugin_support(&rule.hoster);
            if HosterRuleController::validate_rule(&mut rule, &accounts, &self.multihost, support)
                == RuleValidity::Keep
            {
                if let Err(e) = self.repo.save_rule(&rule) {
                    tracing::warn!(error = %e, "failed to persist hoster rule");
                }
                new_hosters.push(rule.hoster.clone());
                if !old_hosters
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&rule.hoster))
                {
                    self.publish(
                        events::ACCOUNTS_HOSTER_RULE_ADDED,
                        serde_json::to_value(&rule).unwrap_or(Value::Null),
                    );
                } else {
                    self.publish(
                        events::ACCOUNTS_HOSTER_RULE_DATA_UPDATE,
                        serde_json::to_value(&rule).unwrap_or(Value::Null),
                    );
                }
                kept.push(rule);
            }
        }
        for old in &old_hosters {
            if !new_hosters.iter().any(|h| h.eq_ignore_ascii_case(old)) {
                if let Err(e) = self.repo.delete_rule(old) {
                    tracing::warn!(error = %e, "failed to delete hoster rule");
                }
                self.publish(events::ACCOUNTS_HOSTER_RULE_REMOVED, json!(old));
            }
        }
        self.rules = kept;
        self.publish(events::ACCOUNTS_HOSTER_RULE_STRUCTURE_UPDATE, Value::Null);
        self.publish_snapshot();
    }

    fn on_report_state(
        &mut self,
        id: AccountId,
        error: AccountError,
        patch: Option<AccountInfoPatch>,
    ) {
        let now = self.clock.now_ms();
        let Some(account) = self.accounts.get_mut(&id) else {
            return;
        };
        let mut error_changed = false;
        let explicit_temp_until = patch
            .as_ref()
            .and_then(|p| p.tmp_disabled_until)
            .flatten()
            .is_some();
        if error == AccountError::None {
            if !explicit_temp_until && account.error.is_some() {
                error_changed = account.set_error(AccountError::None, 0, None, now);
            }
        } else {
            error_changed = account.set_error(error, 0, account.error_string.clone(), now);
        }
        if let Some(patch) = &patch {
            if let Some(t) = patch.account_type {
                account.set_account_type(t);
            }
            let info = account.info.get_or_insert_with(Default::default);
            info.apply_core_patch(patch);
            if let Some(tmp) = patch.tmp_disabled_until {
                match tmp {
                    Some(until) => {
                        error_changed |= account.set_temp_disabled_until(
                            until,
                            account.error_string.clone(),
                            now,
                        );
                    }
                    None => {
                        if account.error == Some(AccountError::TempDisabled) {
                            error_changed |= account.set_error(AccountError::None, 0, None, now);
                        }
                    }
                }
            }
        }
        let account_clone = account.clone();
        if let Err(e) = self.repo.upsert(&account_clone) {
            tracing::warn!(error = %e, "failed to persist reported account state");
        }
        self.multihost.update_account(&account_clone);
        if error_changed {
            let err = self
                .accounts
                .get(&id)
                .and_then(|a| a.error)
                .unwrap_or(AccountError::None);
            self.property_changed(id, "Error", json!(format!("{err:?}")));
        }
        self.revalidate_rules();
        self.publish_account(topics::ACCOUNTS_STATE, id);
        self.publish_snapshot();
    }

    /// Re-validates all hoster rules against current accounts and multihost cache.
    fn revalidate_rules(&mut self) {
        if self.rules.is_empty() {
            return;
        }
        let accounts: Vec<Account> = self.accounts.values().cloned().collect();
        let old = std::mem::take(&mut self.rules);
        let mut kept = Vec::with_capacity(old.len());
        let mut changed = false;
        for mut rule in old {
            let before = serde_json::to_value(&rule).unwrap_or(Value::Null);
            let support = self.plugin_support(&rule.hoster);
            match HosterRuleController::validate_rule(
                &mut rule,
                &accounts,
                &self.multihost,
                support,
            ) {
                RuleValidity::Keep => {
                    let after = serde_json::to_value(&rule).unwrap_or(Value::Null);
                    if before != after {
                        changed = true;
                        if let Err(e) = self.repo.save_rule(&rule) {
                            tracing::warn!(error = %e, "failed to persist hoster rule");
                        }
                    }
                    kept.push(rule);
                }
                RuleValidity::Remove => {
                    changed = true;
                    if let Err(e) = self.repo.delete_rule(&rule.hoster) {
                        tracing::warn!(error = %e, "failed to delete hoster rule");
                    }
                    self.publish(events::ACCOUNTS_HOSTER_RULE_REMOVED, json!(rule.hoster));
                }
            }
        }
        self.rules = kept;
        if changed {
            self.publish(events::ACCOUNTS_HOSTER_RULE_STRUCTURE_UPDATE, Value::Null);
        }
    }

    fn enqueue_check(&mut self, id: AccountId) {
        let Some(account) = self.accounts.get(&id) else {
            return;
        };
        if !account.enabled {
            return;
        }
        let host = account.hoster.clone();
        self.jobs_requested += 1;
        self.queued
            .entry(host.clone())
            .or_default()
            .push_back(CheckJob { account_id: id });
        self.publish(
            events::ACCOUNTS_CHECK_STATE,
            json!({ "account": id, "hoster": host, "state": CheckState::Waiting.as_str() }),
        );
        self.pump_host(&host);
    }

    fn pump_host(&mut self, host: &str) {
        if self.running.contains_key(host) {
            return;
        }
        let now = self.clock.now_ms();
        loop {
            let Some(job) = self.queued.get_mut(host).and_then(|q| q.pop_front()) else {
                self.queued.remove(host);
                return;
            };
            let id = job.account_id;
            let Some(account) = self.accounts.get_mut(&id) else {
                self.jobs_done += 1;
                self.publish(
                    events::ACCOUNTS_CHECK_STATE,
                    json!({ "account": id, "hoster": host, "state": CheckState::Abort.as_str() }),
                );
                continue;
            };
            if !account.enabled {
                self.jobs_done += 1;
                self.publish(
                    events::ACCOUNTS_CHECK_STATE,
                    json!({ "account": id, "hoster": host, "state": CheckState::Abort.as_str() }),
                );
                continue;
            }
            let old_tmp_timeout = account.tmp_disabled_timeout;
            let mut cleared_error = false;
            if account.error.is_some() && account.error != Some(AccountError::TempDisabled) {
                cleared_error = account.set_error(AccountError::None, 0, None, now);
            }
            account.checking = true;
            let account_clone = account.clone();
            let cancel = CancellationToken::new();
            let first_worker = self.running.is_empty();
            self.running.insert(
                host.to_string(),
                RunningJob {
                    account_id: id,
                    old_tmp_timeout,
                    cancel: cancel.clone(),
                },
            );
            if first_worker {
                self.publish(
                    events::ACCOUNTS_CHECK_STARTED,
                    json!({ "account": id, "hoster": host }),
                );
            }
            self.publish(
                events::ACCOUNTS_CHECK_STATE,
                json!({ "account": id, "hoster": host, "state": CheckState::Running.as_str() }),
            );
            if cleared_error {
                self.property_changed(id, "Error", Value::Null);
            }
            if let Some(acc) = self.accounts.get(&id).cloned() {
                if let Err(e) = self.repo.upsert(&acc) {
                    tracing::warn!(error = %e, "failed to persist account");
                }
            }
            self.publish_account(topics::ACCOUNTS_STATE, id);
            self.publish_snapshot();

            let checker = self.checker.clone();
            let tx = self.self_tx.clone();
            let host_for_task = host.to_string();
            tokio::spawn(async move {
                let (aborted, outcome) = match checker {
                    Some(plugin) => {
                        let check_cancel = cancel.clone();
                        tokio::select! {
                            _ = cancel.cancelled() => (true, None),
                            out = plugin.check_account(&account_clone, check_cancel) => (cancel.is_cancelled(), Some(out)),
                        }
                    }
                    None => (
                        false,
                        Some(CheckOutcome::failed(
                            AccountError::PluginError,
                            Some("no account checker plugin".to_string()),
                            0,
                        )),
                    ),
                };
                let _ = tx
                    .send(Mailbox::CheckFinished {
                        host: host_for_task,
                        account_id: id,
                        aborted,
                        outcome,
                    })
                    .await;
            });
            return;
        }
    }

    fn on_check_finished(
        &mut self,
        host: &str,
        account_id: AccountId,
        aborted: bool,
        outcome: Option<CheckOutcome>,
    ) {
        let Some(running) = self.running.remove(host) else {
            return;
        };
        self.jobs_done += 1;
        let now = self.clock.now_ms();
        let mut error_changed = false;
        let mut updated = false;
        if aborted || outcome.is_none() {
            if let Some(account) = self.accounts.get_mut(&account_id) {
                account.checking = false;
                updated = true;
            }
            self.publish(
                events::ACCOUNTS_CHECK_STATE,
                json!({ "account": account_id, "hoster": host, "state": CheckState::Abort.as_str() }),
            );
        } else if let Some(outcome) = outcome {
            if let Some(account) = self.accounts.get_mut(&account_id) {
                account.checking = false;
                error_changed = apply_outcome(account, outcome, running.old_tmp_timeout, now);
                updated = true;
            }
            self.publish(
                events::ACCOUNTS_CHECK_STATE,
                json!({ "account": account_id, "hoster": host, "state": CheckState::Checked.as_str() }),
            );
        }
        if updated {
            if let Some(account) = self.accounts.get(&account_id).cloned() {
                if let Err(e) = self.repo.upsert(&account) {
                    tracing::warn!(error = %e, "failed to persist checked account");
                }
                self.multihost.update_account(&account);
            }
            if error_changed {
                let value = self
                    .accounts
                    .get(&account_id)
                    .and_then(|a| a.resolved_error(self.clock.now_ms()))
                    .map(|e| format!("{e:?}"))
                    .unwrap_or_else(|| "None".to_string());
                self.property_changed(account_id, "Error", json!(value));
            }
            self.revalidate_rules();
            self.publish_account(events::ACCOUNTS_CHECKED, account_id);
            self.publish_account(topics::ACCOUNTS_STATE, account_id);
        }
        self.pump_host(host);
        if self.running.is_empty() {
            self.publish(events::ACCOUNTS_CHECK_STOPPED, json!({ "hoster": host }));
        }
        self.publish_snapshot();
        self.notify_idle();
    }

    fn abort_account_checks(&mut self, id: AccountId) {
        let mut aborted: Vec<(String, usize)> = Vec::new();
        for (host, queue) in self.queued.iter_mut() {
            let before = queue.len();
            queue.retain(|j| j.account_id != id);
            let removed = before - queue.len();
            if removed > 0 {
                aborted.push((host.clone(), removed));
            }
        }
        self.queued.retain(|_, q| !q.is_empty());
        for (host, removed) in aborted {
            self.jobs_done += removed as u64;
            for _ in 0..removed {
                self.publish(
                    events::ACCOUNTS_CHECK_STATE,
                    json!({ "account": id, "hoster": host, "state": CheckState::Abort.as_str() }),
                );
            }
        }
        if let Some(running) = self.running.values().find(|r| r.account_id == id) {
            running.cancel.cancel();
        }
        if let Some(account) = self.accounts.get_mut(&id) {
            account.checking = false;
        }
        self.publish_snapshot();
        self.notify_idle();
    }

    fn notify_idle(&mut self) {
        if !self.is_idle() {
            return;
        }
        for waiter in self.idle_waiters.drain(..) {
            let _ = waiter.send(());
        }
    }

    fn build_core_cache(&self, host: &str, plugin: &PluginId) -> rd_core::AccountCacheSnapshot {
        let now = self.clock.now_ms();
        let request = CacheRequest {
            host,
            plugin,
            accounts: &self.accounts,
            multihost: &self.multihost,
            rules: &self.rules,
            use_available_accounts: self.use_available_accounts,
            now_ms: now,
        };
        let cache = AccountCache::build(&request);
        cache.to_core_snapshot(&self.accounts, now)
    }
}

fn apply_outcome(
    account: &mut Account,
    outcome: CheckOutcome,
    old_tmp_timeout: i64,
    now_ms: i64,
) -> bool {
    let mut new_error = outcome.error.filter(|e| *e != AccountError::None);
    let mut err_str = outcome.error_string;
    let mut temp_until: Option<i64> = None;
    let mut changed = false;
    if let Some(account_type) = outcome.account_type {
        account.set_account_type(account_type);
        changed = true;
    }
    if let Some(info) = outcome.info {
        account.set_account_info(info, now_ms);
        if let Some(ai) = account.info.as_ref() {
            if new_error.is_none() || new_error == Some(AccountError::TempDisabled) {
                if ai.is_expired(now_ms) {
                    new_error = Some(AccountError::Expired);
                    err_str = err_str.or_else(|| Some("account expired".to_string()));
                } else if ai.is_out_of_traffic() {
                    let until = if ai.traffic_reset_time > now_ms {
                        ai.traffic_reset_time
                    } else {
                        now_ms.saturating_add(DEFAULT_TEMP_DISABLE_MS)
                    };
                    if new_error != Some(AccountError::TempDisabled) {
                        new_error = Some(AccountError::TempDisabled);
                        err_str = err_str.or_else(|| Some("no traffic left".to_string()));
                    }
                    temp_until = Some(until);
                }
            }
        }
    }
    if !outcome.properties.is_empty() {
        account.properties.extend(outcome.properties);
        changed = true;
    }
    match new_error {
        Some(AccountError::TempDisabled) => {
            let until = temp_until.unwrap_or_else(|| {
                let timeout = if outcome.timeout_ms > 0 {
                    outcome.timeout_ms
                } else {
                    DEFAULT_TEMP_DISABLE_MS
                };
                now_ms.saturating_add(timeout)
            });
            changed |= account.set_temp_disabled_until(until, err_str, now_ms);
        }
        Some(err) => {
            changed |= account.set_error(err, outcome.timeout_ms, err_str, now_ms);
        }
        None => {
            if account.error.is_some() {
                let clear = account.error != Some(AccountError::TempDisabled)
                    || account.tmp_disabled_timeout == old_tmp_timeout;
                if clear {
                    changed |= account.set_error(AccountError::None, 0, None, now_ms);
                }
            }
        }
    }
    account.last_update = now_ms;
    changed
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    accounts: &BTreeMap<AccountId, Account>,
    rules: &[HosterRule],
    domain_rules: &Arc<DomainRuleController>,
    use_available_accounts: bool,
    multihost: &MultiHostCache,
    now_ms: i64,
    jobs_requested: u64,
    jobs_done: u64,
    checker_running: bool,
) -> AccountsSnapshot {
    let accounts = accounts
        .values()
        .map(|account| {
            let error = account.resolved_error(now_ms).unwrap_or(AccountError::None);
            let error_string = if error == AccountError::None {
                None
            } else {
                account.error_string.clone()
            };
            let info = account.info.as_ref();
            let mh: Vec<MultiHostSummary> = multihost
                .account_hosts(account.id)
                .iter()
                .map(|h| MultiHostSummary {
                    host: h.host.clone(),
                    status: h.status.as_str().to_string(),
                })
                .collect();
            AccountSnapshot {
                id: account.id,
                hoster: account.hoster.clone(),
                user: account.user.clone(),
                account_type: account.type_at(now_ms),
                error,
                error_string,
                enabled: account.enabled,
                active: account.active,
                traffic_unlimited: info.is_none_or(|i| i.is_unlimited_traffic()),
                traffic_left: info.and_then(|i| i.traffic_left),
                traffic_max: info.map(|i| i.get_traffic_max()),
                traffic_reset_time: info.map(|i| i.traffic_reset_time).filter(|t| *t >= 0),
                valid_until: info.map(|i| i.valid_until),
                status: info.and_then(|i| i.status.clone()),
                multihost: mh,
                supported_hosts: multihost.exposed_supported_hosts(account.id),
                cookie_timestamp: latest_cookies_timestamp(account),
                checking: account.checking,
                tmp_disabled_until: (account.error == Some(AccountError::TempDisabled)
                    && account.tmp_disabled_timeout >= 0)
                    .then_some(account.tmp_disabled_timeout),
                last_update: account.last_update,
                max_downloads: account.max_downloads,
                concurrent_use_possible: account.concurrent_use_possible,
                plugin_id: account.plugin_id.clone(),
            }
        })
        .collect();
    AccountsSnapshot {
        accounts,
        rules: rules.to_vec(),
        domain_rules: domain_rules.clone(),
        use_available_accounts,
        checker_running,
        jobs_requested,
        jobs_done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::info::{AccountInfo, MultiHostHost, MultiHostHostStatus};
    use crate::repo::InMemoryAccountRepository;
    use rd_core::{FixedClock, SharedClock};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    struct SerialPlugin {
        calls: Mutex<Vec<u64>>,
        running: AtomicUsize,
        max_running: AtomicUsize,
        per_host: Mutex<HashMap<String, usize>>,
        max_per_host: AtomicUsize,
        barrier: Option<Arc<tokio::sync::Barrier>>,
        block_on_cancel: bool,
        started: tokio::sync::Notify,
        info: AccountInfo,
    }

    impl SerialPlugin {
        fn new() -> Arc<Self> {
            let mut info = AccountInfo::default();
            info.traffic_left = Some(1000);
            info.valid_until = -1;
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                running: AtomicUsize::new(0),
                max_running: AtomicUsize::new(0),
                per_host: Mutex::new(HashMap::new()),
                max_per_host: AtomicUsize::new(0),
                barrier: None,
                block_on_cancel: false,
                started: tokio::sync::Notify::new(),
                info,
            })
        }

        fn calls(&self) -> Vec<u64> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl AccountCheckerPlugin for SerialPlugin {
        async fn check_account(
            &self,
            account: &Account,
            cancel: CancellationToken,
        ) -> CheckOutcome {
            self.calls.lock().unwrap().push(account.id.0);
            let now_running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now_running, Ordering::SeqCst);
            {
                let mut map = self.per_host.lock().unwrap();
                let count = map.entry(account.hoster.clone()).or_insert(0);
                *count += 1;
                self.max_per_host.fetch_max(*count, Ordering::SeqCst);
            }
            self.started.notify_one();
            if self.block_on_cancel {
                cancel.cancelled().await;
            } else if let Some(barrier) = &self.barrier {
                barrier.wait().await;
            } else {
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            }
            self.running.fetch_sub(1, Ordering::SeqCst);
            *self
                .per_host
                .lock()
                .unwrap()
                .get_mut(&account.hoster)
                .unwrap() -= 1;
            CheckOutcome::info(self.info.clone())
        }
    }

    fn setup(
        plugin: Option<Arc<dyn AccountCheckerPlugin>>,
    ) -> (
        AccountHandle,
        Arc<FixedClock>,
        Arc<EventBus>,
        Arc<InMemoryAccountRepository>,
    ) {
        let clock = Arc::new(FixedClock::new(1_000_000));
        let shared: SharedClock = clock.clone();
        let events = EventBus::shared_default();
        let repo = Arc::new(InMemoryAccountRepository::new());
        let mut deps = ManagerDeps::new(shared, events.clone(), repo.clone());
        if let Some(p) = plugin {
            deps = deps.with_checker(p);
        }
        let handle = AccountManager::spawn(deps);
        (handle, clock, events, repo)
    }

    #[tokio::test]
    async fn refresh_timeout_force_and_temp_disable_timing() {
        let plugin = SerialPlugin::new();
        let (handle, clock, events, _repo) = setup(Some(plugin.clone()));
        let mut sub = events.subscribe();

        let id = handle
            .add_account("host.test", "user", "pass")
            .await
            .unwrap();
        let mut account = Account::new(id, "host.test", "user", "pass", clock.now_ms());
        account.refresh_timeout_ms = Some(60_000); // clamped to 5 min
        handle.upsert_account(account).await.unwrap();

        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls(), vec![id.0]);

        // Within the 5 min floor: skipped without force.
        clock.advance(Duration::from_secs(60));
        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 1);
        handle.refresh(vec![id], true).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 2);

        // Advance to 5 min after the check and refresh without force runs.
        clock.advance(Duration::from_secs(300));
        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 3);

        // Invalid accounts skip unless forced.
        let mut bad = Account::new(id, "host.test", "user", "pass", clock.now_ms());
        bad.last_update = clock.now_ms();
        bad.set_error(AccountError::Invalid, 0, Some("bad".into()), clock.now_ms());
        handle.upsert_account(bad.clone()).await.unwrap();
        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 3);
        handle.refresh(vec![id], true).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 4);

        // TempDisabled: skipped while active, forced runs, auto recheck after timeout.
        let mut temp = Account::new(id, "host.test", "user", "pass", clock.now_ms());
        temp.last_update = clock.now_ms();
        temp.set_error(
            AccountError::TempDisabled,
            60_000,
            Some("wait".into()),
            clock.now_ms(),
        );
        handle.upsert_account(temp).await.unwrap();
        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 4);
        handle.refresh(vec![id], true).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 5);

        // Now temp-disabled again; after timeout a non-forced refresh rechecks despite active timeout.
        let mut temp = Account::new(id, "host.test", "user", "pass", clock.now_ms());
        temp.last_update = clock.now_ms();
        temp.set_error(
            AccountError::TempDisabled,
            60_000,
            Some("wait".into()),
            clock.now_ms(),
        );
        handle.upsert_account(temp).await.unwrap();
        clock.advance(Duration::from_secs(61));
        handle.refresh(vec![id], false).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 6);

        // accounts.state events emitted for check results.
        let mut topics = Vec::new();
        while let Ok(ev) = sub.try_recv() {
            topics.push(ev.topic.clone());
        }
        assert!(topics.iter().any(|t| t == topics::ACCOUNTS_STATE));
        assert!(topics.iter().any(|t| t == events::ACCOUNTS_CHECKED));
        assert!(topics.iter().any(|t| t == events::ACCOUNTS_CHECK_STARTED));
        assert!(topics.iter().any(|t| t == events::ACCOUNTS_CHECK_STOPPED));

        // Snapshot contains no password.
        let snap = handle.snapshot();
        let json = serde_json::to_string(&snap.accounts).unwrap();
        assert!(!json.contains("pass"));
        assert_eq!(snap.accounts.len(), 1);
        assert_eq!(snap.accounts[0].traffic_left, Some(1000));
        assert!(!snap.accounts[0].traffic_unlimited);
    }

    #[tokio::test]
    async fn per_host_checks_are_fifo_and_serialized() {
        let plugin = SerialPlugin::new();
        let (handle, _clock, _events, _repo) = setup(Some(plugin.clone()));
        let a = handle.add_account("host.test", "u1", "p").await.unwrap();
        let b = handle.add_account("host.test", "u2", "p").await.unwrap();
        handle.refresh(vec![a, b], true).await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls(), vec![a.0, b.0]);
        assert_eq!(plugin.max_running.load(Ordering::SeqCst), 1);
        assert_eq!(plugin.max_per_host.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn different_hosters_run_concurrently() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut plugin = SerialPlugin::new();
        Arc::get_mut(&mut plugin).unwrap().barrier = Some(barrier);
        let (handle, _clock, _events, _repo) = setup(Some(plugin.clone()));
        let a = handle.add_account("a.test", "u", "p").await.unwrap();
        let b = handle.add_account("b.test", "u", "p").await.unwrap();
        handle.refresh(vec![a, b], true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle.wait_idle())
            .await
            .expect("both hosters must run concurrently")
            .unwrap();
        assert_eq!(plugin.max_running.load(Ordering::SeqCst), 2);
        let mut calls = plugin.calls();
        calls.sort();
        assert_eq!(calls, vec![a.0, b.0]);
    }

    #[tokio::test]
    async fn disabling_account_aborts_running_and_queued_jobs() {
        let mut blocking = SerialPlugin::new();
        let inner = Arc::get_mut(&mut blocking).unwrap();
        inner.block_on_cancel = true;
        let (handle, _clock, events, _repo) = setup(Some(blocking.clone()));
        let mut sub = events.subscribe();
        let a = handle.add_account("host.test", "u1", "p").await.unwrap();
        let b = handle.add_account("host.test", "u2", "p").await.unwrap();
        handle.refresh(vec![a, b], true).await.unwrap();
        // Wait until the first check is running.
        tokio::time::timeout(Duration::from_secs(2), blocking.started.notified())
            .await
            .unwrap();
        assert_eq!(blocking.calls(), vec![a.0]);
        // Disable the queued account -> its queued job is aborted; running stays.
        handle.set_enabled(vec![b], false).await.unwrap();
        assert_eq!(handle.snapshot().jobs_done, 1);
        assert!(handle.is_checking());
        // Disable the running account -> cancellation finishes the task.
        handle.set_enabled(vec![a], false).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle.wait_idle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blocking.calls(), vec![a.0]);
        let snap = handle.snapshot();
        assert!(!snap.checker_running);
        assert_eq!(snap.jobs_requested, 2);
        assert_eq!(snap.jobs_done, 2);
        assert!(!snap.accounts[0].checking);
        let mut states = Vec::new();
        while let Ok(ev) = sub.try_recv() {
            if ev.topic == events::ACCOUNTS_CHECK_STATE {
                states.push(ev.payload.clone());
            }
        }
        assert!(states.iter().any(|p| p["state"] == "ABORT"));
        assert!(states.iter().any(|p| p["state"] == "RUNNING"));
    }

    #[tokio::test]
    async fn provider_cache_report_state_and_persistence() {
        let plugin = SerialPlugin::new();
        let clock = Arc::new(FixedClock::new(2_000_000));
        let shared: SharedClock = clock.clone();
        let events = EventBus::shared_default();
        let repo = Arc::new(InMemoryAccountRepository::new());
        let handle = AccountManager::spawn(
            ManagerDeps::new(shared.clone(), events.clone(), repo.clone())
                .with_checker(plugin.clone()),
        );
        let id = handle
            .add_account("host.test", "user", "pass")
            .await
            .unwrap();
        let plugin_id = PluginId::hoster("host.test");
        let cache = handle.account_cache("host.test", &plugin_id).await;
        assert_eq!(cache.host, "host.test");
        // Unknown-type account is in the free group; no-account entry also present.
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.entries[0].account_id, id);
        assert_eq!(cache.entries[1].account_id, AccountId(0));
        assert!(!cache.ordered_by_hoster_rule);

        // Report state with traffic + TempDisabled patch.
        let mut patch = AccountInfoPatch::default();
        patch.traffic_left = Some(Some(0));
        patch.valid_until = Some(Some(clock.now_ms() + 60_000));
        patch.tmp_disabled_until = Some(Some(clock.now_ms() + 30_000));
        handle
            .report_account_state(id, AccountError::TempDisabled, Some(patch))
            .await;
        // Wait for the fire-and-forget report to be applied.
        handle.wait_idle().await.unwrap();
        let snap = handle.snapshot();
        let acc = &snap.accounts[0];
        assert_eq!(acc.error, AccountError::TempDisabled);
        assert_eq!(acc.traffic_left, Some(0));
        assert_eq!(acc.tmp_disabled_until, Some(clock.now_ms() + 30_000));
        assert_eq!(acc.valid_until, Some(clock.now_ms() + 60_000));

        // Reporting healthy with a traffic patch clears the error.
        let mut patch = AccountInfoPatch::default();
        patch.traffic_left = Some(Some(500));
        handle
            .report_account_state(id, AccountError::None, Some(patch))
            .await;
        // wait_idle is processed after the report command, so state is applied.
        handle.wait_idle().await.unwrap();
        let snap = handle.snapshot();
        assert_eq!(snap.accounts[0].error, AccountError::None);
        assert_eq!(snap.accounts[0].traffic_left, Some(500));

        // Persisted in repo and reloaded by a fresh manager.
        assert_eq!(repo.list_all().unwrap().len(), 1);
        let reloaded = AccountManager::spawn(ManagerDeps::new(shared, events, repo.clone()));
        assert_eq!(reloaded.snapshot().accounts.len(), 1);
        assert_eq!(reloaded.snapshot().accounts[0].error, AccountError::None);
        assert_eq!(reloaded.snapshot().accounts[0].traffic_left, Some(500));
    }

    #[tokio::test]
    async fn hoster_rules_roundtrip_validation_and_multihost_snapshot() {
        let plugin = SerialPlugin::new();
        let (handle, _clock, _events, repo) = setup(Some(plugin.clone()));
        let id = handle.add_account("host.test", "u", "p").await.unwrap();
        let rule = HosterRule {
            id: rd_core::RuleId("rule:1".into()),
            hoster: "host.test".into(),
            enabled: true,
            groups: vec![rd_core::AccountGroup {
                name: "g".into(),
                mode: rd_core::HosterRuleMode::Order,
                refs: vec![
                    rd_core::AccountReference {
                        enabled: true,
                        account_id: Some(AccountId(999)),
                        is_free: false,
                    },
                    rd_core::AccountReference {
                        enabled: true,
                        account_id: Some(id),
                        is_free: false,
                    },
                ],
            }],
            modified: 0,
        };
        handle.replace_rules(vec![rule]).await.unwrap();
        let snap = handle.snapshot();
        assert_eq!(snap.rules.len(), 1);
        let groups = &snap.rules[0].groups;
        assert_eq!(groups[0].refs.len(), 1);
        assert_eq!(groups[0].refs[0].account_id, Some(id));
        // free group auto-created and disabled because hoster has accounts.
        let free = groups.iter().find(|g| g.name == "free").unwrap();
        assert!(!free.refs[0].enabled);
        assert_eq!(repo.load_rules().unwrap().len(), 1);

        // Provider cache is now rule-ordered.
        let cache = handle
            .account_cache("host.test", &PluginId::hoster("host.test"))
            .await;
        assert!(cache.ordered_by_hoster_rule);
        assert_eq!(cache.entries.len(), 1);

        // Multihost account check result updates the multihost snapshot.
        let mut info = AccountInfo::default();
        info.traffic_left = Some(10);
        info.multihost = vec![
            MultiHostHost::new("m", vec!["host.test".into()], MultiHostHostStatus::Working),
            MultiHostHost::new(
                "n",
                vec!["off.test".into()],
                MultiHostHostStatus::DeactivatedMultihost,
            ),
        ];
        let mid = handle.add_account("multi.test", "u", "p").await.unwrap();
        let mut acc = Account::new(mid, "multi.test", "u", "p", 0);
        acc.set_account_info(info, handle.now_ms());
        // Upserting the account does not change the checker plugin outcome; drive multihost via direct upsert.
        handle.upsert_account(acc).await.unwrap();
        let snap = handle.snapshot();
        let mh_acc = snap.accounts.iter().find(|a| a.id == mid).unwrap();
        assert_eq!(mh_acc.supported_hosts, vec!["host.test".to_string()]);
        assert_eq!(mh_acc.multihost.len(), 2);
        assert_eq!(mh_acc.multihost[1].status, "OFFLINE");
    }

    #[tokio::test]
    async fn auto_refresh_sweep_checks_only_due_valid_accounts() {
        let plugin = SerialPlugin::new();
        let (handle, clock, _events, _repo) = setup(Some(plugin.clone()));
        let a = handle.add_account("host.test", "u1", "p").await.unwrap();
        let b = handle.add_account("other.test", "u2", "p").await.unwrap();
        // Both never checked -> due.
        handle.auto_refresh_sweep().await.unwrap();
        handle.wait_idle().await.unwrap();
        let mut calls = plugin.calls();
        calls.sort();
        assert_eq!(calls, vec![a.0, b.0]);
        handle.auto_refresh_sweep().await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 2);
        // Advance past default 30 min refresh timeout: due again.
        clock.advance(Duration::from_secs(30 * 60));
        handle.auto_refresh_sweep().await.unwrap();
        handle.wait_idle().await.unwrap();
        assert_eq!(plugin.calls().len(), 4);
    }
}
