//! Account check adapter bridging `rd-accounts` to host plugins.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use rd_accounts::{
    load_account_cookies, save_account_cookies, Account, AccountCheckerPlugin,
    AccountInfo as AccountsAccountInfo, CheckOutcome, COOKIE_STORAGE_PREFIX,
    DEFAULT_TEMP_DISABLE_MS,
};
use rd_core::{AccountError, AccountType, PluginId, SharedClock};
use rd_http::HttpClient;
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, HostPlugin, PluginConfigStore, PluginContext,
    PluginEnvironment, PluginError, PluginErrorKind, PluginRegistry,
};
use rd_security::{KeyStore, SecretString};
use tokio_util::sync::CancellationToken;

/// Account checker backed by the host plugin registry.
pub struct AccountCheckerAdapter {
    registry: Arc<PluginRegistry>,
    http: Arc<dyn HttpClient>,
    clock: SharedClock,
    key_store: Arc<KeyStore>,
    plugin_config: Arc<dyn PluginConfigStore>,
    temp_dir: PathBuf,
}

impl AccountCheckerAdapter {
    pub fn new(
        registry: Arc<PluginRegistry>,
        http: Arc<dyn HttpClient>,
        clock: SharedClock,
        key_store: Arc<KeyStore>,
        plugin_config: Arc<dyn PluginConfigStore>,
        temp_dir: PathBuf,
    ) -> Self {
        Self {
            registry,
            http,
            clock,
            key_store,
            plugin_config,
            temp_dir,
        }
    }

    fn resolve(&self, account: &Account) -> Option<Arc<dyn HostPlugin>> {
        account
            .plugin_id
            .as_ref()
            .and_then(|id| self.registry.host_plugin_by_id(id))
            .or_else(|| self.registry.host_index().lookup(&account.hoster))
    }

    fn resolve_hoster(&self, hoster: &str) -> Option<Arc<dyn HostPlugin>> {
        self.registry
            .host_index()
            .lookup(hoster)
            .or_else(|| {
                PluginId::parse(hoster)
                    .ok()
                    .and_then(|id| self.registry.host_plugin_by_id(&id))
            })
            .or_else(|| self.registry.host_plugin_by_id(&PluginId::hoster(hoster)))
    }

    fn failed(err: PluginError) -> CheckOutcome {
        let PluginError {
            kind,
            message,
            wait,
            ..
        } = err;
        let message = Some(message);
        match kind {
            PluginErrorKind::AccountInvalid
            | PluginErrorKind::AccountRequired
            | PluginErrorKind::PremiumOnly => {
                CheckOutcome::failed(AccountError::Invalid, message, 0)
            }
            PluginErrorKind::TempUnavailable
            | PluginErrorKind::HosterTempUnavailable
            | PluginErrorKind::IpBlocked
            | PluginErrorKind::CaptchaRequired => {
                let timeout_ms = wait
                    .map(|w| i64::try_from(w.as_millis()).unwrap_or(i64::MAX))
                    .unwrap_or(DEFAULT_TEMP_DISABLE_MS);
                CheckOutcome::failed(AccountError::TempDisabled, message, timeout_ms)
            }
            _ => CheckOutcome::failed(AccountError::PluginError, message, 0),
        }
    }
}

#[async_trait]
impl AccountCheckerPlugin for AccountCheckerAdapter {
    async fn check_account(&self, account: &Account, cancel: CancellationToken) -> CheckOutcome {
        let Some(plugin) = self.resolve(account) else {
            return CheckOutcome::failed(
                AccountError::PluginError,
                Some(format!("no host plugin for hoster {}", account.hoster)),
                0,
            );
        };
        let now_ms = self.clock.now_ms();
        let mut acc = account.clone();
        let cookies = load_account_cookies(&mut acc, self.key_store.master_key(), "", now_ms)
            .unwrap_or_default();
        let mut handle = AccountHandle::new(
            acc.id,
            acc.hoster.clone(),
            acc.user.clone(),
            acc.type_at(now_ms),
        );
        handle.valid = acc.is_valid_at(now_ms);
        if let Some(info) = acc.info.as_ref() {
            handle.traffic_left = info.traffic_left;
            handle.valid_until = Some(info.valid_until);
        }
        handle.properties = acc.properties.clone();
        let cx = PluginContext::new(
            plugin.id().clone(),
            PluginEnvironment::AccountCheck,
            self.http.clone(),
            self.plugin_config.clone(),
            self.clock.clone(),
            self.temp_dir.clone(),
        )
        .with_cancel(cancel);
        let login = AccountLogin {
            account: handle,
            password: SecretString::new(acc.pass.expose_secret().to_owned()),
            cookies,
        };
        match plugin.fetch_account_info(login, &cx).await {
            Ok(AccountLoginResult {
                info,
                cookies,
                properties,
            }) => {
                let account_type =
                    (info.account_type != AccountType::Unknown).then_some(info.account_type);
                let mapped = AccountsAccountInfo {
                    traffic_left: info.traffic_left,
                    traffic_max: info.traffic_max.unwrap_or(-1),
                    traffic_refill: info.traffic_refill,
                    traffic_reset_time: info.traffic_reset_time.unwrap_or(-1),
                    valid_until: info.valid_until.unwrap_or(-1),
                    status: info.status_string,
                    balance: info.account_balance.unwrap_or(-1.0),
                    currency: info.balance_currency,
                    ..Default::default()
                };
                let mut updated = BTreeMap::new();
                if let Some(jar) = cookies {
                    if let Err(err) = save_account_cookies(
                        &mut acc,
                        self.key_store.master_key(),
                        "",
                        &jar,
                        now_ms,
                    ) {
                        tracing::warn!(error = %err, "failed to save account cookies");
                    }
                    for (key, value) in &acc.properties {
                        if key.starts_with(COOKIE_STORAGE_PREFIX) {
                            updated.insert(key.clone(), value.clone());
                        }
                    }
                }
                updated.extend(properties);
                CheckOutcome {
                    info: Some(mapped),
                    account_type,
                    properties: updated,
                    ..Default::default()
                }
            }
            Err(err) => Self::failed(err),
        }
    }

    fn plugin_exists(&self, hoster: &str) -> bool {
        self.resolve_hoster(hoster).is_some()
    }

    fn is_offline_plugin(&self, hoster: &str) -> bool {
        self.resolve_hoster(hoster)
            .is_some_and(|plugin| matches!(plugin.id().name(), "offline" | "updaterequired"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{AccountId, Availability, DownloadLink, FixedClock};
    use rd_http::testkit::{fixture_engine, FixtureTransport};
    use rd_http::{Cookie, CookieJar};
    use rd_plugin_api::{
        DownloadableSpec, EntryKind, ManifestEntry, MemoryPluginConfigStore, PluginFeatures,
        PluginKind, PluginManifest, PluginRegistryBuilder,
    };
    use serde_json::json;

    const NOW: i64 = 1_000_000;

    struct FakeLoginPlugin {
        id: PluginId,
    }

    #[async_trait]
    impl HostPlugin for FakeLoginPlugin {
        fn id(&self) -> &PluginId {
            &self.id
        }

        fn features(&self) -> PluginFeatures {
            PluginFeatures::PREMIUM
        }

        async fn check_link(
            &self,
            _link: &mut DownloadLink,
            _account: Option<&AccountHandle>,
            _cx: &PluginContext,
        ) -> Result<Availability, PluginError> {
            Err(PluginError::defect("unused in account check"))
        }

        async fn handle_free(
            &self,
            _link: &mut DownloadLink,
            _cx: &PluginContext,
        ) -> Result<DownloadableSpec, PluginError> {
            Err(PluginError::defect("unused in account check"))
        }

        async fn handle_premium(
            &self,
            _link: &mut DownloadLink,
            _account: &AccountHandle,
            _cx: &PluginContext,
        ) -> Result<DownloadableSpec, PluginError> {
            Err(PluginError::defect("unused in account check"))
        }

        async fn fetch_account_info(
            &self,
            login: AccountLogin,
            cx: &PluginContext,
        ) -> Result<AccountLoginResult, PluginError> {
            assert_eq!(cx.env, PluginEnvironment::AccountCheck);
            assert_eq!(login.account.id, AccountId(1));
            assert_eq!(login.account.username, "user");
            if login.password.expose_secret() != "secret" {
                return Err(PluginError::account_invalid("bad credentials"));
            }
            assert!(login.cookies.cookies().iter().any(|c| c.key == "sid"));
            let mut jar = CookieJar::new();
            let mut fresh = Cookie::new("fresh", "v1", "example.com");
            fresh.persistent = true;
            fresh.expires_ms = Some(NOW + 1_000_000);
            jar.store(fresh);
            let mut properties = BTreeMap::new();
            properties.insert("quota".to_string(), json!(42));
            Ok(AccountLoginResult {
                info: rd_core::AccountInfo {
                    hoster: "example.com".to_string(),
                    account_type: AccountType::Premium,
                    valid: true,
                    status_string: Some("Premium Account".to_string()),
                    traffic_left: Some(1234),
                    traffic_max: Some(9999),
                    traffic_refill: true,
                    traffic_reset_time: Some(NOW + 500_000),
                    valid_until: Some(NOW + 9_000_000),
                    account_balance: Some(3.5),
                    balance_currency: Some("EUR".to_string()),
                    ..Default::default()
                },
                cookies: Some(jar),
                properties,
            })
        }
    }

    fn adapter(key_store: Arc<KeyStore>) -> AccountCheckerAdapter {
        let plugin: Arc<dyn HostPlugin> = Arc::new(FakeLoginPlugin {
            id: PluginId::hoster("example.com"),
        });
        let manifest = PluginManifest {
            id: "hoster:example.com".to_string(),
            kind: PluginKind::Host,
            name: "Example".to_string(),
            display_name: None,
            version: "1.0.0".to_string(),
            api_version: 1,
            min_app_version: None,
            entry: ManifestEntry {
                kind: EntryKind::Native,
                file: None,
                sha256: None,
            },
            hosts: vec!["example.com".to_string()],
            url_patterns: vec![r"^https?://(?:www\.)?example\.com/.*$".to_string()],
            extensions: Vec::new(),
            features: PluginFeatures::PREMIUM,
            max_concurrent: None,
            config_schema: None,
            dependencies: Vec::new(),
            extra: Default::default(),
        };
        let registry = Arc::new(
            PluginRegistryBuilder::new()
                .add_host(manifest, plugin)
                .expect("valid host plugin")
                .build(),
        );
        let transport = Arc::new(FixtureTransport::new());
        let http: Arc<dyn HttpClient> = Arc::new(fixture_engine(&transport));
        let clock: SharedClock = Arc::new(FixedClock::new(NOW));
        let plugin_config: Arc<dyn PluginConfigStore> = Arc::new(MemoryPluginConfigStore::new());
        AccountCheckerAdapter::new(
            registry,
            http,
            clock,
            key_store,
            plugin_config,
            PathBuf::from("/tmp/rd-account-checker-test"),
        )
    }

    fn account_with_cookie(master: &KeyStore) -> Account {
        let mut account = Account::new(AccountId(1), "example.com", "user", "secret", NOW);
        let mut jar = CookieJar::new();
        let mut sid = Cookie::new("sid", "old", "example.com");
        sid.persistent = true;
        sid.expires_ms = Some(NOW + 500_000);
        jar.store(sid);
        save_account_cookies(&mut account, master.master_key(), "", &jar, NOW).unwrap();
        account
    }

    #[tokio::test]
    async fn check_account_maps_info_type_cookies_and_properties() {
        let key_store = Arc::new(KeyStore::generate_ephemeral().expect("key"));
        let account = account_with_cookie(&key_store);
        let outcome = adapter(key_store)
            .check_account(&account, CancellationToken::new())
            .await;
        assert!(outcome.error.is_none());
        assert_eq!(outcome.account_type, Some(AccountType::Premium));
        let info = outcome.info.expect("info");
        assert_eq!(info.traffic_left, Some(1234));
        assert_eq!(info.traffic_max, 9999);
        assert!(info.traffic_refill);
        assert_eq!(info.traffic_reset_time, NOW + 500_000);
        assert_eq!(info.valid_until, NOW + 9_000_000);
        assert_eq!(info.status.as_deref(), Some("Premium Account"));
        assert_eq!(info.balance, 3.5);
        assert_eq!(info.currency.as_deref(), Some("EUR"));
        assert_eq!(outcome.properties.get("quota"), Some(&json!(42)));
        assert!(outcome.properties.contains_key("COOKIE_STORAGE:"));
        assert!(outcome.properties.contains_key("COOKIE_STORAGE:TS:"));
    }

    #[tokio::test]
    async fn check_account_invalid_password_reports_invalid() {
        let key_store = Arc::new(KeyStore::generate_ephemeral().expect("key"));
        let account = Account::new(AccountId(1), "example.com", "user", "wrong", NOW);
        let outcome = adapter(key_store)
            .check_account(&account, CancellationToken::new())
            .await;
        assert_eq!(outcome.error, Some(AccountError::Invalid));
        assert_eq!(outcome.error_string.as_deref(), Some("bad credentials"));
        assert!(outcome.info.is_none());
    }
}
