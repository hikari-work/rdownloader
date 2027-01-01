//! Service facade for the API namespaces plus a default in-memory backend.
//!
//! The host wires its services (rd-crawler, rd-engine, rd-accounts, rd-config)
//! by implementing [`ApiBackend`]. This crate never imports those crates.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use rd_core::{IdGen as _, SeqIdGen};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ApiError;

/// Which list a query or mutation targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ListKind {
    /// Active download list.
    Downloads,
    /// Linkgrabber (crawled, unconfirmed) list; default destination.
    #[default]
    LinkGrabber,
}

/// Query parameters accepted by `downloadsV2`/`linkgrabberV2` query methods.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct QueryOptions {
    /// Zero-based offset into the result set.
    pub start_at: Option<u32>,
    /// Maximum number of results to return.
    pub max_results: Option<u32>,
    /// Restrict to these package ids.
    pub package_ids: Vec<u64>,
    /// Restrict to these link ids.
    pub link_ids: Vec<u64>,
    /// Include the url field (default true).
    pub url: Option<bool>,
    /// Include the bytesLoaded field (default true).
    pub bytes_loaded: Option<bool>,
    /// Include the size field (default true).
    pub size: Option<bool>,
    /// Include the speed field (default true).
    pub speed: Option<bool>,
    /// Include the status field (default true).
    pub status: Option<bool>,
    /// Include the enabled field (default true).
    pub enabled: Option<bool>,
    /// Include the finished field (default true).
    pub finished: Option<bool>,
    /// Include the availability field (default true).
    pub availability: Option<bool>,
    /// Include the extractStatus field (default true).
    pub extract_status: Option<bool>,
}

/// One download or linkgrabber link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkDto {
    /// Stable link id.
    pub link_id: u64,
    /// Owning package id.
    pub package_id: u64,
    /// Source url.
    pub url: String,
    /// Display file name.
    pub name: String,
    /// Total size in bytes, 0 when unknown.
    pub size: u64,
    /// Bytes downloaded or verified so far.
    pub bytes_loaded: u64,
    /// Current speed in bytes per second.
    pub speed: u64,
    /// Link status label.
    pub status: String,
    /// Enabled flag.
    pub enabled: bool,
    /// Finished flag.
    pub finished: bool,
    /// Availability label (`ONLINE`, `OFFLINE`, `UNCHECKED`).
    pub availability: String,
    /// Extraction status label.
    pub extract_status: String,
}

/// One download or linkgrabber package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageDto {
    /// Stable package id.
    pub package_id: u64,
    /// Package name.
    pub name: String,
    /// Enabled flag.
    pub enabled: bool,
    /// Bytes downloaded so far across links.
    pub bytes_loaded: u64,
    /// Total bytes across links.
    pub bytes_total: u64,
    /// Current package speed in bytes per second.
    pub speed: u64,
    /// Estimated seconds remaining, -1 when unknown.
    pub eta: i64,
    /// Link ids belonging to the package.
    pub link_ids: Vec<u64>,
}

/// Request to queue links into linkgrabber or the download list.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddLinksRequest {
    /// Plain urls to add.
    pub urls: Vec<String>,
    /// Optional package name.
    pub package_name: Option<String>,
    /// Optional comment.
    pub comment: Option<String>,
    /// Auto-confirm/start after adding.
    pub autostart: bool,
    /// Source tag, e.g. `api` or `cnl2`.
    pub source: String,
    /// Destination list; linkgrabber by default.
    pub destination: ListKind,
    /// Raw crypted container payload for CNL2 `addcrypted2`; parsing belongs to the crawler.
    pub crypted: Option<String>,
}

/// Request to move linkgrabber links into the download list.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmRequest {
    /// Link ids to confirm; empty selects the whole linkgrabber list.
    pub link_ids: Vec<u64>,
    /// Package ids to confirm.
    pub package_ids: Vec<u64>,
}

/// Account entry exposed by `accountsV2`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDto {
    /// Stable account id.
    pub account_id: u64,
    /// Hoster id.
    pub hoster: String,
    /// Login name; sensitive, never logged.
    pub username: String,
    /// Account type label.
    pub account_type: String,
    /// Enabled flag.
    pub enabled: bool,
    /// Valid flag.
    pub valid: bool,
    /// Remaining traffic bytes; 0 means none, negative unknown.
    pub traffic_left: i64,
    /// Traffic limit bytes; -1 unlimited.
    pub traffic_max: i64,
    /// Expiry timestamp in milliseconds; -1 never.
    pub valid_until: i64,
    /// Last error label, if any.
    pub error: Option<String>,
}

/// One config entry exposed by the `config` namespace.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigEntry {
    /// Config interface/namespace name.
    pub interface_name: String,
    /// Config key.
    pub key: String,
    /// Current value.
    pub value: Value,
    /// Default value when known.
    pub default_value: Option<Value>,
}

/// Service facade consumed by the API namespaces.
///
/// Every method returns only data; transport, auth, and envelopes live here.
#[async_trait]
pub trait ApiBackend: Send + Sync {
    /// Packages in the requested list matching the query.
    async fn query_packages(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<PackageDto>, ApiError>;

    /// Links in the requested list matching the query.
    async fn query_links(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<LinkDto>, ApiError>;

    /// Queue links (or a crypted container payload) for crawling.
    async fn add_links(&self, request: AddLinksRequest) -> Result<Value, ApiError>;

    /// Remove links from the requested list.
    async fn remove_links(&self, list: ListKind, link_ids: &[u64]) -> Result<(), ApiError>;

    /// Move linkgrabber links into the download list.
    async fn confirm_linkgrabber(&self, request: ConfirmRequest) -> Result<(), ApiError>;

    /// Remove every link from linkgrabber.
    async fn clear_linkgrabber(&self) -> Result<(), ApiError>;

    /// Start or resume downloads.
    async fn start(&self) -> Result<(), ApiError>;

    /// Pause downloads.
    async fn pause(&self) -> Result<(), ApiError>;

    /// Stop downloads.
    async fn stop(&self) -> Result<(), ApiError>;

    /// List accounts.
    async fn list_accounts(&self) -> Result<Vec<AccountDto>, ApiError>;

    /// Add an account.
    async fn add_account(&self, account: AccountDto) -> Result<AccountDto, ApiError>;

    /// Remove accounts by id.
    async fn remove_accounts(&self, account_ids: &[u64]) -> Result<(), ApiError>;

    /// Update an account.
    async fn update_account(&self, account: AccountDto) -> Result<(), ApiError>;

    /// List every config entry.
    async fn config_list(&self) -> Result<Vec<ConfigEntry>, ApiError>;

    /// Get one config entry.
    async fn config_get(
        &self,
        interface_name: &str,
        key: &str,
    ) -> Result<Option<ConfigEntry>, ApiError>;

    /// Set one config entry.
    async fn config_set(
        &self,
        interface_name: &str,
        key: &str,
        value: Value,
    ) -> Result<(), ApiError>;

    /// Reset one config entry to its default.
    async fn config_reset(&self, interface_name: &str, key: &str) -> Result<(), ApiError>;

    /// System information for `system/getSystemInfos`.
    async fn system_info(&self) -> Result<Value, ApiError>;

    /// Request application restart.
    async fn restart(&self) -> Result<(), ApiError>;

    /// Request application shutdown.
    async fn shutdown(&self) -> Result<(), ApiError>;

    /// Plugin list for `plugins/list`.
    async fn plugins_list(&self) -> Result<Value, ApiError>;

    /// Regex/host descriptors for one plugin or all plugins.
    async fn plugin_regex(&self, plugin_id: Option<&str>) -> Result<Value, ApiError>;

    /// Current event snapshot for `events/subscribe`.
    async fn events_snapshot(&self) -> Result<Value, ApiError>;
}

#[derive(Default)]
struct ListState {
    packages: BTreeMap<u64, PackageDto>,
    links: BTreeMap<u64, LinkDto>,
}

#[derive(Default)]
struct MemoryState {
    downloads: ListState,
    grabber: ListState,
    accounts: BTreeMap<u64, AccountDto>,
    config: BTreeMap<(String, String), ConfigEntry>,
    running: bool,
    restart_requested: bool,
    shutdown_requested: bool,
}

impl MemoryState {
    fn list(&mut self, kind: ListKind) -> &mut ListState {
        match kind {
            ListKind::Downloads => &mut self.downloads,
            ListKind::LinkGrabber => &mut self.grabber,
        }
    }
}

/// Default in-memory backend with two independent lists; used in tests and as a safe fallback.
pub struct MemoryBackend {
    state: Mutex<MemoryState>,
    ids: SeqIdGen,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    /// Creates an empty backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MemoryState::default()),
            ids: SeqIdGen::seeded(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state.lock().expect("memory backend lock poisoned")
    }
}

fn filter_paginate<T>(items: Vec<T>, skip: usize, take: Option<usize>) -> Vec<T> {
    let iter = items.into_iter().skip(skip);
    match take {
        Some(n) => iter.take(n).collect(),
        None => iter.collect(),
    }
}

fn select_links(state: &MemoryState, list: ListKind, query: &QueryOptions) -> Vec<LinkDto> {
    let list_ref = match list {
        ListKind::Downloads => &state.downloads,
        ListKind::LinkGrabber => &state.grabber,
    };
    let mut items: Vec<LinkDto> = list_ref
        .links
        .values()
        .filter(|l| {
            (query.package_ids.is_empty() || query.package_ids.contains(&l.package_id))
                && (query.link_ids.is_empty() || query.link_ids.contains(&l.link_id))
        })
        .cloned()
        .collect();
    items.sort_by_key(|l| l.link_id);
    items
}

#[async_trait]
impl ApiBackend for MemoryBackend {
    async fn query_packages(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<PackageDto>, ApiError> {
        let state = self.lock();
        let list_ref = match list {
            ListKind::Downloads => &state.downloads,
            ListKind::LinkGrabber => &state.grabber,
        };
        let mut items: Vec<PackageDto> = list_ref
            .packages
            .values()
            .filter(|p| query.package_ids.is_empty() || query.package_ids.contains(&p.package_id))
            .cloned()
            .collect();
        items.sort_by_key(|p| p.package_id);
        Ok(filter_paginate(
            items,
            query.start_at.unwrap_or(0) as usize,
            query.max_results.map(|n| n as usize),
        ))
    }

    async fn query_links(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<LinkDto>, ApiError> {
        let state = self.lock();
        let items = select_links(&state, list, query);
        Ok(filter_paginate(
            items,
            query.start_at.unwrap_or(0) as usize,
            query.max_results.map(|n| n as usize),
        ))
    }

    async fn add_links(&self, request: AddLinksRequest) -> Result<Value, ApiError> {
        if request.urls.is_empty() && request.crypted.is_none() {
            return Err(ApiError::bad_request("no links supplied"));
        }
        let mut state = self.lock();
        let package_id = self.ids.next();
        let package_name = request
            .package_name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("package-{package_id}"));
        let urls = if request.urls.is_empty() {
            vec![format!(
                "crypted:{}",
                request.crypted.unwrap_or_default().len()
            )]
        } else {
            request.urls
        };
        let mut link_ids = Vec::new();
        let mut created = Vec::new();
        for url in urls {
            let link_id = self.ids.next();
            link_ids.push(link_id);
            created.push(LinkDto {
                link_id,
                package_id,
                name: url.rsplit('/').next().unwrap_or(&url).to_owned(),
                url,
                status: "QUEUED".to_owned(),
                enabled: true,
                availability: "UNCHECKED".to_owned(),
                extract_status: "NONE".to_owned(),
                ..LinkDto::default()
            });
        }
        let list = state.list(request.destination);
        for link in created {
            list.links.insert(link.link_id, link);
        }
        list.packages.insert(
            package_id,
            PackageDto {
                package_id,
                name: package_name,
                enabled: true,
                eta: -1,
                link_ids: link_ids.clone(),
                ..PackageDto::default()
            },
        );
        if request.autostart {
            state.running = true;
        }
        Ok(json!({ "packageId": package_id, "linkIds": link_ids }))
    }

    async fn remove_links(&self, list: ListKind, link_ids: &[u64]) -> Result<(), ApiError> {
        let mut state = self.lock();
        let list = state.list(list);
        for id in link_ids {
            list.links.remove(id);
        }
        for pkg in list.packages.values_mut() {
            pkg.link_ids.retain(|id| !link_ids.contains(id));
        }
        list.packages.retain(|_, p| !p.link_ids.is_empty());
        Ok(())
    }

    async fn confirm_linkgrabber(&self, request: ConfirmRequest) -> Result<(), ApiError> {
        let mut state = self.lock();
        let all_selected = request.link_ids.is_empty() && request.package_ids.is_empty();
        let selected: Vec<(u64, u64)> = state
            .grabber
            .links
            .values()
            .filter(|l| {
                all_selected
                    || request.link_ids.contains(&l.link_id)
                    || request.package_ids.contains(&l.package_id)
            })
            .map(|l| (l.link_id, l.package_id))
            .collect();
        for (old_link_id, old_package_id) in selected {
            let Some(mut link) = state.grabber.links.remove(&old_link_id) else {
                continue;
            };
            let new_package_id = self.ids.next();
            let new_link_id = self.ids.next();
            let package_name = state
                .grabber
                .packages
                .get(&old_package_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("package-{new_package_id}"));
            link.link_id = new_link_id;
            link.package_id = new_package_id;
            state.downloads.links.insert(new_link_id, link);
            state.downloads.packages.insert(
                new_package_id,
                PackageDto {
                    package_id: new_package_id,
                    name: package_name,
                    enabled: true,
                    eta: -1,
                    link_ids: vec![new_link_id],
                    ..PackageDto::default()
                },
            );
            if let Some(pkg) = state.grabber.packages.get_mut(&old_package_id) {
                pkg.link_ids.retain(|id| *id != old_link_id);
            }
        }
        state.grabber.packages.retain(|_, p| !p.link_ids.is_empty());
        Ok(())
    }

    async fn clear_linkgrabber(&self) -> Result<(), ApiError> {
        let mut state = self.lock();
        state.grabber = ListState::default();
        Ok(())
    }

    async fn start(&self) -> Result<(), ApiError> {
        self.lock().running = true;
        Ok(())
    }

    async fn pause(&self) -> Result<(), ApiError> {
        self.lock().running = false;
        Ok(())
    }

    async fn stop(&self) -> Result<(), ApiError> {
        self.lock().running = false;
        Ok(())
    }

    async fn list_accounts(&self) -> Result<Vec<AccountDto>, ApiError> {
        Ok(self.lock().accounts.values().cloned().collect())
    }

    async fn add_account(&self, mut account: AccountDto) -> Result<AccountDto, ApiError> {
        if account.hoster.is_empty() {
            return Err(ApiError::bad_request("hoster is required"));
        }
        let mut state = self.lock();
        if account.account_id == 0 {
            account.account_id = state.accounts.keys().next_back().copied().unwrap_or(0) + 1;
        }
        state.accounts.insert(account.account_id, account.clone());
        Ok(account)
    }

    async fn remove_accounts(&self, account_ids: &[u64]) -> Result<(), ApiError> {
        let mut state = self.lock();
        for id in account_ids {
            state.accounts.remove(id);
        }
        Ok(())
    }

    async fn update_account(&self, account: AccountDto) -> Result<(), ApiError> {
        let mut state = self.lock();
        if !state.accounts.contains_key(&account.account_id) {
            return Err(ApiError::not_found(
                "ACCOUNT_NOT_FOUND",
                "account not found",
            ));
        }
        state.accounts.insert(account.account_id, account);
        Ok(())
    }

    async fn config_list(&self) -> Result<Vec<ConfigEntry>, ApiError> {
        Ok(self.lock().config.values().cloned().collect())
    }

    async fn config_get(
        &self,
        interface_name: &str,
        key: &str,
    ) -> Result<Option<ConfigEntry>, ApiError> {
        Ok(self
            .lock()
            .config
            .get(&(interface_name.to_owned(), key.to_owned()))
            .cloned())
    }

    async fn config_set(
        &self,
        interface_name: &str,
        key: &str,
        value: Value,
    ) -> Result<(), ApiError> {
        if interface_name.is_empty() || key.is_empty() {
            return Err(ApiError::bad_request("interfaceName and key are required"));
        }
        self.lock().config.insert(
            (interface_name.to_owned(), key.to_owned()),
            ConfigEntry {
                interface_name: interface_name.to_owned(),
                key: key.to_owned(),
                value,
                default_value: None,
            },
        );
        Ok(())
    }

    async fn config_reset(&self, interface_name: &str, key: &str) -> Result<(), ApiError> {
        let mut state = self.lock();
        let Some(entry) = state
            .config
            .get_mut(&(interface_name.to_owned(), key.to_owned()))
        else {
            return Err(ApiError::not_found(
                "CONFIG_KEY_NOT_FOUND",
                "config key not found",
            ));
        };
        if let Some(default) = entry.default_value.clone() {
            entry.value = default;
        }
        Ok(())
    }

    async fn system_info(&self) -> Result<Value, ApiError> {
        let state = self.lock();
        let mut info = rd_core::crate_versions();
        if let Some(obj) = info.as_object_mut() {
            obj.insert("running".to_owned(), json!(state.running));
            obj.insert(
                "restartRequested".to_owned(),
                json!(state.restart_requested),
            );
            obj.insert(
                "shutdownRequested".to_owned(),
                json!(state.shutdown_requested),
            );
        }
        Ok(info)
    }

    async fn restart(&self) -> Result<(), ApiError> {
        self.lock().restart_requested = true;
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), ApiError> {
        self.lock().shutdown_requested = true;
        Ok(())
    }

    async fn plugins_list(&self) -> Result<Value, ApiError> {
        Ok(json!({ "plugins": [] }))
    }

    async fn plugin_regex(&self, plugin_id: Option<&str>) -> Result<Value, ApiError> {
        Ok(json!({ "pluginId": plugin_id, "regexes": [] }))
    }

    async fn events_snapshot(&self) -> Result<Value, ApiError> {
        Ok(json!({ "sequence": 0, "events": [] }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn add_and_query_links_paginates() {
        let backend = MemoryBackend::new();
        backend
            .add_links(AddLinksRequest {
                urls: vec![
                    "http://a/1".to_owned(),
                    "http://a/2".to_owned(),
                    "http://a/3".to_owned(),
                ],
                package_name: Some("pkg".to_owned()),
                source: "test".to_owned(),
                destination: ListKind::LinkGrabber,
                ..AddLinksRequest::default()
            })
            .await
            .expect("add links");
        let page = backend
            .query_links(
                ListKind::LinkGrabber,
                &QueryOptions {
                    start_at: Some(1),
                    max_results: Some(1),
                    ..QueryOptions::default()
                },
            )
            .await
            .expect("query");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].url, "http://a/2");
    }

    #[tokio::test]
    async fn confirm_moves_links_to_downloads() {
        let backend = MemoryBackend::new();
        backend
            .add_links(AddLinksRequest {
                urls: vec!["http://a/1".to_owned()],
                source: "test".to_owned(),
                destination: ListKind::LinkGrabber,
                ..AddLinksRequest::default()
            })
            .await
            .expect("add");
        backend
            .confirm_linkgrabber(ConfirmRequest::default())
            .await
            .expect("confirm");
        let downloads = backend
            .query_links(ListKind::Downloads, &QueryOptions::default())
            .await
            .expect("query");
        assert_eq!(downloads.len(), 1);
        assert_eq!(downloads[0].status, "QUEUED");
    }
}
