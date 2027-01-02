//! `rd_api::ApiBackend` adapter over the live host services (M0 wiring; API surface lands in M3).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use rd_api::backend::{AccountDto, ConfigEntry, LinkDto, PackageDto};
use rd_api::{AddLinksRequest, ApiBackend, ApiError, ConfirmRequest, ListKind, QueryOptions};
use rd_core::{
    AccountError, Availability, CrawledLink, DownloadLink, IdGen, LinkOrigin, PackageId,
};
use serde_json::{json, Value};

use crate::builder::HostInner;

/// Adapter exposing host handles to the local RemoteAPI and CNL2 router.
pub(crate) struct HostBackend {
    inner: Arc<HostInner>,
}

impl HostBackend {
    #[must_use]
    pub(crate) fn new(inner: Arc<HostInner>) -> Self {
        Self { inner }
    }
}

fn paginate<T>(items: Vec<T>, query: &QueryOptions) -> Vec<T> {
    let iter = items.into_iter().skip(query.start_at.unwrap_or(0) as usize);
    match query.max_results {
        Some(max) => iter.take(max as usize).collect(),
        None => iter.collect(),
    }
}

fn availability_label(availability: Availability) -> String {
    format!("{availability:?}").to_ascii_uppercase()
}

fn download_link_dto(link: &DownloadLink) -> LinkDto {
    let status = if let Some(state) = link.final_state {
        format!("{state:?}").to_ascii_uppercase()
    } else if link.bytes_loaded > 0 {
        "RUNNING".to_string()
    } else {
        "QUEUED".to_string()
    };
    LinkDto {
        link_id: link.id.0,
        package_id: link.package_id.0,
        url: link.url.clone(),
        name: link.name.clone(),
        size: link.size.unwrap_or(0).max(0) as u64,
        bytes_loaded: link.bytes_loaded.max(0) as u64,
        speed: 0,
        status,
        enabled: link.enabled,
        finished: link.final_state.is_some(),
        availability: availability_label(link.availability),
        extract_status: link
            .extraction_status
            .map(|s| format!("{s:?}").to_ascii_uppercase())
            .unwrap_or_else(|| "NONE".to_string()),
    }
}

#[async_trait]
impl ApiBackend for HostBackend {
    async fn query_packages(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<PackageDto>, ApiError> {
        let packages = match list {
            ListKind::Downloads => {
                let snapshot = self.inner.engine.snapshot();
                snapshot
                    .packages
                    .iter()
                    .filter(|pkg| {
                        query.package_ids.is_empty() || query.package_ids.contains(&pkg.id.0)
                    })
                    .map(|pkg| {
                        let links = snapshot.links_in_package(pkg.id);
                        PackageDto {
                            package_id: pkg.id.0,
                            name: pkg.name.clone(),
                            enabled: pkg.enabled,
                            bytes_loaded: links.iter().map(|l| l.bytes_loaded.max(0) as u64).sum(),
                            bytes_total: links
                                .iter()
                                .filter_map(|l| l.size.filter(|s| *s > 0))
                                .map(|s| s as u64)
                                .sum(),
                            speed: 0,
                            eta: -1,
                            link_ids: links.iter().map(|l| l.id.0).collect(),
                        }
                    })
                    .collect()
            }
            ListKind::LinkGrabber => {
                let snapshot = self.inner.crawler.snapshot();
                let mut by_package: HashMap<PackageId, Vec<&CrawledLink>> = HashMap::new();
                for link in &snapshot.links {
                    if let Some(package_id) = link.package_id {
                        by_package.entry(package_id).or_default().push(link);
                    }
                }
                snapshot
                    .packages
                    .iter()
                    .filter(|pkg| {
                        query.package_ids.is_empty() || query.package_ids.contains(&pkg.id.0)
                    })
                    .map(|pkg| {
                        let links = by_package.get(&pkg.id).map(Vec::as_slice).unwrap_or(&[]);
                        PackageDto {
                            package_id: pkg.id.0,
                            name: pkg.name.clone(),
                            enabled: pkg.enabled,
                            bytes_loaded: 0,
                            bytes_total: links
                                .iter()
                                .filter_map(|l| l.size.filter(|s| *s > 0))
                                .map(|s| s as u64)
                                .sum(),
                            speed: 0,
                            eta: -1,
                            link_ids: links.iter().map(|l| l.id.0).collect(),
                        }
                    })
                    .collect()
            }
        };
        Ok(paginate(packages, query))
    }

    async fn query_links(
        &self,
        list: ListKind,
        query: &QueryOptions,
    ) -> Result<Vec<LinkDto>, ApiError> {
        let links = match list {
            ListKind::Downloads => {
                let snapshot = self.inner.engine.snapshot();
                snapshot
                    .ordered_links()
                    .into_iter()
                    .filter(|link| {
                        (query.package_ids.is_empty()
                            || query.package_ids.contains(&link.package_id.0))
                            && (query.link_ids.is_empty() || query.link_ids.contains(&link.id.0))
                    })
                    .map(download_link_dto)
                    .collect()
            }
            ListKind::LinkGrabber => {
                let snapshot = self.inner.crawler.snapshot();
                snapshot
                    .links
                    .iter()
                    .filter(|link| {
                        let package_ok = query.package_ids.is_empty()
                            || link
                                .package_id
                                .is_some_and(|pid| query.package_ids.contains(&pid.0));
                        package_ok
                            && (query.link_ids.is_empty() || query.link_ids.contains(&link.id.0))
                    })
                    .map(|link| LinkDto {
                        link_id: link.id.0,
                        package_id: link.package_id.map(|p| p.0).unwrap_or(0),
                        url: link.url.clone(),
                        name: link.name.clone(),
                        size: link.size.unwrap_or(0).max(0) as u64,
                        bytes_loaded: 0,
                        speed: 0,
                        status: if link.enabled { "QUEUED" } else { "DISABLED" }.to_string(),
                        enabled: link.enabled,
                        finished: false,
                        availability: availability_label(link.availability),
                        extract_status: "NONE".to_string(),
                    })
                    .collect()
            }
        };
        Ok(paginate(links, query))
    }

    async fn add_links(&self, request: AddLinksRequest) -> Result<Value, ApiError> {
        if request.urls.is_empty() && request.crypted.is_none() {
            return Err(ApiError::bad_request("no links supplied"));
        }
        if request.crypted.is_some() {
            return Err(ApiError::not_implemented(
                "crypted container payloads are not wired yet",
            ));
        }
        let origin = match request.source.as_str() {
            "cnl2" | "cnl" => LinkOrigin::Cnl,
            "flashgot" => LinkOrigin::FlashGot,
            "myjd" => LinkOrigin::MyJd,
            "start" => LinkOrigin::StartParameter,
            _ => LinkOrigin::AddLinksDialog,
        };
        let link_ids = match request.destination {
            ListKind::LinkGrabber => {
                let mut job = rd_core::domain::LinkCollectingJob::new(
                    self.inner.ids.next_job(),
                    origin,
                    request.urls.join("\n"),
                    rd_core::Clock::now_ms(self.inner.clock.as_ref()),
                );
                job.package_name = request.package_name.clone();
                if request.autostart {
                    job.auto_confirm = Some(true);
                    job.auto_start = Some(true);
                }
                self.inner
                    .crawler
                    .add_job(job)
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                Vec::new()
            }
            ListKind::Downloads => {
                let package_id = self
                    .inner
                    .engine
                    .add_package(rd_engine::NewPackage {
                        name: request
                            .package_name
                            .clone()
                            .filter(|n| !n.trim().is_empty())
                            .unwrap_or_else(|| "Package".to_string()),
                        download_folder: None,
                        priority: None,
                        enabled: None,
                    })
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                let links = request
                    .urls
                    .iter()
                    .map(|url| rd_engine::NewLink {
                        url: url.clone(),
                        name: None,
                        plugin_id: None,
                        hoster: None,
                        size: None,
                        final_filename: None,
                        priority: None,
                        enabled: None,
                    })
                    .collect();
                let result = self
                    .inner
                    .engine
                    .add_links(rd_engine::AddLinks {
                        package_id: Some(package_id),
                        package: None,
                        links,
                    })
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if request.autostart {
                    self.inner
                        .engine
                        .start()
                        .await
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                }
                result.link_ids.iter().map(|id| id.0).collect()
            }
        };
        Ok(json!({ "packageId": 0, "linkIds": link_ids }))
    }

    async fn remove_links(&self, list: ListKind, link_ids: &[u64]) -> Result<(), ApiError> {
        let ids: Vec<_> = link_ids.iter().map(|id| rd_core::LinkId(*id)).collect();
        match list {
            ListKind::Downloads => self
                .inner
                .engine
                .remove_links(ids)
                .await
                .map_err(|e| ApiError::internal(e.to_string())),
            ListKind::LinkGrabber => self
                .inner
                .crawler
                .remove_links(ids)
                .await
                .map_err(|e| ApiError::internal(e.to_string())),
        }
    }

    async fn confirm_linkgrabber(&self, request: ConfirmRequest) -> Result<(), ApiError> {
        let ids = if !request.link_ids.is_empty() {
            request
                .link_ids
                .iter()
                .map(|id| rd_core::LinkId(*id))
                .collect()
        } else if !request.package_ids.is_empty() {
            let snapshot = self.inner.crawler.snapshot();
            snapshot
                .links
                .iter()
                .filter(|link| {
                    link.package_id
                        .is_some_and(|pid| request.package_ids.contains(&pid.0))
                })
                .map(|link| link.id)
                .collect()
        } else {
            Vec::new()
        };
        self.inner
            .confirm_crawl(ids)
            .await
            .map(|_| ())
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn clear_linkgrabber(&self) -> Result<(), ApiError> {
        self.inner
            .crawler
            .clear()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn start(&self) -> Result<(), ApiError> {
        self.inner
            .start_downloads()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn pause(&self) -> Result<(), ApiError> {
        self.inner
            .pause_downloads()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn stop(&self) -> Result<(), ApiError> {
        self.inner
            .stop_downloads()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn list_accounts(&self) -> Result<Vec<AccountDto>, ApiError> {
        let snapshot = self.inner.accounts.snapshot();
        Ok(snapshot
            .accounts
            .into_iter()
            .map(|account| AccountDto {
                account_id: account.id.0,
                hoster: account.hoster,
                username: account.user,
                account_type: format!("{:?}", account.account_type).to_ascii_uppercase(),
                enabled: account.enabled,
                valid: account.enabled && account.error == AccountError::None,
                traffic_left: account.traffic_left.unwrap_or(-1),
                traffic_max: account.traffic_max.unwrap_or(-1),
                valid_until: account.valid_until.unwrap_or(-1),
                error: account.error_string,
            })
            .collect())
    }

    async fn add_account(&self, account: AccountDto) -> Result<AccountDto, ApiError> {
        if account.hoster.trim().is_empty() || account.username.trim().is_empty() {
            return Err(ApiError::bad_request("hoster and username are required"));
        }
        let id = self
            .inner
            .accounts
            .add_account(&account.hoster, &account.username, "")
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(AccountDto {
            account_id: id.0,
            hoster: account.hoster,
            username: account.username,
            account_type: "UNKNOWN".to_string(),
            enabled: true,
            valid: false,
            traffic_left: -1,
            traffic_max: -1,
            valid_until: -1,
            error: None,
        })
    }

    async fn remove_accounts(&self, account_ids: &[u64]) -> Result<(), ApiError> {
        let ids: Vec<_> = account_ids
            .iter()
            .map(|id| rd_core::AccountId(*id))
            .collect();
        self.inner
            .accounts
            .remove_accounts(ids)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn update_account(&self, account: AccountDto) -> Result<(), ApiError> {
        let id = rd_core::AccountId(account.account_id);
        let exists = self
            .inner
            .accounts
            .snapshot()
            .accounts
            .iter()
            .any(|candidate| candidate.id == id);
        if !exists {
            return Err(ApiError::not_found(
                "ACCOUNT_NOT_FOUND",
                "account not found",
            ));
        }
        self.inner
            .accounts
            .set_enabled(vec![id], account.enabled)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    async fn config_list(&self) -> Result<Vec<ConfigEntry>, ApiError> {
        Ok(rd_config::advanced::list(&self.inner.config)
            .into_iter()
            .map(|entry| ConfigEntry {
                interface_name: entry.namespace,
                key: entry.key,
                value: entry.current,
                default_value: Some(entry.default),
            })
            .collect())
    }

    async fn config_get(
        &self,
        interface_name: &str,
        key: &str,
    ) -> Result<Option<ConfigEntry>, ApiError> {
        match rd_config::advanced::get(&self.inner.config, interface_name, key) {
            Ok(entry) => Ok(Some(ConfigEntry {
                interface_name: entry.namespace,
                key: entry.key,
                value: entry.current,
                default_value: Some(entry.default),
            })),
            Err(rd_config::ConfigError::UnknownKey(_)) => Ok(None),
            Err(err) => Err(ApiError::bad_request(err.to_string())),
        }
    }

    async fn config_set(
        &self,
        interface_name: &str,
        key: &str,
        value: Value,
    ) -> Result<(), ApiError> {
        rd_config::advanced::set(&self.inner.config, interface_name, key, value)
            .map(|_| ())
            .map_err(|err| ApiError::bad_request(err.to_string()))
    }

    async fn config_reset(&self, interface_name: &str, key: &str) -> Result<(), ApiError> {
        rd_config::advanced::reset(&self.inner.config, interface_name, key)
            .map(|_| ())
            .map_err(|err| ApiError::bad_request(err.to_string()))
    }

    async fn system_info(&self) -> Result<Value, ApiError> {
        let mut info = crate::builder::crate_versions();
        if let Some(object) = info.as_object_mut() {
            object.insert("running".to_string(), json!(true));
            object.insert("home".to_string(), json!(self.inner.paths.home()));
            object.insert(
                "shutdownRequested".to_string(),
                json!(self.inner.shutdown_token.is_cancelled()),
            );
        }
        Ok(info)
    }

    async fn restart(&self) -> Result<(), ApiError> {
        Err(ApiError::not_implemented(
            "restart is not supported by this host",
        ))
    }

    async fn shutdown(&self) -> Result<(), ApiError> {
        self.inner.shutdown_token.cancel();
        Ok(())
    }

    async fn plugins_list(&self) -> Result<Value, ApiError> {
        let descriptors = self.inner.registry.descriptors();
        let plugins: Vec<Value> = descriptors
            .iter()
            .map(|descriptor| {
                json!({
                    "id": descriptor.id.as_str(),
                    "kind": format!("{:?}", descriptor.kind).to_ascii_lowercase(),
                    "name": descriptor.manifest.name,
                    "version": descriptor.manifest.version,
                    "enabled": descriptor.enabled,
                    "active": descriptor.is_active(),
                })
            })
            .collect();
        Ok(json!({ "plugins": plugins }))
    }

    async fn plugin_regex(&self, plugin_id: Option<&str>) -> Result<Value, ApiError> {
        let descriptors = self.inner.registry.descriptors();
        let regexes: Vec<Value> = descriptors
            .iter()
            .filter(|descriptor| plugin_id.is_none_or(|id| descriptor.id.as_str() == id))
            .map(|descriptor| {
                json!({
                    "id": descriptor.id.as_str(),
                    "hosts": descriptor.manifest.hosts,
                    "urlPatterns": descriptor.manifest.url_patterns,
                })
            })
            .collect();
        Ok(json!({ "pluginId": plugin_id, "regexes": regexes }))
    }

    async fn events_snapshot(&self) -> Result<Value, ApiError> {
        let topics = rd_core::topics::DOWNLOADS_PROGRESS;
        Ok(json!({
            "sequence": 0,
            "events": [],
            "topics": [
                topics,
                rd_core::topics::DOWNLOADS_LIST_CHANGED,
                rd_core::topics::LINKGRABBER_LIST_CHANGED,
                rd_core::topics::ACCOUNTS_CHANGED,
                rd_core::topics::CONFIG_CHANGED,
            ],
        }))
    }
}
