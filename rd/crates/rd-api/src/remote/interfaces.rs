//! Explicit RemoteAPI namespace/method routing table.

use serde_json::{json, Map, Value};

use crate::backend::{AccountDto, ApiBackend, LinkDto, ListKind, PackageDto, QueryOptions};
use crate::config::AuthScopes;
use crate::error::ApiError;
use crate::remote::params::Params;

fn require_scopes(scopes: AuthScopes, required: AuthScopes) -> Result<(), ApiError> {
    if scopes.contains(required) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "FORBIDDEN_SCOPE",
            "token lacks required scope",
        ))
    }
}

fn project_link(link: LinkDto, query: &QueryOptions) -> Value {
    let mut map = Map::new();
    map.insert("uuid".to_owned(), json!(link.link_id));
    map.insert("linkId".to_owned(), json!(link.link_id));
    map.insert("packageId".to_owned(), json!(link.package_id));
    map.insert("name".to_owned(), json!(link.name));
    if query.url.unwrap_or(true) {
        map.insert("url".to_owned(), json!(link.url));
    }
    if query.bytes_loaded.unwrap_or(true) {
        map.insert("bytesLoaded".to_owned(), json!(link.bytes_loaded));
    }
    if query.size.unwrap_or(true) {
        map.insert("size".to_owned(), json!(link.size));
    }
    if query.speed.unwrap_or(true) {
        map.insert("speed".to_owned(), json!(link.speed));
    }
    if query.status.unwrap_or(true) {
        map.insert("status".to_owned(), json!(link.status));
    }
    if query.enabled.unwrap_or(true) {
        map.insert("enabled".to_owned(), json!(link.enabled));
    }
    if query.finished.unwrap_or(true) {
        map.insert("finished".to_owned(), json!(link.finished));
    }
    if query.availability.unwrap_or(true) {
        map.insert("availability".to_owned(), json!(link.availability));
    }
    if query.extract_status.unwrap_or(true) {
        map.insert("extractStatus".to_owned(), json!(link.extract_status));
    }
    Value::Object(map)
}

fn project_package(pkg: PackageDto) -> Value {
    json!({
        "uuid": pkg.package_id,
        "packageId": pkg.package_id,
        "name": pkg.name,
        "enabled": pkg.enabled,
        "bytesLoaded": pkg.bytes_loaded,
        "bytesTotal": pkg.bytes_total,
        "speed": pkg.speed,
        "eta": pkg.eta,
        "linkIds": pkg.link_ids,
    })
}

fn parse_account(params: &Params) -> Result<AccountDto, ApiError> {
    let Some(hoster) = params.get("hoster").filter(|s| !s.trim().is_empty()) else {
        return Err(ApiError::bad_request("hoster is required"));
    };
    Ok(AccountDto {
        account_id: params
            .get("accountId")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        hoster,
        username: params.get("username").unwrap_or_default(),
        account_type: params
            .get("accountType")
            .unwrap_or_else(|| "PREMIUM".to_owned()),
        enabled: params.bool_flag("enabled").unwrap_or(true),
        valid: params.bool_flag("valid").unwrap_or(false),
        traffic_left: params
            .get("trafficLeft")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1),
        traffic_max: params
            .get("trafficMax")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1),
        valid_until: params
            .get("validUntil")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1),
        error: params.get("error"),
    })
}

/// Dispatches one RemoteAPI call against the backend.
///
/// # Errors
/// Returns 403 for missing scope, 404 for unknown namespace/method, 400 for bad
/// parameters, and propagates backend errors.
pub async fn dispatch(
    backend: &dyn ApiBackend,
    device_id: &str,
    namespace: &str,
    method: &str,
    params: &Params,
    scopes: AuthScopes,
) -> Result<Value, ApiError> {
    match (namespace, method) {
        ("myjd", "version") => Ok(rd_core::crate_versions()),
        ("myjd", "deviceId") => Ok(json!({ "deviceId": device_id })),
        ("myjd", "connect") => Err(ApiError::not_implemented(
            "myjd cloud connection is not configured",
        )),

        ("downloadsV2", "queryLinks") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let query = params.query_options();
            let links = backend.query_links(ListKind::Downloads, &query).await?;
            Ok(Value::Array(
                links.into_iter().map(|l| project_link(l, &query)).collect(),
            ))
        }
        ("downloadsV2", "queryPackages") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let query = params.query_options();
            let packages = backend.query_packages(ListKind::Downloads, &query).await?;
            Ok(Value::Array(
                packages.into_iter().map(project_package).collect(),
            ))
        }
        ("downloadsV2", "addLinks") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            let req = params.add_links_request("api", ListKind::Downloads)?;
            backend.add_links(req).await
        }
        ("downloadsV2", "removeLinks") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend
                .remove_links(ListKind::Downloads, &params.u64_list("linkIds"))
                .await?;
            Ok(Value::Bool(true))
        }
        ("downloadsV2", "start") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend.start().await?;
            Ok(Value::Bool(true))
        }
        ("downloadsV2", "pause") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend.pause().await?;
            Ok(Value::Bool(true))
        }
        ("downloadsV2", "stop") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend.stop().await?;
            Ok(Value::Bool(true))
        }

        ("linkgrabberV2", "queryLinks") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let query = params.query_options();
            let links = backend.query_links(ListKind::LinkGrabber, &query).await?;
            Ok(Value::Array(
                links.into_iter().map(|l| project_link(l, &query)).collect(),
            ))
        }
        ("linkgrabberV2", "queryPackages") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let query = params.query_options();
            let packages = backend
                .query_packages(ListKind::LinkGrabber, &query)
                .await?;
            Ok(Value::Array(
                packages.into_iter().map(project_package).collect(),
            ))
        }
        ("linkgrabberV2", "addLinks") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            let req = params.add_links_request("api", ListKind::LinkGrabber)?;
            backend.add_links(req).await
        }
        ("linkgrabberV2", "removeLinks") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend
                .remove_links(ListKind::LinkGrabber, &params.u64_list("linkIds"))
                .await?;
            Ok(Value::Bool(true))
        }
        ("linkgrabberV2", "confirm") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend
                .confirm_linkgrabber(params.confirm_request())
                .await?;
            Ok(Value::Bool(true))
        }
        ("linkgrabberV2", "clear") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            backend.clear_linkgrabber().await?;
            Ok(Value::Bool(true))
        }

        ("accountsV2", "listAccounts") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let accounts = backend.list_accounts().await?;
            Ok(serde_json::to_value(accounts).unwrap_or(Value::Array(Vec::new())))
        }
        ("accountsV2", "addAccount") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            let account = parse_account(params)?;
            let created = backend.add_account(account).await?;
            Ok(serde_json::to_value(created).unwrap_or(Value::Null))
        }
        ("accountsV2", "removeAccount") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            let ids = params.u64_list("accountIds");
            let ids = if ids.is_empty() {
                params.u64_list("ids")
            } else {
                ids
            };
            backend.remove_accounts(&ids).await?;
            Ok(Value::Bool(true))
        }
        ("accountsV2", "updateAccount") => {
            require_scopes(scopes, AuthScopes::WRITE)?;
            let account = parse_account(params)?;
            backend.update_account(account).await?;
            Ok(Value::Bool(true))
        }

        ("config", "list" | "query") => {
            require_scopes(scopes, AuthScopes::CONFIG)?;
            let entries = backend.config_list().await?;
            Ok(serde_json::to_value(entries).unwrap_or(Value::Array(Vec::new())))
        }
        ("config", "get") => {
            require_scopes(scopes, AuthScopes::CONFIG)?;
            let interface = params
                .get("interfaceName")
                .or_else(|| params.get("namespace"))
                .unwrap_or_default();
            let key = params.get("key").unwrap_or_default();
            match backend.config_get(&interface, &key).await? {
                Some(entry) => Ok(serde_json::to_value(entry).unwrap_or(Value::Null)),
                None => Err(ApiError::not_found(
                    "CONFIG_KEY_NOT_FOUND",
                    "config key not found",
                )),
            }
        }
        ("config", "set") => {
            require_scopes(scopes, AuthScopes::CONFIG)?;
            let interface = params
                .get("interfaceName")
                .or_else(|| params.get("namespace"))
                .unwrap_or_default();
            let key = params.get("key").unwrap_or_default();
            let value = params
                .json_value("value")
                .ok_or_else(|| ApiError::bad_request("value is required"))?;
            backend.config_set(&interface, &key, value).await?;
            Ok(Value::Bool(true))
        }
        ("config", "reset") => {
            require_scopes(scopes, AuthScopes::CONFIG)?;
            let interface = params
                .get("interfaceName")
                .or_else(|| params.get("namespace"))
                .unwrap_or_default();
            let key = params.get("key").unwrap_or_default();
            backend.config_reset(&interface, &key).await?;
            Ok(Value::Bool(true))
        }

        ("system", "getSystemInfos") => {
            require_scopes(scopes, AuthScopes::READ)?;
            backend.system_info().await
        }
        ("system", "restart") => {
            require_scopes(scopes, AuthScopes::SYSTEM)?;
            backend.restart().await?;
            Ok(Value::Bool(true))
        }
        ("system", "shutdown") => {
            require_scopes(scopes, AuthScopes::SYSTEM)?;
            backend.shutdown().await?;
            Ok(Value::Bool(true))
        }

        ("plugins", "list" | "query") => {
            require_scopes(scopes, AuthScopes::READ)?;
            backend.plugins_list().await
        }
        ("plugins", "getPluginRegex") => {
            require_scopes(scopes, AuthScopes::READ)?;
            let plugin_id = params.get("pluginId").or_else(|| params.get("url"));
            backend.plugin_regex(plugin_id.as_deref()).await
        }

        ("events", "subscribe") => {
            require_scopes(scopes, AuthScopes::READ)?;
            backend.events_snapshot().await
        }

        (ns, _) if !KNOWN_NAMESPACES.contains(&ns) => Err(ApiError::not_found(
            "UNKNOWN_NAMESPACE",
            format!("unknown namespace: {ns}"),
        )),
        (ns, m) => Err(ApiError::not_found(
            "UNKNOWN_METHOD",
            format!("unknown method: {ns}/{m}"),
        )),
    }
}

/// Namespaces registered by this server (routing table is explicit).
pub const KNOWN_NAMESPACES: &[&str] = &[
    "myjd",
    "downloadsV2",
    "linkgrabberV2",
    "accountsV2",
    "config",
    "system",
    "plugins",
    "events",
];
