//! Config service: in-memory snapshots, validation, change watch, and
//! deferred atomic persistence.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::watch;

use crate::error::ConfigError;
use crate::paths::AppPaths;
use crate::registry::{self, ConfigKey, ConfigValueType};
use crate::store::{self, NamespaceData};

/// Minimum coalescing delay before a dirty namespace is written.
pub const MIN_FLUSH_DELAY: Duration = Duration::from_millis(500);
/// Maximum delay before a dirty namespace must be written under churn.
pub const MAX_FLUSH_DELAY: Duration = Duration::from_secs(5);

/// Result of a configuration mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// Value changed and persistence was scheduled.
    Changed,
    /// Value already equaled the requested value; nothing written.
    Unchanged,
    /// Value changed and is read by its consumer only after restart.
    RequiresRestart,
}

/// Values and preserved unknown keys for one namespace.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NamespaceSnapshot {
    /// Effective values (stored values with registered defaults filled in).
    pub values: BTreeMap<String, Value>,
    /// Keys preserved from the file that are not registered.
    pub unknown: BTreeMap<String, Value>,
}

/// Immutable snapshot of all namespaces at a version.
#[derive(Debug, Clone, Default)]
pub struct ConfigSnapshot {
    /// Monotonic version, bumped on every change.
    pub version: u64,
    /// Namespace snapshots keyed by namespace name.
    pub namespaces: BTreeMap<String, NamespaceSnapshot>,
}

struct ServiceState {
    version: u64,
    namespaces: BTreeMap<String, NamespaceData>,
}

#[derive(Clone, Copy)]
struct PendingDirty {
    first_dirty: Instant,
    last_dirty: Instant,
}

#[derive(Default)]
struct DirtyState {
    pending: BTreeMap<String, PendingDirty>,
}

struct Inner {
    paths: AppPaths,
    state: RwLock<ServiceState>,
    version_tx: watch::Sender<u64>,
    dirty: Mutex<DirtyState>,
    dirty_cv: Condvar,
    write_lock: Mutex<()>,
    min_delay: Duration,
    max_delay: Duration,
    omit_defaults: AtomicBool,
    shutting_down: AtomicBool,
}

impl Inner {
    fn mark_dirty(&self, namespace: &str) {
        let now = Instant::now();
        {
            let mut dirty = self.dirty.lock().expect("config dirty lock poisoned");
            match dirty.pending.get_mut(namespace) {
                Some(entry) => entry.last_dirty = now,
                None => {
                    dirty.pending.insert(
                        namespace.to_owned(),
                        PendingDirty {
                            first_dirty: now,
                            last_dirty: now,
                        },
                    );
                }
            }
        }
        self.dirty_cv.notify_all();
    }

    fn drain_pending(&self) -> Vec<String> {
        let mut dirty = self.dirty.lock().expect("config dirty lock poisoned");
        std::mem::take(&mut dirty.pending).into_keys().collect()
    }

    fn write_one(&self, namespace: &str) -> Result<(), ConfigError> {
        let _write_guard = self.write_lock.lock().expect("config write lock poisoned");
        let path = store::namespace_file(&self.paths, namespace);
        let data = {
            let state = self.state.read().expect("config state lock poisoned");
            state.namespaces.get(namespace).cloned().unwrap_or_default()
        };
        let omit = self.omit_defaults.load(Ordering::Relaxed);
        store::write_namespace(namespace, &path, &data, omit)
    }

    fn flush_pending(&self) -> Result<(), ConfigError> {
        let namespaces = self.drain_pending();
        let mut first_error = None;
        for namespace in namespaces {
            if let Err(err) = self.write_one(&namespace) {
                self.mark_dirty(&namespace);
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Configuration service. Open with [`ConfigService::open`], read typed keys
/// with [`ConfigService::get_key`], write with [`ConfigService::set`] or
/// [`ConfigService::set_key`]. Dirty namespaces persist after 500 ms with a
/// 5 s cap; [`ConfigService::flush`] and drop flush synchronously.
pub struct ConfigService {
    inner: Arc<Inner>,
    writer: Option<JoinHandle<()>>,
}

impl ConfigService {
    /// Opens the configuration under `paths`, loading every registered
    /// namespace file.
    pub fn open(paths: AppPaths) -> Result<Self, ConfigError> {
        Self::open_with_delays(paths, MIN_FLUSH_DELAY, MAX_FLUSH_DELAY)
    }

    /// Opens configuration with custom deferred-write delays (tests,
    /// embedding).
    pub fn open_with_delays(
        paths: AppPaths,
        min_delay: Duration,
        max_delay: Duration,
    ) -> Result<Self, ConfigError> {
        paths.ensure_dirs()?;
        let mut namespaces = BTreeMap::new();
        for namespace in registry::namespaces() {
            let path = store::namespace_file(&paths, namespace);
            let data = store::read_namespace(namespace, &path)?;
            namespaces.insert(namespace.to_owned(), data);
        }
        let (version_tx, _rx) = watch::channel(0u64);
        let inner = Arc::new(Inner {
            paths,
            state: RwLock::new(ServiceState {
                version: 0,
                namespaces,
            }),
            version_tx,
            dirty: Mutex::new(DirtyState::default()),
            dirty_cv: Condvar::new(),
            write_lock: Mutex::new(()),
            min_delay,
            max_delay,
            omit_defaults: AtomicBool::new(true),
            shutting_down: AtomicBool::new(false),
        });
        let writer = spawn_writer(&inner)?;
        Ok(Self {
            inner,
            writer: Some(writer),
        })
    }

    /// Raw effective value for a registered key (`None` when unregistered).
    #[must_use]
    pub fn get(&self, namespace: &str, key: &str) -> Option<Value> {
        let def = registry::lookup(namespace, key)?;
        let state = self.inner.state.read().expect("config state lock poisoned");
        state
            .namespaces
            .get(namespace)
            .and_then(|data| data.values.get(key))
            .cloned()
            .or_else(|| Some(def.default_json()))
    }

    /// Deserializes the effective value for a registered key.
    pub fn get_typed<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<T>, ConfigError> {
        let Some(value) = self.get(namespace, key) else {
            return Ok(None);
        };
        serde_json::from_value(value)
            .map(Some)
            .map_err(|err| ConfigError::Invalid {
                key: format!("{namespace}.{key}"),
                reason: err.to_string(),
            })
    }

    /// Typed accessor for a registry key; falls back to the key default.
    #[must_use]
    pub fn get_key<T: ConfigValueType>(&self, key: &ConfigKey<T>) -> T {
        self.get(key.namespace, key.key)
            .and_then(|value| serde_json::from_value::<T>(value).ok())
            .unwrap_or_else(|| key.default_value())
    }

    pub fn set_key<T: ConfigValueType>(
        &self,
        key: &ConfigKey<T>,
        value: T,
    ) -> Result<ChangeOutcome, ConfigError> {
        let raw = serde_json::to_value(value).map_err(|err| ConfigError::Invalid {
            key: key.id(),
            reason: err.to_string(),
        })?;
        self.set(key.namespace, key.key, raw)
    }

    /// Validates and sets a registered key. Rejects unknown keys and
    /// out-of-range values without writing anything.
    pub fn set(
        &self,
        namespace: &str,
        key: &str,
        value: Value,
    ) -> Result<ChangeOutcome, ConfigError> {
        let Some(def) = registry::lookup(namespace, key) else {
            return Err(if registry::is_namespace(namespace) {
                ConfigError::UnknownKey(format!("{namespace}.{key}"))
            } else {
                ConfigError::Namespace(namespace.to_owned())
            });
        };
        let valid = def
            .validate_json(&value)
            .map_err(|err| ConfigError::Invalid {
                key: def.id(),
                reason: err.to_string(),
            })?;
        let default = def.default_json();
        let outcome = {
            let mut state = self
                .inner
                .state
                .write()
                .expect("config state lock poisoned");
            let data = match state.namespaces.get_mut(namespace) {
                Some(data) => data,
                None => state.namespaces.entry(namespace.to_owned()).or_default(),
            };
            let changed = if valid == default {
                data.values.remove(key).is_some()
            } else {
                match data.values.get(key) {
                    Some(old) if *old == valid => false,
                    _ => {
                        data.values.insert(key.to_owned(), valid.clone());
                        data.unknown.remove(key);
                        true
                    }
                }
            };
            if changed {
                state.version += 1;
                let version = state.version;
                let _ = self.inner.version_tx.send(version);
            }
            changed
        };
        if !outcome {
            return Ok(ChangeOutcome::Unchanged);
        }
        self.inner.mark_dirty(namespace);
        if def.requires_restart() {
            Ok(ChangeOutcome::RequiresRestart)
        } else {
            Ok(ChangeOutcome::Changed)
        }
    }

    /// Removes the stored value of a registered key, reverting to its default.
    pub fn reset(&self, namespace: &str, key: &str) -> Result<ChangeOutcome, ConfigError> {
        let Some(def) = registry::lookup(namespace, key) else {
            return Err(if registry::is_namespace(namespace) {
                ConfigError::UnknownKey(format!("{namespace}.{key}"))
            } else {
                ConfigError::Namespace(namespace.to_owned())
            });
        };
        let changed = {
            let mut state = self
                .inner
                .state
                .write()
                .expect("config state lock poisoned");
            let removed = state
                .namespaces
                .get_mut(namespace)
                .and_then(|data| data.values.remove(key))
                .is_some();
            if removed {
                state.version += 1;
                let version = state.version;
                let _ = self.inner.version_tx.send(version);
            }
            removed
        };
        if !changed {
            return Ok(ChangeOutcome::Unchanged);
        }
        self.inner.mark_dirty(namespace);
        if def.requires_restart() {
            Ok(ChangeOutcome::RequiresRestart)
        } else {
            Ok(ChangeOutcome::Changed)
        }
    }

    pub fn reset_key<T: ConfigValueType>(
        &self,
        key: &ConfigKey<T>,
    ) -> Result<ChangeOutcome, ConfigError> {
        self.reset(key.namespace, key.key)
    }

    /// Raw stored values and unknown keys for one namespace.
    #[must_use]
    pub fn raw_namespace(&self, namespace: &str) -> Option<NamespaceSnapshot> {
        let snapshot = self.snapshot();
        snapshot.namespaces.get(namespace).cloned()
    }

    /// Immutable snapshot of all namespaces.
    #[must_use]
    pub fn snapshot(&self) -> Arc<ConfigSnapshot> {
        let state = self.inner.state.read().expect("config state lock poisoned");
        let mut namespaces = BTreeMap::new();
        for namespace in registry::namespaces() {
            let data = state.namespaces.get(namespace);
            let mut values = BTreeMap::new();
            for def in registry::keys_for_namespace(namespace) {
                let value = data
                    .and_then(|d| d.values.get(def.key()))
                    .cloned()
                    .unwrap_or_else(|| def.default_json());
                values.insert(def.key().to_owned(), value);
            }
            if let Some(d) = data {
                for (key, value) in &d.values {
                    values.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
            let unknown = data.map(|d| d.unknown.clone()).unwrap_or_default();
            namespaces.insert(namespace.to_owned(), NamespaceSnapshot { values, unknown });
        }
        Arc::new(ConfigSnapshot {
            version: state.version,
            namespaces,
        })
    }

    /// Subscribes to the monotonic config version.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.inner.version_tx.subscribe()
    }

    #[must_use]
    pub fn version(&self) -> u64 {
        self.inner
            .state
            .read()
            .expect("config state lock poisoned")
            .version
    }

    /// Synchronously writes every dirty namespace atomically.
    pub fn flush(&self) -> Result<(), ConfigError> {
        self.inner.flush_pending()
    }

    /// Whether keys equal to their default are omitted on disk.
    #[must_use]
    pub fn serialize_non_defaults_only(&self) -> bool {
        self.inner.omit_defaults.load(Ordering::Relaxed)
    }

    /// Toggles non-default-only serialization (default on) and marks every
    /// namespace dirty so existing files converge on next flush.
    pub fn set_serialize_non_defaults_only(&self, enabled: bool) {
        let previous = self.inner.omit_defaults.swap(enabled, Ordering::SeqCst);
        if previous != enabled {
            for namespace in registry::namespaces() {
                self.inner.mark_dirty(namespace);
            }
        }
    }

    /// Stops the deferred writer and flushes remaining dirty namespaces.
    pub fn shutdown(&mut self) -> Result<(), ConfigError> {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        {
            let _guard = self.inner.dirty.lock().expect("config dirty lock poisoned");
            self.inner.dirty_cv.notify_all();
        }
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
        self.inner.flush_pending()
    }
}

impl Drop for ConfigService {
    fn drop(&mut self) {
        if let Err(err) = self.shutdown() {
            tracing::warn!("config flush on drop failed: {err}");
        }
    }
}

fn spawn_writer(inner: &Arc<Inner>) -> Result<JoinHandle<()>, ConfigError> {
    let weak = Arc::downgrade(inner);
    std::thread::Builder::new()
        .name("rd-config-writer".to_owned())
        .spawn(move || writer_loop(weak))
        .map_err(ConfigError::Io)
}

fn writer_loop(weak: Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let due: Vec<String> = {
            let mut dirty = inner.dirty.lock().expect("config dirty lock poisoned");
            loop {
                if inner.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                if dirty.pending.is_empty() {
                    dirty = inner
                        .dirty_cv
                        .wait(dirty)
                        .expect("config dirty lock poisoned");
                    continue;
                }
                let now = Instant::now();
                let due_at = |pending: &PendingDirty| {
                    (pending.last_dirty + inner.min_delay)
                        .min(pending.first_dirty + inner.max_delay)
                };
                let earliest = dirty
                    .pending
                    .values()
                    .map(due_at)
                    .min()
                    .expect("pending is non-empty");
                if earliest <= now {
                    let ready: Vec<String> = dirty
                        .pending
                        .iter()
                        .filter(|(_, pending)| due_at(pending) <= now)
                        .map(|(namespace, _)| namespace.clone())
                        .collect();
                    for namespace in &ready {
                        dirty.pending.remove(namespace);
                    }
                    break ready;
                }
                let (guard, _) = inner
                    .dirty_cv
                    .wait_timeout(dirty, earliest.saturating_duration_since(now))
                    .expect("config dirty lock poisoned");
                dirty = guard;
            }
        };
        for namespace in due {
            if let Err(err) = inner.write_one(&namespace) {
                tracing::warn!(namespace = %namespace, "deferred config write failed: {err}");
                inner.mark_dirty(&namespace);
            }
        }
    }
}
