//! Linkchecker: per-host FIFO queues, 100-link rounds, bounded workers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rd_core::{Availability, DownloadLink};
use rd_plugin_api::{HostPlugin, PluginContext, PluginError};
use tokio::sync::Semaphore;

/// Links per host batch before a round is flushed.
pub const ROUND_SIZE: usize = 100;

/// Link checker with per-host FIFO gating and a global worker cap.
#[derive(Debug)]
pub struct LinkChecker {
    permits: Arc<Semaphore>,
    max_threads: usize,
    hosts: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl LinkChecker {
    /// Create a checker with `max_threads` concurrent checks (clamped to at least 1).
    pub fn new(max_threads: usize) -> Self {
        let max_threads = max_threads.max(1);
        Self {
            permits: Arc::new(Semaphore::new(max_threads)),
            max_threads,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// Configured worker cap.
    pub fn max_threads(&self) -> usize {
        self.max_threads
    }

    fn host_gate(&self, host: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut hosts = self
            .hosts
            .lock()
            .expect("linkchecker host map lock poisoned");
        hosts
            .entry(host.to_ascii_lowercase())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Check one link against its host plugin.
    ///
    /// Per-host FIFO ordering is provided by the host gate; the global semaphore caps concurrent
    /// checks at [`Self::max_threads`]. The plugin must not solve captchas in this environment.
    pub async fn check_one(
        &self,
        plugin: &Arc<dyn HostPlugin>,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        let host = link.hoster.to_ascii_lowercase();
        let gate = self.host_gate(&host);
        let _host_guard = gate.lock().await;
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| PluginError::stopped())?;
        let availability = plugin.check_link(link, None, cx).await?;
        Ok(map_availability(availability))
    }

    /// Chunk indexes for one host batch into [`ROUND_SIZE`] round ranges.
    pub fn round_ranges(len: usize) -> Vec<std::ops::Range<usize>> {
        let mut ranges = Vec::new();
        let mut start = 0;
        while start < len {
            let end = (start + ROUND_SIZE).min(len);
            ranges.push(start..end);
            start = end;
        }
        ranges
    }
}

/// Availability mapping for checker results (identity on the typed enum).
pub fn map_availability(status: Availability) -> Availability {
    status
}
