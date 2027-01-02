use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

pub mod topics {
    pub const DOWNLOADS_STARTED: &str = "downloads.link.started";
    pub const DOWNLOADS_PROGRESS: &str = "downloads.link.progress";
    pub const DOWNLOADS_FINISHED: &str = "downloads.link.finished";
    pub const DOWNLOADS_FAILED: &str = "downloads.link.failed";
    pub const DOWNLOADS_SKIPPED: &str = "downloads.link.skipped";
    pub const DOWNLOADS_RETRY_WAIT: &str = "downloads.link.retry_wait";
    pub const DOWNLOADS_PACKAGE_UPDATED: &str = "downloads.package.updated";
    pub const DOWNLOADS_WATCHDOG_STATE: &str = "downloads.watchdog.state";
    pub const DOWNLOADS_LIST_CHANGED: &str = "downloads.list.changed";
    pub const LINKGRABBER_LINK_ADDED: &str = "linkgrabber.link.added";
    pub const LINKGRABBER_LIST_CHANGED: &str = "linkgrabber.list.changed";
    pub const LINKGRABBER_JOB_STATE: &str = "linkgrabber.job.state";
    pub const ACCOUNTS_CHANGED: &str = "accounts.changed";
    pub const ACCOUNTS_STATE: &str = "accounts.state";
    pub const CAPTCHA_CHALLENGE: &str = "captcha.challenge";
    pub const CAPTCHA_SOLVED: &str = "captcha.solved";
    pub const DIALOGS_REQUEST: &str = "dialogs.request";
    pub const CONFIG_CHANGED: &str = "config.changed";
    pub const LANG_CHANGED: &str = "lang.changed";
    pub const THEME_CHANGED: &str = "theme.changed";
    pub const JDANYWHERE_EVENT: &str = "jdanywhere.event";
    pub const AFTERDOWNLOAD_FINISHED: &str = "downloads.afterdownload.finished";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreEvent {
    pub topic: String,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub ts_ms: i64,
}

impl CoreEvent {
    pub fn new(topic: impl Into<String>, payload: Value) -> Self {
        Self {
            topic: topic.into(),
            payload,
            ts_ms: 0,
        }
    }
    #[must_use]
    pub fn with_ts(mut self, ts_ms: i64) -> Self {
        self.ts_ms = ts_ms;
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EventBusError {
    #[error("subscriber lagged by {0} events")]
    Lagged(u64),
    #[error("invalid topic pattern: {0}")]
    InvalidPattern(String),
    #[error("event bus closed")]
    Closed,
}

/// Typed broadcast bus. Every mutating service publishes here; UI, API and scripts subscribe.
#[derive(Debug)]
pub struct EventBus {
    tx: broadcast::Sender<Arc<CoreEvent>>,
    capacity: usize,
}

impl EventBus {
    pub fn new(capacity: usize) -> Arc<Self> {
        let capacity = capacity.max(1);
        let (tx, _) = broadcast::channel(capacity);
        Arc::new(Self { tx, capacity })
    }

    pub fn shared_default() -> Arc<Self> {
        Self::new(256)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn publish(&self, ev: CoreEvent) -> usize {
        self.tx.send(Arc::new(ev)).unwrap_or(0)
    }

    pub fn publish_simple(&self, topic: &str, payload: Value) -> usize {
        self.publish(CoreEvent::new(topic, payload))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<CoreEvent>> {
        self.tx.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Regex-filtered subscription over topic names (API / EventScripter).
    pub fn subscribe_pattern(&self, pattern: &str) -> Result<Subscription, EventBusError> {
        let re = Regex::new(pattern).map_err(|e| EventBusError::InvalidPattern(e.to_string()))?;
        Ok(Subscription {
            rx: self.tx.subscribe(),
            filter: re,
        })
    }
}

/// Filtered event stream. Lag is surfaced, never hidden.
pub struct Subscription {
    rx: broadcast::Receiver<Arc<CoreEvent>>,
    filter: Regex,
}

impl Subscription {
    pub fn try_recv(&mut self) -> Result<Option<Arc<CoreEvent>>, EventBusError> {
        loop {
            match self.rx.try_recv() {
                Ok(ev) => {
                    if self.filter.is_match(&ev.topic) {
                        return Ok(Some(ev));
                    }
                }
                Err(broadcast::error::TryRecvError::Empty) => return Ok(None),
                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                    return Err(EventBusError::Lagged(n))
                }
                Err(broadcast::error::TryRecvError::Closed) => return Err(EventBusError::Closed),
            }
        }
    }

    pub async fn recv(&mut self) -> Result<Arc<CoreEvent>, EventBusError> {
        loop {
            match self.rx.recv().await {
                Ok(ev) => {
                    if self.filter.is_match(&ev.topic) {
                        return Ok(ev);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    return Err(EventBusError::Lagged(n))
                }
                Err(broadcast::error::RecvError::Closed) => return Err(EventBusError::Closed),
            }
        }
    }
}

/// Helper for coalesced snapshot fan-out: latest-value watch per consumer.
pub fn assert_event_topic(ev: &CoreEvent, topic: &str) -> bool {
    ev.topic == topic
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn publishes_and_filters_by_topic() {
        let bus = EventBus::new(8);
        let mut sub = bus.subscribe_pattern(r"^downloads\.").unwrap();
        bus.publish_simple(topics::ACCOUNTS_CHANGED, json!({"id": 1}));
        bus.publish_simple(topics::DOWNLOADS_FINISHED, json!({"id": 2}));
        let ev = sub.recv().await.unwrap();
        assert_eq!(ev.topic, topics::DOWNLOADS_FINISHED);
        assert_eq!(ev.payload["id"], 2);
        assert!(sub.try_recv().unwrap().is_none());
    }

    #[test]
    fn invalid_pattern_is_rejected() {
        let bus = EventBus::new(4);
        assert!(matches!(
            bus.subscribe_pattern("("),
            Err(EventBusError::InvalidPattern(_))
        ));
    }

    #[test]
    fn slow_subscriber_sees_lag_error() {
        let bus = EventBus::new(2);
        let mut rx = bus.subscribe();
        for i in 0..5 {
            bus.publish_simple("downloads.link.progress", json!(i));
        }
        match rx.try_recv() {
            Err(broadcast::error::TryRecvError::Lagged(n)) => assert_eq!(n, 3),
            other => panic!("expected lag, got {other:?}"),
        }
        // The retained events after lag are delivered in order.
        let mut last = None;
        loop {
            match rx.try_recv() {
                Ok(ev) => last = Some(ev.payload.clone()),
                Err(broadcast::error::TryRecvError::Empty) => break,
                other => panic!("unexpected receive state: {other:?}"),
            }
        }
        assert_eq!(last, Some(json!(4)));
    }

    #[test]
    fn publish_without_subscribers_is_zero() {
        let bus = EventBus::new(4);
        assert_eq!(bus.publish_simple("x.y", json!({})), 0);
    }
}
