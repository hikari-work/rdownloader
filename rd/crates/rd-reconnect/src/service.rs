//! Reconnect service: single-flight state, counters, IP history and events (doc 14 §7).

use std::sync::Arc;

use rd_core::{Clock, CoreEvent, EventBus, SharedClock};
use serde_json::json;

use crate::ip::{IpObservation, IpState};
use crate::plugin::{ReconnectContext, ReconnectPlugin};
use crate::state::{ReconnectResult, ReconnectState, ReconnectTrigger};
use crate::{IpHistory, ReconnectError, ReconnectSettings};

/// Event topics published by the reconnect service.
pub mod topics {
    pub const RECONNECT_BEFORE: &str = "reconnect.before";
    pub const RECONNECT_AFTER: &str = "reconnect.after";
    pub const IP_INVALIDATED: &str = "ip.invalidated";
    pub const IP_VALIDATED: &str = "ip.validated";
    pub const IP_CHANGED: &str = "ip.changed";
    pub const IP_FORBIDDEN: &str = "ip.forbidden";
    pub const IP_OFFLINE: &str = "ip.offline";
    pub const IP_ONLINE: &str = "ip.online";
    pub const IP_STATE_CHANGED: &str = "ip.state_changed";
}

/// A download currently holding a connection slot, used by the reconnect gate (doc 14 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDownload {
    pub host: String,
    pub resumable: bool,
}

/// Reconnect orchestrator owned by one task; all time references go through the injected clock.
pub struct ReconnectService {
    clock: SharedClock,
    settings: ReconnectSettings,
    state: ReconnectState,
    history: IpHistory,
    bus: Option<Arc<EventBus>>,
    ip_invalidated: bool,
    attempt_started_ms: Option<i64>,
    attempt: u32,
    last_reconnect_ms: Option<i64>,
}

impl ReconnectService {
    pub fn new(clock: SharedClock, settings: ReconnectSettings) -> Self {
        Self {
            clock,
            settings,
            state: ReconnectState::Idle,
            history: IpHistory::new(IpHistory::DEFAULT_CAPACITY),
            bus: None,
            ip_invalidated: false,
            attempt_started_ms: None,
            attempt: 0,
            last_reconnect_ms: None,
        }
    }

    /// Attach the shared event bus for `reconnect.*` / `ip.*` events.
    #[must_use]
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.bus = Some(bus);
        self
    }

    pub fn state(&self) -> ReconnectState {
        self.state
    }

    pub fn settings(&self) -> &ReconnectSettings {
        &self.settings
    }

    pub fn settings_mut(&mut self) -> &mut ReconnectSettings {
        &mut self.settings
    }

    pub fn history(&self) -> &IpHistory {
        &self.history
    }

    pub fn ip_invalidated(&self) -> bool {
        self.ip_invalidated
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn last_reconnect_ms(&self) -> Option<i64> {
        self.last_reconnect_ms
    }

    /// Mark the current IP as invalid, so a reconnect is required.
    pub fn invalidate_ip(&mut self) {
        self.ip_invalidated = true;
        self.publish(topics::IP_INVALIDATED, json!({}));
    }

    /// Request a reconnect (`Idle|Success|Failed -> Requested`).
    pub fn request(&mut self) -> Result<(), ReconnectError> {
        let next = self.state.next(ReconnectTrigger::Request)?;
        if self.state != ReconnectState::Requested {
            self.attempt = 0;
        }
        self.state = next;
        Ok(())
    }

    /// Cancel a pending request (`Requested -> Idle`).
    pub fn cancel_request(&mut self) -> Result<(), ReconnectError> {
        self.state = self.state.next(ReconnectTrigger::CancelRequest)?;
        Ok(())
    }

    /// Start an attempt (`Requested -> Running`). Invalidates the IP and starts the attempt timer.
    pub fn begin(&mut self) -> Result<(), ReconnectError> {
        let next = self.state.next(ReconnectTrigger::Begin)?;
        self.state = next;
        self.attempt = self.attempt.saturating_add(1);
        self.ip_invalidated = true;
        self.attempt_started_ms = Some(self.clock.now_ms());
        self.publish(topics::IP_INVALIDATED, json!({}));
        Ok(())
    }

    /// Single-flight entry point: returns `VALIDIP` when nothing was invalidated and not forced,
    /// `RUNNING` while an attempt is already active, and `RUNNING` after starting a new attempt.
    pub fn do_reconnect(&mut self, force: bool) -> ReconnectResult {
        if !force && !self.ip_invalidated {
            return ReconnectResult::ValidIp;
        }
        match self.state {
            ReconnectState::Running => return ReconnectResult::Running,
            ReconnectState::Disabled => return ReconnectResult::Failed,
            _ => {}
        }
        if self.state != ReconnectState::Requested && self.request().is_err() {
            return ReconnectResult::Failed;
        }
        if self.begin().is_err() {
            return ReconnectResult::Failed;
        }
        ReconnectResult::Running
    }

    /// Gate for starting a reconnect while downloads are active (doc 14 §7.3).
    pub fn is_reconnect_possible(
        &self,
        requested_host: Option<&str>,
        active: &[ActiveDownload],
    ) -> bool {
        if active.is_empty() {
            return true;
        }
        if !self
            .settings
            .reconnect_allowed_to_interrupt_resumable_downloads
        {
            return false;
        }
        active
            .iter()
            .all(|download| download.resumable && Some(download.host.as_str()) != requested_host)
    }

    /// Publish `reconnect.before` and invoke the plugin's invoker. The dummy plugin fails.
    pub fn run_invoker(&self, plugin: &dyn ReconnectPlugin) -> Result<(), ReconnectError> {
        let invoker = plugin
            .invoker()
            .ok_or_else(|| ReconnectError::InvalidPlugin(plugin.id().to_string()))?;
        self.publish(
            topics::RECONNECT_BEFORE,
            json!({ "plugin": plugin.id(), "attempt": self.attempt }),
        );
        let ctx = ReconnectContext {
            clock: self.clock.as_ref(),
            attempt: self.attempt,
        };
        invoker.run(&ctx).map_err(|err| match err {
            ReconnectError::PluginFailed(_) | ReconnectError::InvalidPlugin(_) => err,
            other => ReconnectError::PluginFailed(other.to_string()),
        })
    }

    /// Finish the active attempt successfully: resets failures, bumps success counters.
    pub fn record_success(&mut self) -> Result<(), ReconnectError> {
        let next = self.state.next(ReconnectTrigger::Succeeded)?;
        self.check_min_duration()?;
        self.state = next;
        let now = self.clock.now_ms();
        self.settings.failed_counter = 0;
        self.settings.success_counter = self.settings.success_counter.saturating_add(1);
        self.settings.global_success_counter =
            self.settings.global_success_counter.saturating_add(1);
        self.last_reconnect_ms = Some(now);
        self.ip_invalidated = false;
        self.attempt_started_ms = None;
        self.publish(
            topics::RECONNECT_AFTER,
            json!({ "plugin": self.settings.active_plugin_id, "result": "SUCCESSFUL" }),
        );
        self.publish(topics::IP_VALIDATED, json!({}));
        Ok(())
    }

    /// Finish the active attempt as failed; disables auto reconnect once failures exceed the limit.
    pub fn record_failure(&mut self) -> Result<ReconnectState, ReconnectError> {
        let next = self.state.next(ReconnectTrigger::Failed)?;
        self.check_min_duration()?;
        self.state = next;
        self.settings.failed_counter = self.settings.failed_counter.saturating_add(1);
        self.settings.global_failed_counter = self.settings.global_failed_counter.saturating_add(1);
        self.settings.success_counter = 0;
        self.attempt_started_ms = None;
        let mut disabled = false;
        if self
            .settings
            .auto_disable_exceeded(self.settings.failed_counter)
        {
            self.state = self.state.next(ReconnectTrigger::Disable)?;
            self.settings.auto_reconnect_enabled = false;
            disabled = true;
        }
        self.publish(
            topics::RECONNECT_AFTER,
            json!({
                "plugin": self.settings.active_plugin_id,
                "result": "FAILED",
                "disabled": disabled,
            }),
        );
        Ok(self.state)
    }

    /// Acknowledge a finished attempt (`Success|Failed -> Idle`).
    pub fn acknowledge(&mut self) -> Result<(), ReconnectError> {
        self.state = self.state.next(ReconnectTrigger::Acknowledge)?;
        Ok(())
    }

    /// Manual re-enable after auto-disable resets the failure counter.
    pub fn reenable(&mut self) -> Result<(), ReconnectError> {
        self.state = self.state.next(ReconnectTrigger::Reenable)?;
        self.settings.auto_reconnect_enabled = true;
        self.settings.failed_counter = 0;
        Ok(())
    }

    /// Record an IP observation, emit `ip.*` events and clear invalid state only on a new IP.
    pub fn observe_ip(&mut self, state: IpState) -> IpObservation {
        let previous_valid = self.history.last_valid();
        let now = self.clock.now_ms();
        let observation = self.history.record(state, now);
        match state {
            IpState::Valid(ip) => {
                if previous_valid != Some(ip) {
                    self.ip_invalidated = false;
                    self.publish(topics::IP_CHANGED, json!({ "ip": ip.to_string() }));
                    self.publish(topics::IP_VALIDATED, json!({ "ip": ip.to_string() }));
                }
                self.publish(topics::IP_ONLINE, json!({ "ip": ip.to_string() }));
            }
            IpState::Offline => self.publish(topics::IP_OFFLINE, json!({})),
            IpState::Forbidden(ip) => {
                self.publish(topics::IP_FORBIDDEN, json!({ "ip": ip.to_string() }));
            }
        }
        self.publish(
            topics::IP_STATE_CHANGED,
            json!({ "state": state, "observed_at_ms": now }),
        );
        observation
    }

    fn check_min_duration(&self) -> Result<(), ReconnectError> {
        let started = self
            .attempt_started_ms
            .ok_or(ReconnectError::AttemptTooShort)?;
        let elapsed = self.clock.now_ms() - started;
        if elapsed < self.settings.min_reconnect_duration().as_millis() as i64 {
            return Err(ReconnectError::AttemptTooShort);
        }
        Ok(())
    }

    fn publish(&self, topic: &str, payload: serde_json::Value) {
        if let Some(bus) = &self.bus {
            bus.publish(CoreEvent::new(topic, payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::time::Duration;

    use rd_core::{EventBus, FixedClock};

    use super::*;
    use crate::plugin::ReconnectInvoker;

    const T0: i64 = 1_700_000_000_000;

    fn svc_with_clock() -> (Arc<FixedClock>, ReconnectService) {
        let fixed = FixedClock::shared(T0);
        let clock: SharedClock = fixed.clone();
        (
            fixed,
            ReconnectService::new(clock, ReconnectSettings::default()),
        )
    }

    #[test]
    fn reconnect_requires_invalidation_and_is_single_flight() {
        let (_fixed, mut svc) = svc_with_clock();
        assert_eq!(svc.do_reconnect(false), ReconnectResult::ValidIp);
        assert_eq!(svc.state(), ReconnectState::Idle);
        svc.invalidate_ip();
        assert_eq!(svc.do_reconnect(false), ReconnectResult::Running);
        assert_eq!(svc.state(), ReconnectState::Running);
        assert_eq!(svc.attempt(), 1);
        assert_eq!(svc.do_reconnect(false), ReconnectResult::Running);
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
        assert_eq!(svc.attempt(), 1);
        assert!(matches!(
            svc.cancel_request(),
            Err(ReconnectError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn success_resets_failure_counters_and_records_time() {
        let (fixed, mut svc) = svc_with_clock();
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
        fixed.advance(Duration::from_millis(1000));
        assert_eq!(svc.record_failure().expect("fail"), ReconnectState::Failed);
        assert_eq!(svc.settings().failed_counter, 1);
        assert_eq!(svc.settings().success_counter, 0);

        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
        fixed.advance(Duration::from_millis(1000));
        svc.record_success().expect("success");
        assert_eq!(svc.state(), ReconnectState::Success);
        assert_eq!(svc.settings().failed_counter, 0);
        assert_eq!(svc.settings().success_counter, 1);
        assert_eq!(svc.settings().global_success_counter, 1);
        assert_eq!(svc.settings().global_failed_counter, 1);
        assert_eq!(svc.last_reconnect_ms(), Some(T0 + 2000));
        assert!(!svc.ip_invalidated());

        svc.acknowledge().expect("ack");
        assert_eq!(svc.state(), ReconnectState::Idle);
    }

    #[test]
    fn failures_above_limit_disable_auto_reconnect_until_reenabled() {
        let (fixed, mut svc) = svc_with_clock();
        for i in 1..=10 {
            assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
            fixed.advance(Duration::from_millis(1000));
            assert_eq!(
                svc.record_failure().expect("failure"),
                ReconnectState::Failed,
                "fail {i}"
            );
            assert!(svc.settings().auto_reconnect_enabled);
        }
        assert_eq!(svc.settings().failed_counter, 10);

        // Legacy threshold is `failedCounter > DisableAutoReconnectFails`, so the 11th fails disable.
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
        fixed.advance(Duration::from_millis(1000));
        assert_eq!(
            svc.record_failure().expect("failure"),
            ReconnectState::Disabled
        );
        assert!(!svc.settings().auto_reconnect_enabled);
        assert_eq!(svc.settings().effective_failed_counter(), 1000);
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Failed);
        assert_eq!(svc.state(), ReconnectState::Disabled);

        svc.reenable().expect("reenable");
        assert_eq!(svc.state(), ReconnectState::Idle);
        assert!(svc.settings().auto_reconnect_enabled);
        assert_eq!(svc.settings().failed_counter, 0);
        assert_eq!(svc.settings().effective_failed_counter(), 0);
        assert_eq!(svc.do_reconnect(false), ReconnectResult::Running);
    }

    #[test]
    fn attempts_must_last_at_least_one_second() {
        let (fixed, mut svc) = svc_with_clock();
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);
        fixed.advance_ms(999);
        assert!(matches!(
            svc.record_failure(),
            Err(ReconnectError::AttemptTooShort)
        ));
        assert_eq!(svc.state(), ReconnectState::Running);
        assert!(matches!(
            svc.record_success(),
            Err(ReconnectError::AttemptTooShort)
        ));
        assert_eq!(svc.state(), ReconnectState::Running);
        fixed.advance_ms(1);
        svc.record_success().expect("one second elapsed");
        assert_eq!(svc.state(), ReconnectState::Success);
    }

    #[test]
    fn invoker_runs_with_attempt_context_and_emits_events() {
        struct RecordingInvoker {
            log: Mutex<Vec<(u32, i64)>>,
        }
        impl ReconnectInvoker for RecordingInvoker {
            fn run(&self, ctx: &ReconnectContext<'_>) -> Result<(), ReconnectError> {
                self.log
                    .lock()
                    .expect("lock")
                    .push((ctx.attempt, ctx.clock.now_ms()));
                Ok(())
            }
        }
        struct RecordingPlugin {
            invoker: RecordingInvoker,
        }
        impl ReconnectPlugin for RecordingPlugin {
            fn id(&self) -> &'static str {
                "TestPlugin"
            }
            fn name(&self) -> &str {
                "Test"
            }
            fn invoker(&self) -> Option<&dyn ReconnectInvoker> {
                Some(&self.invoker)
            }
        }

        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let fixed = FixedClock::shared(T0);
        let clock: SharedClock = fixed.clone();
        let mut svc =
            ReconnectService::new(clock, ReconnectSettings::default()).with_event_bus(bus);
        assert_eq!(svc.do_reconnect(true), ReconnectResult::Running);

        let plugin = RecordingPlugin {
            invoker: RecordingInvoker {
                log: Mutex::new(Vec::new()),
            },
        };
        svc.run_invoker(&plugin).expect("invoker ok");
        assert_eq!(
            plugin.invoker.log.lock().expect("lock").as_slice(),
            &[(1, T0)]
        );

        let mut topics = Vec::new();
        let mut before_payload = None;
        while let Ok(ev) = rx.try_recv() {
            topics.push(ev.topic.clone());
            if ev.topic == topics::RECONNECT_BEFORE {
                before_payload = Some(ev.payload.clone());
            }
        }
        assert!(topics.contains(&topics::IP_INVALIDATED.to_string()));
        assert!(topics.contains(&topics::RECONNECT_BEFORE.to_string()));
        let payload = before_payload.expect("before payload");
        assert_eq!(payload["plugin"], "TestPlugin");
        assert_eq!(payload["attempt"], 1);

        let dummy = crate::plugin::DummyRouterPlugin;
        assert!(matches!(
            svc.run_invoker(&dummy),
            Err(ReconnectError::InvalidPlugin(_))
        ));

        fixed.advance_ms(1000);
        svc.record_success().expect("success");
        let after = rx.try_recv().expect("after event");
        assert_eq!(after.topic, topics::RECONNECT_AFTER);
        assert_eq!(after.payload["result"], "SUCCESSFUL");
    }

    #[test]
    fn reconnect_gate_blocks_active_downloads() {
        let (_fixed, svc) = svc_with_clock();
        let active_other = ActiveDownload {
            host: "other.example".to_string(),
            resumable: true,
        };
        let active_same = ActiveDownload {
            host: "blocked.example".to_string(),
            resumable: true,
        };
        let active_non_resumable = ActiveDownload {
            host: "other.example".to_string(),
            resumable: false,
        };
        assert!(svc.is_reconnect_possible(Some("blocked.example"), &[]));
        assert!(
            svc.is_reconnect_possible(Some("blocked.example"), std::slice::from_ref(&active_other))
        );
        assert!(!svc.is_reconnect_possible(Some("blocked.example"), &[active_same]));
        assert!(!svc.is_reconnect_possible(Some("blocked.example"), &[active_non_resumable]));

        let (_fixed, mut svc) = svc_with_clock();
        svc.settings_mut()
            .reconnect_allowed_to_interrupt_resumable_downloads = false;
        assert!(!svc.is_reconnect_possible(Some("blocked.example"), &[active_other]));
        assert!(svc.is_reconnect_possible(Some("blocked.example"), &[]));
    }

    #[test]
    fn observe_ip_validates_only_on_new_address() {
        let (_fixed, mut svc) = svc_with_clock();
        let ip1: Ipv4Addr = "93.184.216.34".parse().expect("ip");
        let ip2: Ipv4Addr = "93.184.216.35".parse().expect("ip");
        svc.invalidate_ip();
        svc.observe_ip(IpState::Valid(ip1));
        assert!(!svc.ip_invalidated());
        assert_eq!(svc.history().last_valid(), Some(ip1));

        svc.invalidate_ip();
        svc.observe_ip(IpState::Valid(ip1));
        assert!(
            svc.ip_invalidated(),
            "unchanged ip must not validate a reconnect"
        );
        svc.observe_ip(IpState::Offline);
        assert!(svc.ip_invalidated());
        svc.observe_ip(IpState::Valid(ip2));
        assert!(!svc.ip_invalidated());
        assert_eq!(svc.history().last_valid(), Some(ip2));
        assert_eq!(svc.history().len(), 4);
    }
}
