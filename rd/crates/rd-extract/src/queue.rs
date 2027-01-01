//! Extraction queue with dedupe, cancellation and `extraction.*` events (doc 14 §5.8).

use std::path::PathBuf;
use std::sync::Arc;

use rd_core::{CoreEvent, EventBus, ExtractionStatus};

use crate::{ArchiveKind, ExtractError};

/// Event topics published by the extraction queue.
pub mod topics {
    pub const QUEUED: &str = "extraction.queued";
    pub const START: &str = "extraction.start";
    pub const FINISHED: &str = "extraction.finished";
    pub const FAILED: &str = "extraction.failed";
    pub const CLEANUP: &str = "extraction.cleanup";
    pub const ACTIVE_ITEM: &str = "extraction.active_item";
}

/// One archive extraction request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractJob {
    /// Stable archive identity (legacy `PROPERTY_ARCHIVE_ID`).
    pub archive_id: String,
    /// Detected archive or split kind.
    pub kind: ArchiveKind,
    /// Archive files on disk, in part order.
    pub files: Vec<PathBuf>,
    /// Destination directory.
    pub extract_to: PathBuf,
    /// Per-archive password candidates.
    pub passwords: Vec<String>,
    /// Verified per-archive password.
    pub final_password: Option<String>,
}

impl ExtractJob {
    /// Dedupe key: `(archive_id, kind, first_file_path, extract_to)`.
    pub fn dedupe_key(
        &self,
    ) -> (
        &str,
        ArchiveKind,
        Option<&std::path::Path>,
        &std::path::Path,
    ) {
        (
            self.archive_id.as_str(),
            self.kind,
            self.files.first().map(PathBuf::as_path),
            &self.extract_to,
        )
    }
}

/// Result of offering a job to the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    /// An identical job is already queued or running.
    Duplicate,
}

/// Single-owner extraction queue. At most one job is active at a time.
#[derive(Debug)]
pub struct ExtractService {
    bus: Arc<EventBus>,
    queued: Vec<ExtractJob>,
    active: Option<ExtractJob>,
    last_status: Option<ExtractionStatus>,
}

impl ExtractService {
    pub fn new(bus: Arc<EventBus>) -> Self {
        Self {
            bus,
            queued: Vec::new(),
            active: None,
            last_status: None,
        }
    }

    /// Add a job unless an identical job is queued or active.
    pub fn enqueue(&mut self, job: ExtractJob) -> Result<EnqueueOutcome, ExtractError> {
        if job.files.is_empty() {
            return Err(ExtractError::InvalidJob("no archive files".to_string()));
        }
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.dedupe_key() == job.dedupe_key())
            || self
                .queued
                .iter()
                .any(|queued| queued.dedupe_key() == job.dedupe_key())
        {
            return Ok(EnqueueOutcome::Duplicate);
        }
        self.publish(
            topics::QUEUED,
            &job,
            serde_json::json!({ "status": "IDLE" }),
        );
        self.queued.push(job);
        Ok(EnqueueOutcome::Queued)
    }

    /// Pop the next queued job and mark it active, publishing `extraction.start`.
    pub fn next_job(&mut self) -> Option<ExtractJob> {
        if self.active.is_some() {
            return None;
        }
        let job = self.queued.first().cloned()?;
        self.queued.remove(0);
        self.publish(
            topics::START,
            &job,
            serde_json::json!({ "status": "RUNNING" }),
        );
        self.active = Some(job.clone());
        Some(job)
    }

    /// Finish the active job with `status`, publishing `extraction.finished` or failures.
    pub fn finish(&mut self, status: ExtractionStatus) -> Option<ExtractJob> {
        let job = self.active.take()?;
        self.last_status = Some(status);
        let topic = if status == ExtractionStatus::Successful {
            topics::FINISHED
        } else {
            topics::FAILED
        };
        self.publish(topic, &job, serde_json::json!({ "status": status }));
        self.publish(
            topics::CLEANUP,
            &job,
            serde_json::json!({ "status": status }),
        );
        if let Some(next) = self.queued.first() {
            self.publish(
                topics::ACTIVE_ITEM,
                next,
                serde_json::json!({ "status": "IDLE" }),
            );
        }
        Some(job)
    }

    /// Cancel the active job or a queued job by archive id.
    pub fn cancel(&mut self, archive_id: &str) -> bool {
        if self
            .active
            .as_ref()
            .is_some_and(|job| job.archive_id == archive_id)
        {
            if let Some(job) = self.active.take() {
                self.publish(
                    topics::CLEANUP,
                    &job,
                    serde_json::json!({ "status": "ERROR", "cancelled": true }),
                );
                return true;
            }
        }
        let before = self.queued.len();
        self.queued.retain(|job| job.archive_id != archive_id);
        self.queued.len() != before
    }

    pub fn active(&self) -> Option<&ExtractJob> {
        self.active.as_ref()
    }

    pub fn queued(&self) -> &[ExtractJob] {
        &self.queued
    }

    pub fn last_status(&self) -> Option<ExtractionStatus> {
        self.last_status
    }

    pub fn is_idle(&self) -> bool {
        self.active.is_none() && self.queued.is_empty()
    }

    fn publish(&self, topic: &str, job: &ExtractJob, extra: serde_json::Value) {
        let mut payload = serde_json::json!({
            "archive_id": job.archive_id,
            "kind": job.kind,
            "files": job.files,
            "extract_to": job.extract_to,
        });
        if let (Some(target), Some(extra_map)) = (payload.as_object_mut(), extra.as_object()) {
            for (key, value) in extra_map {
                target.insert(key.clone(), value.clone());
            }
        }
        self.bus.publish(CoreEvent::new(topic, payload));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ArchiveType;
    use rd_core::ExtractionStatus;

    fn job(id: &str, dest: &str) -> ExtractJob {
        ExtractJob {
            archive_id: id.to_string(),
            kind: ArchiveKind::Archive(ArchiveType::ZipSingle),
            files: vec![PathBuf::from(format!("/tmp/{id}.zip"))],
            extract_to: PathBuf::from(dest),
            passwords: Vec::new(),
            final_password: None,
        }
    }

    #[test]
    fn enqueue_dedupes_same_key_and_allows_other_destination() {
        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let mut service = ExtractService::new(bus);
        assert_eq!(
            service.enqueue(job("a", "/out")).expect("enqueue"),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            service.enqueue(job("a", "/out")).expect("enqueue"),
            EnqueueOutcome::Duplicate
        );
        assert_eq!(
            service.enqueue(job("a", "/other")).expect("enqueue"),
            EnqueueOutcome::Queued
        );
        let ev = rx.try_recv().expect("queued event");
        assert_eq!(ev.topic, topics::QUEUED);
        assert!(service
            .enqueue(ExtractJob {
                files: Vec::new(),
                ..job("b", "/out")
            })
            .is_err());
    }

    #[test]
    fn runs_one_job_and_publishes_lifecycle_events() {
        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let mut service = ExtractService::new(bus);
        service.enqueue(job("a", "/out")).expect("enqueue");
        service.enqueue(job("b", "/out")).expect("enqueue");
        let first = service.next_job().expect("first job");
        assert_eq!(first.archive_id, "a");
        assert!(service.next_job().is_none());
        let finished = service
            .finish(ExtractionStatus::Successful)
            .expect("finished");
        assert_eq!(finished.archive_id, "a");
        assert_eq!(service.last_status(), Some(ExtractionStatus::Successful));
        let mut topics_seen = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            topics_seen.push(ev.topic.clone());
        }
        assert!(topics_seen.contains(&topics::QUEUED.to_string()));
        assert!(topics_seen.contains(&topics::START.to_string()));
        assert!(topics_seen.contains(&topics::FINISHED.to_string()));
        assert!(topics_seen.contains(&topics::CLEANUP.to_string()));
        assert!(topics_seen.contains(&topics::ACTIVE_ITEM.to_string()));
        assert_eq!(service.next_job().expect("second job").archive_id, "b");
    }

    #[test]
    fn cancels_active_and_queued_jobs() {
        let bus = EventBus::shared_default();
        let mut service = ExtractService::new(bus);
        service.enqueue(job("a", "/out")).expect("enqueue");
        service.enqueue(job("b", "/out")).expect("enqueue");
        service.next_job().expect("active");
        assert!(service.cancel("b"));
        assert!(!service.cancel("b"));
        assert!(service.cancel("a"));
        assert!(service.active().is_none());
        assert!(service.queued().is_empty());
    }
}
