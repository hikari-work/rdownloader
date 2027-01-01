//! Dialog solver: channel-driven pending requests exposed to the UI (no UI code here).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, CaptchaSolverId, SolverType,
};
use tokio::sync::{broadcast, oneshot};
use tokio_util::sync::CancellationToken;

use crate::props::{challenge_explain, challenge_link_id};
use crate::solver::{CaptchaSolver, SkipRequest, SolverError};

/// Every captcha kind can be presented in a dialog.
pub const DIALOG_SUPPORTED_KINDS: &[CaptchaKind] = &[
    CaptchaKind::Image,
    CaptchaKind::Click,
    CaptchaKind::MultiClick,
    CaptchaKind::Recaptcha,
    CaptchaKind::Hcaptcha,
    CaptchaKind::Turnstile,
    CaptchaKind::Geetest,
    CaptchaKind::Pow,
    CaptchaKind::Altcha,
    CaptchaKind::CutCaptcha,
    CaptchaKind::Oauth,
];

/// Pending dialog request sent to the UI/API layer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DialogRequest {
    /// Challenge id.
    pub challenge_id: CaptchaId,
    /// Hoster string.
    pub hoster: String,
    /// Captcha kind.
    pub kind: CaptchaKind,
    /// Image bytes (PNG) when available.
    pub image_png: Option<Vec<u8>>,
    /// Raw interactive URL.
    pub site_url: Option<String>,
    /// True for login captchas.
    pub login: bool,
    /// Link id when the challenge belongs to a download.
    pub link_id: Option<u64>,
    /// Remaining challenge timeout in milliseconds.
    pub timeout_ms: i64,
    /// Optional user-facing explain text.
    pub explain: Option<String>,
}

/// UI answer for a pending dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogAnswerPayload {
    /// Submit an answer.
    Submit(CaptchaAnswer),
    /// Skip with a skip request.
    Skip(SkipRequest),
    /// Refresh the challenge from the plugin.
    Refresh,
}

/// Answer sent back by the UI/API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogAnswer {
    /// Challenge id this answer belongs to.
    pub challenge_id: CaptchaId,
    /// Answer payload.
    pub payload: DialogAnswerPayload,
}

/// Dialog solver service (`dialog`, `SolverType::JdLocalDialog`).
pub struct DialogSolver {
    id: CaptchaSolverId,
    pending: Mutex<HashMap<CaptchaId, (DialogRequest, oneshot::Sender<DialogAnswer>)>>,
    requests: broadcast::Sender<DialogRequest>,
}

impl std::fmt::Debug for DialogSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialogSolver")
            .field("id", &self.id)
            .finish()
    }
}

impl Default for DialogSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DialogSolver {
    /// New dialog solver with id `dialog`.
    pub fn new() -> Self {
        let (requests, _) = broadcast::channel(64);
        Self {
            id: CaptchaSolverId::new("dialog"),
            pending: Mutex::new(HashMap::new()),
            requests,
        }
    }

    /// Subscribe to newly opened dialog requests.
    pub fn subscribe(&self) -> broadcast::Receiver<DialogRequest> {
        self.requests.subscribe()
    }

    /// Snapshot of currently pending dialog requests (UI stack).
    pub fn pending(&self) -> Vec<DialogRequest> {
        self.pending
            .lock()
            .expect("dialog pending lock poisoned")
            .values()
            .map(|(req, _)| req.clone())
            .collect()
    }

    /// Number of pending dialogs.
    pub fn pending_count(&self) -> usize {
        self.pending
            .lock()
            .expect("dialog pending lock poisoned")
            .len()
    }

    /// Deliver an answer from the UI; returns false when the challenge is no longer pending.
    pub fn submit(&self, answer: DialogAnswer) -> bool {
        let sender = {
            let mut pending = self.pending.lock().expect("dialog pending lock poisoned");
            pending.remove(&answer.challenge_id).map(|(_, tx)| tx)
        };
        sender.is_some_and(|tx| tx.send(answer).is_ok())
    }

    fn build_request(challenge: &CaptchaChallenge, timeout_ms: i64) -> DialogRequest {
        DialogRequest {
            challenge_id: challenge.id,
            hoster: challenge.hoster.clone(),
            kind: challenge.kind,
            image_png: challenge.image_png.clone(),
            site_url: challenge.site_url.clone(),
            login: challenge.login,
            link_id: challenge_link_id(challenge).map(|id| id.0),
            timeout_ms,
            explain: challenge_explain(challenge).map(str::to_owned),
        }
    }
}

#[async_trait]
impl CaptchaSolver for DialogSolver {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdLocalDialog
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        DIALOG_SUPPORTED_KINDS
    }

    fn requires_human(&self) -> bool {
        true
    }

    fn is_local(&self) -> bool {
        true
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        let request = Self::build_request(challenge, challenge.timeout_ms);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().expect("dialog pending lock poisoned");
            if pending.contains_key(&challenge.id) {
                return Err(SolverError::Failed("duplicate dialog challenge".to_owned()));
            }
            pending.insert(challenge.id, (request.clone(), tx));
        }
        let _ = self.requests.send(request);
        let outcome = tokio::select! {
            res = rx => match res {
                Ok(answer) => match answer.payload {
                    DialogAnswerPayload::Submit(answer) => Ok(answer),
                    DialogAnswerPayload::Skip(skip) => Err(SolverError::Skipped(skip)),
                    DialogAnswerPayload::Refresh => Err(SolverError::Skipped(SkipRequest::Refresh)),
                },
                Err(_) => Err(SolverError::Cancelled),
            },
            _ = cancel.cancelled() => Err(SolverError::Cancelled),
        };
        self.pending
            .lock()
            .expect("dialog pending lock poisoned")
            .remove(&challenge.id);
        outcome
    }
}
