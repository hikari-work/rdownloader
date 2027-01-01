//! Browser solver: channel-driven pending requests for the local browser bridge
//! (docs §9). No webview or network bridge lives here.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, CaptchaSolverId, SolverType,
};
use tokio::sync::{broadcast, oneshot};
use tokio_util::sync::CancellationToken;

use crate::privacy::{filter_site_url, PrivacyVeto};
use crate::props::{challenge_explain, challenge_site_key};
use crate::settings::PrivacyLevel;
use crate::solver::{CaptchaSolver, SkipRequest, SolverError};

/// Kinds the browser solver can solve (page-URL/token challenges).
pub const BROWSER_SUPPORTED_KINDS: &[CaptchaKind] = &[
    CaptchaKind::Recaptcha,
    CaptchaKind::Hcaptcha,
    CaptchaKind::Turnstile,
    CaptchaKind::Geetest,
    CaptchaKind::Pow,
    CaptchaKind::Altcha,
    CaptchaKind::CutCaptcha,
    CaptchaKind::Oauth,
];

/// Pending browser request sent to the browser bridge/UI layer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BrowserRequest {
    /// Challenge id.
    pub challenge_id: CaptchaId,
    /// Hoster string.
    pub hoster: String,
    /// Captcha kind.
    pub kind: CaptchaKind,
    /// Privacy-reduced interactive URL handed to the browser.
    pub site_url: Option<String>,
    /// Token site key when available.
    pub site_key: Option<String>,
    /// True for login captchas.
    pub login: bool,
    /// Remaining challenge timeout in milliseconds.
    pub timeout_ms: i64,
    /// Optional user-facing explain text.
    pub explain: Option<String>,
}

/// Browser bridge answer payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserAnswerPayload {
    /// Submit an answer token/boolean.
    Submit(CaptchaAnswer),
    /// Skip with a skip request.
    Skip(SkipRequest),
    /// Refresh the challenge from the plugin.
    Refresh,
}

/// Answer sent back by the browser bridge/UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserAnswer {
    /// Challenge id.
    pub challenge_id: CaptchaId,
    /// Answer payload.
    pub payload: BrowserAnswerPayload,
}

/// Browser solver service (`browser`, `SolverType::JdLocalBrowser`).
pub struct BrowserSolver {
    id: CaptchaSolverId,
    privacy: PrivacyLevel,
    pending: Mutex<HashMap<CaptchaId, (BrowserRequest, oneshot::Sender<BrowserAnswer>)>>,
    requests: broadcast::Sender<BrowserRequest>,
}

impl std::fmt::Debug for BrowserSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSolver")
            .field("id", &self.id)
            .field("privacy", &self.privacy)
            .finish()
    }
}

impl Default for BrowserSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserSolver {
    /// New browser solver with id `browser`.
    pub fn new() -> Self {
        let (requests, _) = broadcast::channel(64);
        Self {
            id: CaptchaSolverId::new("browser"),
            privacy: PrivacyLevel::Auto,
            pending: Mutex::new(HashMap::new()),
            requests,
        }
    }

    /// Apply the configured interactive privacy level.
    pub fn with_privacy(mut self, privacy: PrivacyLevel) -> Self {
        self.privacy = privacy;
        self
    }

    /// Subscribe to newly opened browser requests.
    pub fn subscribe(&self) -> broadcast::Receiver<BrowserRequest> {
        self.requests.subscribe()
    }

    /// Snapshot of pending browser requests.
    pub fn pending(&self) -> Vec<BrowserRequest> {
        self.pending
            .lock()
            .expect("browser pending lock poisoned")
            .values()
            .map(|(req, _)| req.clone())
            .collect()
    }

    /// Deliver an answer from the browser bridge; false when the challenge is gone.
    pub fn submit(&self, answer: BrowserAnswer) -> bool {
        let sender = {
            let mut pending = self.pending.lock().expect("browser pending lock poisoned");
            pending.remove(&answer.challenge_id).map(|(_, tx)| tx)
        };
        sender.is_some_and(|tx| tx.send(answer).is_ok())
    }
}

#[async_trait]
impl CaptchaSolver for BrowserSolver {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdLocalBrowser
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        BROWSER_SUPPORTED_KINDS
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
        let site_url =
            match filter_site_url(challenge.kind, challenge.site_url.as_deref(), self.privacy) {
                Ok(url) => url,
                Err(PrivacyVeto::FullUrlRequired) => {
                    return Err(SolverError::Unavailable(
                        "full url required under strict privacy".to_owned(),
                    ))
                }
            };
        let request = BrowserRequest {
            challenge_id: challenge.id,
            hoster: challenge.hoster.clone(),
            kind: challenge.kind,
            site_url,
            site_key: challenge_site_key(challenge).map(str::to_owned),
            login: challenge.login,
            timeout_ms: challenge.timeout_ms,
            explain: challenge_explain(challenge).map(str::to_owned),
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().expect("browser pending lock poisoned");
            if pending.contains_key(&challenge.id) {
                return Err(SolverError::Failed(
                    "duplicate browser challenge".to_owned(),
                ));
            }
            pending.insert(challenge.id, (request.clone(), tx));
        }
        let _ = self.requests.send(request);
        let outcome = tokio::select! {
            res = rx => match res {
                Ok(answer) => match answer.payload {
                    BrowserAnswerPayload::Submit(answer) => Ok(answer),
                    BrowserAnswerPayload::Skip(skip) => Err(SolverError::Skipped(skip)),
                    BrowserAnswerPayload::Refresh => Err(SolverError::Skipped(SkipRequest::Refresh)),
                },
                Err(_) => Err(SolverError::Cancelled),
            },
            _ = cancel.cancelled() => Err(SolverError::Cancelled),
        };
        self.pending
            .lock()
            .expect("browser pending lock poisoned")
            .remove(&challenge.id);
        outcome
    }
}
