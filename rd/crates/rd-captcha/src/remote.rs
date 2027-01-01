//! MyJDownloader remote solver hook (P1 transport lives outside this crate).

use std::sync::Arc;

use async_trait::async_trait;
use rd_core::{CaptchaAnswer, CaptchaChallenge, CaptchaKind, CaptchaSolverId, SolverType};
use tokio_util::sync::CancellationToken;

use crate::solver::{CaptchaSolver, SolverError};

/// Supported remote kinds (all kinds are visible through the CaptchaAPI namespace).
pub const MYJD_SUPPORTED_KINDS: &[CaptchaKind] = &[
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

/// Remote solving transport (MyJDownloader device connection or local API).
#[async_trait]
pub trait MyJdRemoteSolver: Send + Sync {
    /// Solve the challenge remotely.
    async fn solve_remote(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError>;
}

/// `CaptchaSolver` adapter over a [`MyJdRemoteSolver`] (`myjdremote`).
pub struct MyJdRemoteService {
    id: CaptchaSolverId,
    delegate: Arc<dyn MyJdRemoteSolver>,
}

impl std::fmt::Debug for MyJdRemoteService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyJdRemoteService")
            .field("id", &self.id)
            .finish()
    }
}

impl MyJdRemoteService {
    /// Wrap a remote solver with the default `myjdremote` id.
    pub fn new(delegate: Arc<dyn MyJdRemoteSolver>) -> Self {
        Self {
            id: CaptchaSolverId::new("myjdremote"),
            delegate,
        }
    }

    /// Override the solver id.
    pub fn with_id(mut self, id: CaptchaSolverId) -> Self {
        self.id = id;
        self
    }
}

#[async_trait]
impl CaptchaSolver for MyJdRemoteService {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdRemoteMyJd
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        MYJD_SUPPORTED_KINDS
    }

    fn requires_human(&self) -> bool {
        true
    }

    fn is_local(&self) -> bool {
        false
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        self.delegate.solve_remote(challenge, cancel).await
    }
}
