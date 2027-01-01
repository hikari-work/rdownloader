//! JAC-lite: local OCR hook for `IMAGE` captchas only (docs §7).
//! The default engine never claims accuracy: without an injected [`OcrEngine`] it
//! returns `Unsolvable` immediately and needs no network.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{CaptchaAnswer, CaptchaChallenge, CaptchaKind, CaptchaSolverId, SolverType};
use tokio_util::sync::CancellationToken;

use crate::solver::{CaptchaSolver, SolverError};

/// OCR failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OcrError {
    /// No text recognized.
    #[error("no text recognized")]
    Unsolvable,
    /// OCR backend failed.
    #[error("ocr failed: {0}")]
    Failed(String),
}

/// Pluggable OCR backend for JAC-lite.
pub trait OcrEngine: Send + Sync {
    /// Recognize text from PNG image bytes. Must not perform network I/O.
    fn recognize(&self, image_png: &[u8]) -> Result<String, OcrError>;
}

/// Default engine: always reports unsolvable (no embedded training data in P0).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopOcrEngine;

impl OcrEngine for NoopOcrEngine {
    fn recognize(&self, _image_png: &[u8]) -> Result<String, OcrError> {
        Err(OcrError::Unsolvable)
    }
}

/// JAC-lite solver: `IMAGE` only, bounded window, deterministic, no network.
pub struct JacLiteSolver {
    id: CaptchaSolverId,
    engine: Arc<dyn OcrEngine>,
    window: Duration,
}

impl std::fmt::Debug for JacLiteSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JacLiteSolver")
            .field("id", &self.id)
            .field("window", &self.window)
            .finish()
    }
}

impl Default for JacLiteSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl JacLiteSolver {
    /// Solver with the default `jac` id and no OCR engine.
    pub fn new() -> Self {
        Self::with_engine(NoopOcrEngine)
    }

    /// Solver with an injected OCR engine.
    pub fn with_engine(engine: impl OcrEngine + 'static) -> Self {
        Self {
            id: CaptchaSolverId::new("jac"),
            engine: Arc::new(engine),
            window: Duration::from_secs(2),
        }
    }

    /// Override the bounded recognition window (default 2 s).
    pub fn with_window(mut self, window: Duration) -> Self {
        self.window = window;
        self
    }

    /// Override the solver id.
    pub fn with_id(mut self, id: CaptchaSolverId) -> Self {
        self.id = id;
        self
    }
}

#[async_trait]
impl CaptchaSolver for JacLiteSolver {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdLocal
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        &[CaptchaKind::Image]
    }

    fn requires_human(&self) -> bool {
        false
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        if challenge.kind != CaptchaKind::Image {
            return Err(SolverError::Unsolvable);
        }
        let Some(image) = challenge.image_png.clone() else {
            return Err(SolverError::Unsolvable);
        };
        let engine = self.engine.clone();
        let work = tokio::task::spawn_blocking(move || engine.recognize(&image));
        let result = tokio::select! {
            joined = work => match joined {
                Ok(Ok(text)) => Ok(text),
                Ok(Err(OcrError::Unsolvable)) => Err(SolverError::Unsolvable),
                Ok(Err(OcrError::Failed(msg))) => Err(SolverError::Failed(msg)),
                Err(err) => Err(SolverError::Failed(err.to_string())),
            },
            _ = tokio::time::sleep(self.window) => Err(SolverError::Timeout),
            _ = cancel.cancelled() => Err(SolverError::Cancelled),
        };
        match result? {
            text if text.trim().is_empty() => Err(SolverError::Unsolvable),
            text => Ok(CaptchaAnswer::Text(text.trim().to_owned())),
        }
    }
}
