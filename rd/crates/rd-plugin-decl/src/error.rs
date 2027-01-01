//! Errors produced by the declarative DSL interpreter and crawler rule engine.

/// Failure while loading, validating, or executing a declarative plugin or crawler rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeclError {
    /// HTTP transport or protocol failure.
    #[error("http error: {0}")]
    Http(String),
    /// URL could not be parsed or resolved.
    #[error("invalid url: {0}")]
    Url(String),
    /// URL scheme is not allowed for declarative plugins.
    #[error("unsupported url scheme: {0}")]
    UnsupportedScheme(String),
    /// Regex failed to compile.
    #[error("invalid regex: {0}")]
    InvalidRegex(String),
    /// Template referenced a variable that is not defined.
    #[error("unknown variable: {0}")]
    UnknownVariable(String),
    /// Regex extraction found no match.
    #[error("pattern did not match: {0}")]
    PatternNotFound(String),
    /// Regex matched but the requested capture group is missing or did not participate.
    #[error("missing capture group {group} for pattern {pattern}")]
    MissingCapture { group: usize, pattern: String },
    /// JSON pointer did not resolve.
    #[error("json pointer not found: {0}")]
    MissingJsonPointer(String),
    /// JSON body could not be parsed.
    #[error("json parse error: {0}")]
    Json(String),
    /// Runtime step budget exceeded.
    #[error("step budget exceeded: {0}")]
    StepBudgetExceeded(usize),
    /// Response body exceeded the configured byte cap.
    #[error("response exceeds {0} bytes")]
    ResponseTooLarge(usize),
    /// Too many redirect hops.
    #[error("redirect limit exceeded: {0}")]
    TooManyRedirects(usize),
    /// Redirect chain revisited a URL.
    #[error("redirect loop: {0}")]
    RedirectLoop(String),
    /// HTML page had no form matching the selector.
    #[error("no matching form: {0}")]
    FormNotFound(String),
    /// Declarative program failed validation.
    #[error("invalid program: {0}")]
    InvalidProgram(String),
    /// Crawler rule definition is not usable.
    #[error("invalid rule: {0}")]
    InvalidRule(String),
    /// Program output could not be mapped to a value.
    #[error("invalid output: {0}")]
    InvalidOutput(String),
    /// Cancellation token was tripped.
    #[error("cancelled")]
    Cancelled,
}
