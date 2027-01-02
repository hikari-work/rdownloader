//! Declarative plugin DSL: schema, validation and bounded interpreter.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use rd_core::Availability;
use rd_http::{BrowserProfile, RequestSpec, ResponseBody};
use rd_plugin_api::PluginContext;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::DeclError;
use crate::html::parse_html_form_matching;

/// Maximum number of steps in one declarative program.
pub const MAX_STEPS: usize = 200;
/// Maximum number of regex steps in one program.
pub const MAX_REGEX_COUNT: usize = 100;
/// Maximum byte length of a single regex pattern.
pub const MAX_REGEX_BYTES: usize = 4096;
/// Maximum byte length of a single template string.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
/// Maximum response bytes buffered by the interpreter.
pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
/// Minimum per-request timeout in milliseconds.
pub const MIN_TIMEOUT_MS: u64 = 1_000;
/// Maximum per-request timeout in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 60_000;
/// Default per-request timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Maximum manual redirect hops.
pub const MAX_REDIRECT_HOPS: usize = 20;

fn default_true() -> bool {
    true
}

fn default_group() -> usize {
    1
}

fn default_schema_version() -> u32 {
    1
}

/// Declarative plugin program parsed from `plugin.decl.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DslProgram {
    /// DSL schema version; must be `1`.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Ordered steps executed for each invocation.
    pub steps: Vec<Step>,
    /// Outputs projected from the final machine state.
    #[serde(default)]
    pub output: DslOutputSpec,
}

/// One DSL step; tagged by `"op"` in JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Step {
    /// Send an HTTP request and store the response as the current page.
    Request {
        /// HTTP method; defaults to `POST` with `form` and `GET` otherwise.
        #[serde(default)]
        method: Option<String>,
        /// Request URL template; may be relative to the previous response URL.
        url: String,
        /// Header templates.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Request body template.
        #[serde(default)]
        body: Option<String>,
        /// Form fields serialized as `application/x-www-form-urlencoded`.
        #[serde(default)]
        form: Option<BTreeMap<String, String>>,
        /// Follow HTTP redirects automatically.
        #[serde(default = "default_true")]
        follow_redirects: bool,
        /// Request timeout override in milliseconds (clamped).
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    /// Extract a regex capture into a variable; `${field:N}` captures group `N`.
    ExtractRegex {
        /// Regex pattern.
        pattern: String,
        /// Selected capture group stored in `field`; defaults to `1`.
        #[serde(default = "default_group")]
        group: usize,
        /// Variable name.
        field: String,
        /// Template selecting the regex input; defaults to the response body.
        #[serde(default)]
        source: Option<String>,
    },
    /// Resolve a JSON pointer in a JSON document into a variable.
    ExtractJson {
        /// RFC 6901 JSON pointer.
        pointer: String,
        /// Variable name.
        field: String,
        /// Template selecting the JSON input; defaults to the response body.
        #[serde(default)]
        source: Option<String>,
    },
    /// Replace regex matches in a template and store the result in a variable.
    RegexReplace {
        /// Input template.
        source: String,
        /// Regex pattern.
        pattern: String,
        /// Replacement template (regex `$1` capture refs allowed).
        replacement: String,
        /// Variable name.
        field: String,
    },
    /// Record a property on the invocation output and expose it as a variable.
    SetProperty {
        /// Property name.
        name: String,
        /// Property value template.
        value: String,
    },
    /// Manually follow `Location` redirects from the current response URL.
    FollowRedirect {
        /// Header templates sent on every hop.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Hop limit override (clamped to the engine limit).
        #[serde(default)]
        max_hops: Option<usize>,
    },
    /// Parse an HTML form from the current page and submit it.
    FormSubmit {
        /// Action template; defaults to the parsed form action.
        #[serde(default)]
        action: Option<String>,
        /// Method override; defaults to the parsed form method.
        #[serde(default)]
        method: Option<String>,
        /// Extra or overriding form fields.
        #[serde(default)]
        fields: BTreeMap<String, String>,
        /// Regex selecting which `<form>` block to submit.
        #[serde(default)]
        form_regex: Option<String>,
        /// Header templates.
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

/// Output projection of a declarative program.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DslOutputSpec {
    /// Download URL template.
    #[serde(default)]
    pub url: Option<String>,
    /// Filename template.
    #[serde(default)]
    pub filename: Option<String>,
    /// Size template; must expand to an integer.
    #[serde(default)]
    pub size: Option<String>,
    /// Header templates applied to the download request.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Availability template: `online`, `offline`, `uncheckable` or `unchecked`.
    #[serde(default)]
    pub availability: Option<String>,
}

/// Interpreter result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DslOutput {
    /// Resolved download/redirect URL, when produced.
    pub url: Option<String>,
    /// Resolved filename, when produced.
    pub filename: Option<String>,
    /// Resolved file size in bytes, when produced.
    pub size: Option<i64>,
    /// Extra headers for the download request.
    pub headers: Vec<(String, String)>,
    /// Availability declared by the program.
    pub availability: Option<Availability>,
    /// Properties recorded through `set_property`.
    pub properties: BTreeMap<String, Value>,
}

/// Runtime bounds for [`DslEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DslLimits {
    /// Maximum executed steps.
    pub max_steps: usize,
    /// Maximum buffered response bytes.
    pub max_response_bytes: usize,
    /// Minimum per-request timeout in milliseconds.
    pub min_timeout_ms: u64,
    /// Maximum per-request timeout in milliseconds.
    pub max_timeout_ms: u64,
    /// Default per-request timeout in milliseconds.
    pub default_timeout_ms: u64,
    /// Maximum manual redirect hops.
    pub max_redirect_hops: usize,
}

impl Default for DslLimits {
    fn default() -> Self {
        Self {
            max_steps: MAX_STEPS,
            max_response_bytes: MAX_RESPONSE_BYTES,
            min_timeout_ms: MIN_TIMEOUT_MS,
            max_timeout_ms: MAX_TIMEOUT_MS,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_redirect_hops: MAX_REDIRECT_HOPS,
        }
    }
}

impl DslLimits {
    /// Clamp a requested timeout (milliseconds) into `[min_timeout_ms, max_timeout_ms]`.
    pub fn clamp_timeout_ms(&self, requested_ms: Option<u64>) -> u64 {
        let requested = requested_ms.unwrap_or(self.default_timeout_ms);
        requested.clamp(self.min_timeout_ms, self.max_timeout_ms)
    }
}

impl DslProgram {
    /// Parse and validate a `plugin.decl.json` document.
    pub fn parse_json(input: &str) -> Result<Self, DeclError> {
        let program: Self =
            serde_json::from_str(input).map_err(|e| DeclError::InvalidProgram(e.to_string()))?;
        program.validate()?;
        Ok(program)
    }

    /// Validate schema version, step count, regexes and template sizes.
    pub fn validate(&self) -> Result<(), DeclError> {
        if self.schema_version != 1 {
            return Err(DeclError::InvalidProgram(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.steps.is_empty() {
            return Err(DeclError::InvalidProgram("steps must not be empty".into()));
        }
        if self.steps.len() > MAX_STEPS {
            return Err(DeclError::InvalidProgram(format!(
                "too many steps: {} (max {MAX_STEPS})",
                self.steps.len()
            )));
        }
        let mut regex_count = 0usize;
        for (index, step) in self.steps.iter().enumerate() {
            step.validate(index, &mut regex_count)?;
        }
        check_template_opt(self.output.url.as_deref(), "output.url")?;
        check_template_opt(self.output.filename.as_deref(), "output.filename")?;
        check_template_opt(self.output.size.as_deref(), "output.size")?;
        check_template_opt(self.output.availability.as_deref(), "output.availability")?;
        for (name, value) in &self.output.headers {
            check_template(name, "output.headers")?;
            check_template(value, "output.headers")?;
        }
        Ok(())
    }
}

impl Step {
    fn validate(&self, index: usize, regex_count: &mut usize) -> Result<(), DeclError> {
        let at = |what: &str| format!("step {index} ({what})");
        match self {
            Self::Request {
                method,
                url,
                headers,
                body,
                form,
                follow_redirects: _,
                timeout_ms: _,
            } => {
                if body.is_some() && form.is_some() {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: request has both body and form",
                        at("request")
                    )));
                }
                if let Some(method) = method {
                    if method.trim().is_empty() {
                        return Err(DeclError::InvalidProgram(format!(
                            "{}: empty method",
                            at("request")
                        )));
                    }
                }
                check_template(url, &at("request.url"))?;
                check_template_opt(body.as_deref(), &at("request.body"))?;
                for (name, value) in headers {
                    check_template(name, &at("request.headers"))?;
                    check_template(value, &at("request.headers"))?;
                }
                if let Some(form) = form {
                    for (name, value) in form {
                        check_template(name, &at("request.form"))?;
                        check_template(value, &at("request.form"))?;
                    }
                }
            }
            Self::ExtractRegex {
                pattern,
                group: _,
                field,
                source,
            } => {
                check_regex(pattern, regex_count, &at("extract_regex"))?;
                if field.is_empty() {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: empty field",
                        at("extract_regex")
                    )));
                }
                check_template_opt(source.as_deref(), &at("extract_regex.source"))?;
            }
            Self::ExtractJson {
                pointer,
                field,
                source,
            } => {
                if !pointer.is_empty() && !pointer.starts_with('/') {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: json pointer must start with '/'",
                        at("extract_json")
                    )));
                }
                if field.is_empty() {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: empty field",
                        at("extract_json")
                    )));
                }
                check_template_opt(source.as_deref(), &at("extract_json.source"))?;
            }
            Self::RegexReplace {
                source,
                pattern,
                replacement,
                field,
            } => {
                check_regex(pattern, regex_count, &at("regex_replace"))?;
                check_template(source, &at("regex_replace.source"))?;
                check_template(replacement, &at("regex_replace.replacement"))?;
                if field.is_empty() {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: empty field",
                        at("regex_replace")
                    )));
                }
            }
            Self::SetProperty { name, value } => {
                if name.is_empty() {
                    return Err(DeclError::InvalidProgram(format!(
                        "{}: empty name",
                        at("set_property")
                    )));
                }
                check_template(value, &at("set_property.value"))?;
            }
            Self::FollowRedirect { headers, max_hops } => {
                if let Some(hops) = max_hops {
                    if *hops == 0 {
                        return Err(DeclError::InvalidProgram(format!(
                            "{}: max_hops must be positive",
                            at("follow_redirect")
                        )));
                    }
                }
                for (name, value) in headers {
                    check_template(name, &at("follow_redirect.headers"))?;
                    check_template(value, &at("follow_redirect.headers"))?;
                }
            }
            Self::FormSubmit {
                action,
                method,
                fields,
                form_regex,
                headers,
            } => {
                check_template_opt(action.as_deref(), &at("form_submit.action"))?;
                if let Some(method) = method {
                    if method.trim().is_empty() {
                        return Err(DeclError::InvalidProgram(format!(
                            "{}: empty method",
                            at("form_submit")
                        )));
                    }
                }
                for (name, value) in fields {
                    check_template(name, &at("form_submit.fields"))?;
                    check_template(value, &at("form_submit.fields"))?;
                }
                if let Some(pattern) = form_regex {
                    check_regex(pattern, regex_count, &at("form_submit.form_regex"))?;
                }
                for (name, value) in headers {
                    check_template(name, &at("form_submit.headers"))?;
                    check_template(value, &at("form_submit.headers"))?;
                }
            }
        }
        Ok(())
    }
}

fn check_template(template: &str, what: &str) -> Result<(), DeclError> {
    if template.len() > MAX_TEMPLATE_BYTES {
        return Err(DeclError::InvalidProgram(format!(
            "{what}: template exceeds {MAX_TEMPLATE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn check_template_opt(template: Option<&str>, what: &str) -> Result<(), DeclError> {
    match template {
        Some(template) => check_template(template, what),
        None => Ok(()),
    }
}

fn check_regex(pattern: &str, regex_count: &mut usize, what: &str) -> Result<(), DeclError> {
    if pattern.len() > MAX_REGEX_BYTES {
        return Err(DeclError::InvalidProgram(format!(
            "{what}: regex exceeds {MAX_REGEX_BYTES} bytes"
        )));
    }
    *regex_count += 1;
    if *regex_count > MAX_REGEX_COUNT {
        return Err(DeclError::InvalidProgram(format!(
            "{what}: more than {MAX_REGEX_COUNT} regexes"
        )));
    }
    Regex::new(pattern)
        .map(|_| ())
        .map_err(|e| DeclError::InvalidRegex(format!("{pattern}: {e}")))
}

static VAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_.:-]*)\}").expect("variable template regex is valid")
});

fn expand_template(
    template: &str,
    mut lookup: impl FnMut(&str) -> Result<String, DeclError>,
) -> Result<String, DeclError> {
    let mut out = String::with_capacity(template.len());
    let mut last = 0usize;
    for caps in VAR_RE.captures_iter(template) {
        let Some(whole) = caps.get(0) else {
            continue;
        };
        let Some(name) = caps.get(1) else {
            continue;
        };
        out.push_str(&template[last..whole.start()]);
        out.push_str(&lookup(name.as_str())?);
        last = whole.end();
    }
    out.push_str(&template[last..]);
    Ok(out)
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn parse_availability(raw: &str) -> Option<Availability> {
    match raw.to_ascii_lowercase().as_str() {
        "online" => Some(Availability::Online),
        "offline" => Some(Availability::Offline),
        "uncheckable" => Some(Availability::Uncheckable),
        "unchecked" => Some(Availability::Unchecked),
        _ => None,
    }
}

fn encode_form_pairs(pairs: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish()
}

fn build_request_spec(
    method: &str,
    url: Url,
    headers: Vec<(String, String)>,
    body: Option<String>,
    follow_redirects: bool,
    timeout: Duration,
) -> RequestSpec {
    let mut spec = RequestSpec::new(method.to_string(), url)
        .follow_redirects(follow_redirects)
        .timeout(timeout);
    if let Some(body) = body {
        spec = spec.body(body);
    }
    for (name, value) in headers {
        spec = spec.header(name, value);
    }
    spec
}

/// Read a response body while enforcing `max` bytes.
pub(crate) async fn read_body_capped(body: ResponseBody, max: usize) -> Result<Vec<u8>, DeclError> {
    use futures::StreamExt;
    let mut stream = body.stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| DeclError::Http(e.to_string()))?;
        if out.len() + chunk.len() > max {
            return Err(DeclError::ResponseTooLarge(max));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Stateless interpreter for [`DslProgram`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DslEngine;

impl DslEngine {
    /// Execute `program` with default [`DslLimits`].
    pub async fn execute(
        program: &DslProgram,
        ctx: &PluginContext,
        profile: &mut BrowserProfile,
        initial_vars: &BTreeMap<String, String>,
    ) -> Result<DslOutput, DeclError> {
        Self::execute_with_limits(program, ctx, profile, initial_vars, &DslLimits::default()).await
    }

    /// Execute `program` with explicit runtime bounds.
    pub async fn execute_with_limits(
        program: &DslProgram,
        ctx: &PluginContext,
        profile: &mut BrowserProfile,
        initial_vars: &BTreeMap<String, String>,
        limits: &DslLimits,
    ) -> Result<DslOutput, DeclError> {
        let mut machine = Machine {
            ctx,
            vars: initial_vars.clone(),
            properties: BTreeMap::new(),
            body: String::new(),
            status: 0,
            response_url: None,
            headers: Vec::new(),
            steps: 0,
            limits: *limits,
        };
        for step in &program.steps {
            machine.steps += 1;
            if machine.steps > limits.max_steps {
                return Err(DeclError::StepBudgetExceeded(limits.max_steps));
            }
            if ctx.cancel.is_cancelled() {
                return Err(DeclError::Cancelled);
            }
            machine.exec_step(step, profile).await?;
        }
        machine.finish(&program.output)
    }
}

struct Machine<'a> {
    ctx: &'a PluginContext,
    vars: BTreeMap<String, String>,
    properties: BTreeMap<String, Value>,
    body: String,
    status: u16,
    response_url: Option<Url>,
    headers: Vec<(String, String)>,
    steps: usize,
    limits: DslLimits,
}

impl Machine<'_> {
    fn resolve(&self, name: &str) -> Result<String, DeclError> {
        if let Some(value) = self.vars.get(name) {
            return Ok(value.clone());
        }
        if name == "body" {
            return Ok(self.body.clone());
        }
        if name == "status" {
            return Ok(self.status.to_string());
        }
        if name == "response_url" {
            return self
                .response_url
                .as_ref()
                .map(Url::to_string)
                .ok_or_else(|| DeclError::UnknownVariable(name.to_string()));
        }
        if let Some(header) = name.strip_prefix("header.") {
            return self
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(header))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| DeclError::UnknownVariable(name.to_string()));
        }
        if let Some(key) = name.strip_prefix("config.") {
            return self
                .ctx
                .config
                .get(key)
                .map(|v| value_to_string(&v))
                .ok_or_else(|| DeclError::UnknownVariable(name.to_string()));
        }
        Err(DeclError::UnknownVariable(name.to_string()))
    }

    fn expand(&self, template: &str) -> Result<String, DeclError> {
        expand_template(template, |name| self.resolve(name))
    }

    fn expand_optional(&self, template: Option<&str>) -> Result<Option<String>, DeclError> {
        let Some(template) = template else {
            return Ok(None);
        };
        let expanded = self.expand(template)?;
        let trimmed = expanded.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_string()))
        }
    }

    fn expand_headers(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, String)>, DeclError> {
        let mut out = Vec::with_capacity(headers.len());
        for (name, template) in headers {
            out.push((name.clone(), self.expand(template)?));
        }
        Ok(out)
    }

    fn expand_fields(
        &self,
        fields: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, String)>, DeclError> {
        let mut out = Vec::with_capacity(fields.len());
        for (name, template) in fields {
            out.push((name.clone(), self.expand(template)?));
        }
        Ok(out)
    }

    fn resolve_http_url(&self, raw: &str) -> Result<Url, DeclError> {
        let url = match Url::parse(raw) {
            Ok(url) => url,
            Err(_) => match &self.response_url {
                Some(base) => base
                    .join(raw)
                    .map_err(|e| DeclError::Url(format!("{raw}: {e}")))?,
                None => return Err(DeclError::Url(format!("{raw}: relative url without base"))),
            },
        };
        if !matches!(url.scheme(), "http" | "https") {
            return Err(DeclError::UnsupportedScheme(url.scheme().to_string()));
        }
        Ok(url)
    }

    async fn send(
        &mut self,
        spec: RequestSpec,
        profile: &mut BrowserProfile,
    ) -> Result<(), DeclError> {
        if self.ctx.cancel.is_cancelled() {
            return Err(DeclError::Cancelled);
        }
        let resp = self
            .ctx
            .http
            .request(profile, spec)
            .await
            .map_err(|e| DeclError::Http(e.to_string()))?;
        let status = resp.status;
        let response_url = resp.url.clone();
        let headers = resp.headers.clone();
        let body = read_body_capped(resp.body, self.limits.max_response_bytes).await?;
        self.status = status;
        self.response_url = Some(response_url);
        self.headers = headers;
        self.body = String::from_utf8_lossy(&body).into_owned();
        Ok(())
    }

    async fn exec_step(
        &mut self,
        step: &Step,
        profile: &mut BrowserProfile,
    ) -> Result<(), DeclError> {
        match step {
            Step::Request {
                method,
                url,
                headers,
                body,
                form,
                follow_redirects,
                timeout_ms,
            } => {
                let method_name = method.clone().unwrap_or_else(|| {
                    if form.is_some() {
                        "POST".to_string()
                    } else {
                        "GET".to_string()
                    }
                });
                let url_str = self.expand(url)?;
                let parsed = self.resolve_http_url(&url_str)?;
                let mut header_list = self.expand_headers(headers)?;
                let mut body_value = match body {
                    Some(template) => Some(self.expand(template)?),
                    None => None,
                };
                if let Some(form) = form {
                    if body_value.is_some() {
                        return Err(DeclError::InvalidProgram(
                            "request step has both body and form".into(),
                        ));
                    }
                    let pairs = self.expand_fields(form)?;
                    body_value = Some(encode_form_pairs(&pairs));
                    if !header_list
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    {
                        header_list.push((
                            "Content-Type".to_string(),
                            "application/x-www-form-urlencoded".to_string(),
                        ));
                    }
                }
                let timeout = Duration::from_millis(self.limits.clamp_timeout_ms(*timeout_ms));
                let spec = build_request_spec(
                    &method_name,
                    parsed,
                    header_list,
                    body_value,
                    *follow_redirects,
                    timeout,
                );
                self.send(spec, profile).await?;
            }
            Step::ExtractRegex {
                pattern,
                group,
                field,
                source,
            } => {
                let regex = Regex::new(pattern)
                    .map_err(|e| DeclError::InvalidRegex(format!("{pattern}: {e}")))?;
                let text: Cow<'_, str> = match source {
                    Some(template) => Cow::Owned(self.expand(template)?),
                    None => Cow::Borrowed(self.body.as_str()),
                };
                let caps = regex
                    .captures(&text)
                    .ok_or_else(|| DeclError::PatternNotFound(pattern.clone()))?;
                let selected = caps.get(*group).ok_or_else(|| DeclError::MissingCapture {
                    group: *group,
                    pattern: pattern.clone(),
                })?;
                self.vars
                    .insert(field.clone(), selected.as_str().to_string());
                for i in 0..caps.len() {
                    let key = format!("{field}:{i}");
                    match caps.get(i) {
                        Some(m) => {
                            self.vars.insert(key, m.as_str().to_string());
                        }
                        None => {
                            self.vars.remove(&key);
                        }
                    }
                }
            }
            Step::ExtractJson {
                pointer,
                field,
                source,
            } => {
                let text: Cow<'_, str> = match source {
                    Some(template) => Cow::Owned(self.expand(template)?),
                    None => Cow::Borrowed(self.body.as_str()),
                };
                let value: Value =
                    serde_json::from_str(&text).map_err(|e| DeclError::Json(e.to_string()))?;
                let target = value
                    .pointer(pointer.as_str())
                    .ok_or_else(|| DeclError::MissingJsonPointer(pointer.clone()))?;
                self.vars.insert(field.clone(), value_to_string(target));
            }
            Step::RegexReplace {
                source,
                pattern,
                replacement,
                field,
            } => {
                let text = self.expand(source)?;
                let regex = Regex::new(pattern)
                    .map_err(|e| DeclError::InvalidRegex(format!("{pattern}: {e}")))?;
                let replacement = self.expand(replacement)?;
                let replaced = regex.replace_all(&text, replacement.as_str());
                self.vars.insert(field.clone(), replaced.into_owned());
            }
            Step::SetProperty { name, value } => {
                let expanded = self.expand(value)?;
                self.vars.insert(name.clone(), expanded.clone());
                self.properties
                    .insert(name.clone(), Value::String(expanded));
            }
            Step::FollowRedirect { headers, max_hops } => {
                let limit = max_hops
                    .unwrap_or(self.limits.max_redirect_hops)
                    .clamp(1, self.limits.max_redirect_hops.max(1));
                let current = self.response_url.clone().ok_or_else(|| {
                    DeclError::InvalidProgram("follow_redirect before any response".into())
                })?;
                let header_list = self.expand_headers(headers)?;
                let mut visited = std::collections::BTreeSet::new();
                visited.insert(current.to_string());
                let mut hops = 0usize;
                let mut pending = None;
                if matches!(self.status, 301 | 302 | 303 | 307 | 308) {
                    if let Some(location) = self
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.clone())
                    {
                        let next = current
                            .join(location.trim())
                            .map_err(|e| DeclError::Url(e.to_string()))?;
                        hops += 1;
                        if hops > limit {
                            return Err(DeclError::TooManyRedirects(limit));
                        }
                        if !visited.insert(next.to_string()) {
                            return Err(DeclError::RedirectLoop(next.to_string()));
                        }
                        pending = Some(next);
                    }
                }
                let mut current = current;
                loop {
                    if self.ctx.cancel.is_cancelled() {
                        return Err(DeclError::Cancelled);
                    }
                    let target = match pending.take() {
                        Some(target) => target,
                        None => current.clone(),
                    };
                    let timeout = Duration::from_millis(self.limits.clamp_timeout_ms(None));
                    let spec = build_request_spec(
                        "GET",
                        target.clone(),
                        header_list.clone(),
                        None,
                        false,
                        timeout,
                    );
                    let resp = self
                        .ctx
                        .http
                        .request(profile, spec)
                        .await
                        .map_err(|e| DeclError::Http(e.to_string()))?;
                    let status = resp.status;
                    if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(location) = resp.header("location").map(str::to_string) {
                            let next = target
                                .join(location.trim())
                                .map_err(|e| DeclError::Url(e.to_string()))?;
                            hops += 1;
                            if hops > limit {
                                return Err(DeclError::TooManyRedirects(limit));
                            }
                            if !visited.insert(next.to_string()) {
                                return Err(DeclError::RedirectLoop(next.to_string()));
                            }
                            current = next;
                            continue;
                        }
                    }
                    let response_url = resp.url.clone();
                    let response_headers = resp.headers.clone();
                    let body = read_body_capped(resp.body, self.limits.max_response_bytes).await?;
                    self.status = status;
                    self.response_url = Some(response_url);
                    self.headers = response_headers;
                    self.body = String::from_utf8_lossy(&body).into_owned();
                    break;
                }
            }
            Step::FormSubmit {
                action,
                method,
                fields,
                form_regex,
                headers,
            } => {
                let base = self.response_url.clone().ok_or_else(|| {
                    DeclError::InvalidProgram("form_submit before any response".into())
                })?;
                let html = self.body.clone();
                let selector = match form_regex {
                    Some(pattern) => Some(
                        Regex::new(pattern)
                            .map_err(|e| DeclError::InvalidRegex(format!("{pattern}: {e}")))?,
                    ),
                    None => None,
                };
                let form = parse_html_form_matching(&html, selector.as_ref()).ok_or_else(|| {
                    DeclError::FormNotFound(form_regex.clone().unwrap_or_else(|| base.to_string()))
                })?;
                let target_raw = match action {
                    Some(template) if !template.trim().is_empty() => self.expand(template)?,
                    _ => form.action.clone(),
                };
                let target = if target_raw.trim().is_empty() {
                    base.clone()
                } else {
                    base.join(target_raw.trim())
                        .map_err(|e| DeclError::Url(e.to_string()))?
                };
                let mut inputs = form.inputs.clone();
                for (name, template) in fields {
                    let value = self.expand(template)?;
                    if let Some(slot) = inputs.iter_mut().find(|(k, _)| k == name) {
                        slot.1 = value;
                    } else {
                        inputs.push((name.clone(), value));
                    }
                }
                let method_name = method
                    .clone()
                    .unwrap_or_else(|| form.method.clone())
                    .to_ascii_uppercase();
                let mut header_list = self.expand_headers(headers)?;
                let timeout = Duration::from_millis(self.limits.clamp_timeout_ms(None));
                let (target_url, body_value) = if method_name == "GET" {
                    let query = encode_form_pairs(&inputs);
                    let mut url = target;
                    if !query.is_empty() {
                        let combined = match url.query() {
                            Some(existing) if !existing.is_empty() => {
                                format!("{existing}&{query}")
                            }
                            _ => query,
                        };
                        url.set_query(Some(&combined));
                    }
                    (url, None)
                } else {
                    let body = encode_form_pairs(&inputs);
                    if !header_list
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    {
                        header_list.push((
                            "Content-Type".to_string(),
                            "application/x-www-form-urlencoded".to_string(),
                        ));
                    }
                    (target, Some(body))
                };
                let spec = build_request_spec(
                    &method_name,
                    target_url,
                    header_list,
                    body_value,
                    true,
                    timeout,
                );
                self.send(spec, profile).await?;
            }
        }
        Ok(())
    }

    fn resolve_output_url(&self, raw: &str) -> Result<String, DeclError> {
        let parsed = match Url::parse(raw) {
            Ok(url) => url,
            Err(_) => match &self.response_url {
                Some(base) => base
                    .join(raw)
                    .map_err(|e| DeclError::Url(format!("{raw}: {e}")))?,
                None => return Err(DeclError::InvalidOutput(format!("invalid url: {raw}"))),
            },
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(DeclError::UnsupportedScheme(parsed.scheme().to_string()));
        }
        Ok(parsed.to_string())
    }

    fn finish(&mut self, output: &DslOutputSpec) -> Result<DslOutput, DeclError> {
        let url = match self.expand_optional(output.url.as_deref())? {
            Some(raw) => Some(self.resolve_output_url(&raw)?),
            None => None,
        };
        let filename = self.expand_optional(output.filename.as_deref())?;
        let size =
            match self.expand_optional(output.size.as_deref())? {
                Some(raw) => Some(raw.parse::<i64>().map_err(|_| {
                    DeclError::InvalidOutput(format!("size is not an integer: {raw}"))
                })?),
                None => None,
            };
        let availability =
            match self.expand_optional(output.availability.as_deref())? {
                Some(raw) => Some(parse_availability(&raw).ok_or_else(|| {
                    DeclError::InvalidOutput(format!("unknown availability: {raw}"))
                })?),
                None => None,
            };
        let mut headers = Vec::with_capacity(output.headers.len());
        for (name, template) in &output.headers {
            headers.push((name.clone(), self.expand(template)?));
        }
        Ok(DslOutput {
            url,
            filename,
            size,
            headers,
            availability,
            properties: std::mem::take(&mut self.properties),
        })
    }
}
