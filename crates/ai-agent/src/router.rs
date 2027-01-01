//! Multi-provider AI failover router with token/cost budget.
//!
//! Transport is injectable: production uses reqwest (blocking, rustls),
//! tests use a mock. The router never prints anything and never puts a
//! secret in an error message, an attempt record, or a result.
//! Rust port of the retired `scripts/ai_agent/router.py`.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};

use crate::health::{now_epoch, HealthStore};
use crate::providers::Provider;
use crate::redactor::Redactor;
use crate::schema::validate_response;

#[derive(Debug, Clone)]
pub enum RouterError {
    NoProviders(String),
    AllProvidersFailed {
        attempts: Vec<Attempt>,
    },
    BudgetExceeded(String),
    /// A 4xx (other than 401/403/429): the request itself is wrong, so
    /// failing over would only repeat the same error everywhere.
    NonRetryable {
        provider_id: String,
        status: u16,
    },
}

impl std::fmt::Display for RouterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouterError::NoProviders(msg) | RouterError::BudgetExceeded(msg) => {
                write!(f, "{msg}")
            }
            RouterError::AllProvidersFailed { attempts } => {
                let summary = if attempts.is_empty() {
                    "none available (all in cooldown)".to_string()
                } else {
                    attempts
                        .iter()
                        .map(|a| {
                            format!(
                                "{}:{}",
                                a.provider_id,
                                a.failure_class.as_deref().unwrap_or("none")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                write!(f, "all providers failed ({summary})")
            }
            RouterError::NonRetryable {
                provider_id,
                status,
            } => write!(f, "provider {provider_id} rejected request (HTTP {status})"),
        }
    }
}

impl std::error::Error for RouterError {}

#[derive(Debug, Clone, PartialEq)]
pub struct TransportResponse {
    pub status: u16,
    pub body: String,
    pub headers: HashMap<String, String>,
}

impl TransportResponse {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            headers: HashMap::new(),
        }
    }

    pub fn with_headers(
        status: u16,
        body: impl Into<String>,
        headers: HashMap<String, String>,
    ) -> Self {
        Self {
            status,
            body: body.into(),
            headers,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TransportError {
    Timeout,
    Network(String),
}

/// Injectable HTTP transport. Implementations may return
/// [`TransportError::Timeout`] / [`TransportError::Network`] for timeout /
/// network failures; HTTP error statuses are normal responses.
pub trait Transport {
    fn send(
        &mut self,
        provider: &Provider,
        payload: &Value,
        timeout_seconds: f64,
    ) -> Result<TransportResponse, TransportError>;
}

impl<F> Transport for F
where
    F: FnMut(&Provider, &Value, f64) -> Result<TransportResponse, TransportError>,
{
    fn send(
        &mut self,
        provider: &Provider,
        payload: &Value,
        timeout_seconds: f64,
    ) -> Result<TransportResponse, TransportError> {
        self(provider, payload, timeout_seconds)
    }
}

/// Default OpenAI-compatible chat-completions transport (reqwest blocking).
#[derive(Default)]
pub struct ReqwestTransport {
    client: Option<reqwest::blocking::Client>,
}

impl ReqwestTransport {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Transport for ReqwestTransport {
    fn send(
        &mut self,
        provider: &Provider,
        payload: &Value,
        timeout_seconds: f64,
    ) -> Result<TransportResponse, TransportError> {
        if self.client.is_none() {
            self.client = Some(
                reqwest::blocking::Client::builder()
                    .build()
                    .map_err(|e| TransportError::Network(e.to_string()))?,
            );
        }
        let client = self.client.as_ref().expect("client just built");
        let url = format!(
            "{}/chat/completions",
            provider.base_url.trim_end_matches('/')
        );
        let mut request = client
            .post(&url)
            .timeout(Duration::from_secs_f64(timeout_seconds.max(0.001)))
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", provider.api_key))
            .json(payload);
        for (name, value) in &provider.extra_headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let response = request.send().map_err(|e| {
            if e.is_timeout() {
                TransportError::Timeout
            } else {
                // reqwest error strings carry the URL, never headers/keys;
                // the router redacts the detail before recording it anyway.
                TransportError::Network(e.to_string())
            }
        })?;
        let status = response.status().as_u16();
        let headers: HashMap<String, String> = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|v| (name.as_str().to_string(), v.to_string()))
            })
            .collect();
        let body = response.text().unwrap_or_default();
        Ok(TransportResponse {
            status,
            body,
            headers,
        })
    }
}

/// Rough USD per 1k tokens (input, output). Deliberately conservative
/// estimates for budgeting only — not billing data.
fn price_per_1k(kind: &str) -> (f64, f64) {
    match kind {
        "gemini" => (0.0001, 0.0004),
        "deepseek" => (0.0003, 0.0011),
        "groq" => (0.0006, 0.0008),
        "mistral" => (0.0002, 0.0006),
        "hyperbolic" => (0.0004, 0.0004),
        "huggingface" => (0.0005, 0.0005),
        "cerebras" => (0.0006, 0.0006),
        "portkey" => (0.0010, 0.0020),
        "cloudflare" => (0.0003, 0.0003),
        "cf_worker" => (0.0003, 0.0003),
        _ => (0.0010, 0.0020),
    }
}

/// Cheap upper-ish estimate: ~4 chars/token, at least 1.
pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4).max(1)
}

#[derive(Debug, Clone)]
pub struct Budget {
    pub max_tokens: u64,
    pub max_cost_usd: f64,
    pub used_tokens: u64,
    pub used_cost_usd: f64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_tokens: 200_000,
            max_cost_usd: 1.00,
            used_tokens: 0,
            used_cost_usd: 0.0,
        }
    }
}

impl Budget {
    pub fn new(max_tokens: u64, max_cost_usd: f64) -> Self {
        Self {
            max_tokens,
            max_cost_usd,
            used_tokens: 0,
            used_cost_usd: 0.0,
        }
    }

    pub fn cost(&self, kind: &str, prompt_tokens: u64, completion_tokens: u64) -> f64 {
        let (price_in, price_out) = price_per_1k(kind);
        (prompt_tokens as f64 * price_in + completion_tokens as f64 * price_out) / 1000.0
    }

    /// Error if this call would exceed the budget.
    pub fn check(
        &self,
        kind: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> Result<(), RouterError> {
        let tokens = prompt_tokens + completion_tokens;
        let cost = self.cost(kind, prompt_tokens, completion_tokens);
        if self.used_tokens + tokens > self.max_tokens {
            return Err(RouterError::BudgetExceeded(format!(
                "token budget exceeded ({}+{tokens} > {})",
                self.used_tokens, self.max_tokens
            )));
        }
        if self.used_cost_usd + cost > self.max_cost_usd {
            return Err(RouterError::BudgetExceeded(format!(
                "cost budget exceeded (${:.4}+${cost:.4} > ${:.4})",
                self.used_cost_usd, self.max_cost_usd
            )));
        }
        Ok(())
    }

    pub fn charge(&mut self, kind: &str, prompt_tokens: u64, completion_tokens: u64) -> f64 {
        let cost = self.cost(kind, prompt_tokens, completion_tokens);
        self.used_tokens += prompt_tokens + completion_tokens;
        self.used_cost_usd += cost;
        cost
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    pub provider_id: String,
    /// None on success.
    pub failure_class: Option<String>,
    pub status: Option<u16>,
    pub latency_ms: Option<f64>,
    /// Redacted, secret-free.
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RouteResult {
    pub provider_id: String,
    pub model: String,
    /// Raw model text (redacted).
    pub content: String,
    /// Dict for patch/review, string for text.
    pub parsed: Value,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub attempts: Vec<Attempt>,
}

impl RouteResult {
    pub fn to_dict(&self) -> Value {
        json!({
            "provider": self.provider_id,
            "model": self.model,
            "content": self.content,
            "parsed": self.parsed,
            "usage": {
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "cost_usd": (self.cost_usd * 1_000_000.0).round() / 1_000_000.0,
            },
            "attempts": self.attempts.iter().map(|a| json!({
                "provider": a.provider_id,
                "failure_class": a.failure_class,
                "status": a.status,
                "latency_ms": a.latency_ms,
            })).collect::<Vec<_>>(),
        })
    }
}

fn retry_after_seconds(headers: &HashMap<String, String>) -> Option<f64> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("retry-after") {
            return value.trim().parse::<f64>().ok().map(|v| v.max(0.0));
        }
    }
    None
}

/// failure class -> base cooldown seconds (scaled by consecutive failures)
fn base_cooldown(failure_class: &str) -> f64 {
    match failure_class {
        "rate_limited" => 60.0,
        "server_error" | "timeout" | "network" => 30.0,
        "bad_json" | "schema_invalid" | "empty_response" => 15.0,
        "auth" => 600.0,
        _ => 15.0,
    }
}

#[derive(Debug, Clone)]
pub struct RouteOptions {
    pub system: Option<String>,
    /// text | patch | review
    pub expect: String,
    pub model_override: Option<String>,
    pub timeout: f64,
    pub max_completion_tokens: u64,
    pub temperature: f64,
}

impl Default for RouteOptions {
    fn default() -> Self {
        Self {
            system: None,
            expect: "text".to_string(),
            model_override: None,
            timeout: 60.0,
            max_completion_tokens: 4096,
            temperature: 0.2,
        }
    }
}

/// Health-scored failover across providers.
///
/// Failover triggers: HTTP 429, 5xx, 401/403 (bad key for that provider),
/// timeout, network error, malformed JSON, empty content, and
/// schema-invalid content. Other 4xx raise immediately.
pub struct Router {
    pub providers: Vec<Provider>,
    pub transport: Box<dyn Transport>,
    pub health: HealthStore,
    pub budget: Budget,
    pub redactor: Redactor,
    pub sleep: Box<dyn FnMut(f64)>,
    /// Returns a value in [0, 1) for backoff jitter.
    pub rng: Box<dyn FnMut() -> f64>,
    pub clock: Box<dyn FnMut() -> f64>,
    pub base_backoff: f64,
    pub max_backoff: f64,
    pub exact_secret_values: Option<Vec<String>>,
}

/// Small xorshift64* PRNG for jitter (no extra dependency); seeded from
/// the system clock. Jitter quality requirements are minimal.
fn default_rng() -> Box<dyn FnMut() -> f64> {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        | 1;
    let mut state = seed;
    Box::new(move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (value >> 11) as f64 / (1_u64 << 53) as f64
    })
}

impl Router {
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers,
            transport: Box::new(ReqwestTransport::new()),
            health: HealthStore::new(),
            budget: Budget::default(),
            redactor: Redactor::default(),
            sleep: Box::new(|seconds| {
                if seconds > 0.0 {
                    std::thread::sleep(Duration::from_secs_f64(seconds));
                }
            }),
            rng: default_rng(),
            clock: Box::new(now_epoch),
            base_backoff: 0.5,
            max_backoff: 30.0,
            exact_secret_values: None,
        }
    }

    pub fn ordered_providers(&mut self, now: Option<f64>) -> Vec<Provider> {
        let now = now.unwrap_or_else(|| (self.clock)());
        let by_id: HashMap<&str, &Provider> =
            self.providers.iter().map(|p| (p.id.as_str(), p)).collect();
        let ids: Vec<String> = self.providers.iter().map(|p| p.id.clone()).collect();
        self.health
            .order(&ids, now)
            .iter()
            .filter_map(|pid| by_id.get(pid.as_str()).map(|p| (*p).clone()))
            .collect()
    }

    fn backoff(&mut self, attempt_index: usize) -> f64 {
        let base = (self.base_backoff * 2_f64.powi(attempt_index as i32)).min(self.max_backoff);
        base + (self.rng)() * base * 0.25
    }

    pub fn route(
        &mut self,
        prompt: &str,
        options: &RouteOptions,
    ) -> Result<RouteResult, RouterError> {
        if self.providers.is_empty() {
            return Err(RouterError::NoProviders(
                "no AI providers configured (all provider env vars unset)".to_string(),
            ));
        }
        let prompt_tokens_est = estimate_tokens(&format!(
            "{}{prompt}",
            options.system.as_deref().unwrap_or("")
        ));
        let ordered = self.ordered_providers(None);
        let mut attempts: Vec<Attempt> = Vec::new();

        for (index, provider) in ordered.iter().enumerate() {
            // Budget gate before spending anything on this attempt.
            self.budget.check(
                &provider.kind,
                prompt_tokens_est,
                options.max_completion_tokens,
            )?;
            if index > 0 {
                let delay = self.backoff(index - 1);
                (self.sleep)(delay);
            }

            let mut messages = Vec::new();
            if let Some(system) = &options.system {
                if !system.is_empty() {
                    messages.push(json!({"role": "system", "content": system}));
                }
            }
            messages.push(json!({"role": "user", "content": prompt}));
            let model = options
                .model_override
                .clone()
                .unwrap_or_else(|| provider.model.clone());
            let payload = json!({
                "model": model,
                "messages": messages,
                "temperature": options.temperature,
                "max_tokens": options.max_completion_tokens,
            });
            let started = (self.clock)();
            let response = match self.transport.send(provider, &payload, options.timeout) {
                Ok(response) => response,
                Err(TransportError::Timeout) => {
                    let latency = ((self.clock)() - started) * 1000.0;
                    attempts.push(self.fail(provider, "timeout", None, latency, "", None));
                    continue;
                }
                Err(TransportError::Network(detail)) => {
                    let latency = ((self.clock)() - started) * 1000.0;
                    attempts.push(self.fail(provider, "network", None, latency, &detail, None));
                    continue;
                }
            };
            let latency = ((self.clock)() - started) * 1000.0;
            let status = response.status;

            if status == 429 || status >= 500 || status == 401 || status == 403 {
                let failure = if status == 429 {
                    "rate_limited"
                } else if status == 401 || status == 403 {
                    "auth"
                } else {
                    "server_error"
                };
                let cooldown = retry_after_seconds(&response.headers);
                attempts.push(self.fail(provider, failure, Some(status), latency, "", cooldown));
                continue;
            }
            if status != 200 {
                let now = (self.clock)();
                self.health.record_failure(
                    &provider.id,
                    "client_error",
                    Some(latency),
                    0.0,
                    Some(now),
                );
                return Err(RouterError::NonRetryable {
                    provider_id: provider.id.clone(),
                    status,
                });
            }

            // HTTP 200: body must be JSON with usable content.
            let data: Value = match serde_json::from_str(&response.body) {
                Ok(data) => data,
                Err(_) => {
                    self.health.record_parse(&provider.id, false);
                    attempts.push(self.fail(provider, "bad_json", Some(status), latency, "", None));
                    continue;
                }
            };
            let content = data["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_string);
            let content = match content {
                Some(content) => content,
                None => {
                    self.health.record_parse(&provider.id, false);
                    attempts.push(self.fail(provider, "bad_json", Some(status), latency, "", None));
                    continue;
                }
            };
            if content.trim().is_empty() {
                self.health.record_parse(&provider.id, false);
                attempts.push(self.fail(
                    provider,
                    "empty_response",
                    Some(status),
                    latency,
                    "",
                    None,
                ));
                continue;
            }

            let usage = data.get("usage");
            let prompt_tokens = usage_int(usage, "prompt_tokens", prompt_tokens_est);
            let completion_tokens =
                usage_int(usage, "completion_tokens", estimate_tokens(&content));

            let parsed = match validate_response(
                &options.expect,
                &content,
                self.exact_secret_values.as_deref(),
            ) {
                Ok(parsed) => parsed,
                Err(exc) => {
                    self.health.record_parse(&provider.id, false);
                    // The call still consumed tokens; charge the budget.
                    self.budget
                        .charge(&provider.kind, prompt_tokens, completion_tokens);
                    attempts.push(self.fail(
                        provider,
                        "schema_invalid",
                        Some(status),
                        latency,
                        &exc.0,
                        None,
                    ));
                    continue;
                }
            };

            self.health.record_parse(&provider.id, true);
            let now = (self.clock)();
            self.health.record_success(&provider.id, latency, Some(now));
            let cost = self
                .budget
                .charge(&provider.kind, prompt_tokens, completion_tokens);
            attempts.push(Attempt {
                provider_id: provider.id.clone(),
                failure_class: None,
                status: Some(status),
                latency_ms: Some(latency),
                detail: String::new(),
            });
            return Ok(RouteResult {
                provider_id: provider.id.clone(),
                model,
                content: self.redactor.redact(&content),
                parsed,
                prompt_tokens,
                completion_tokens,
                cost_usd: cost,
                attempts,
            });
        }

        Err(RouterError::AllProvidersFailed { attempts })
    }

    fn fail(
        &mut self,
        provider: &Provider,
        failure_class: &str,
        status: Option<u16>,
        latency_ms: f64,
        detail: &str,
        cooldown: Option<f64>,
    ) -> Attempt {
        let now = (self.clock)();
        let consecutive = self.health.peek(&provider.id).consecutive_failures;
        let cooldown = cooldown.unwrap_or_else(|| {
            let base = base_cooldown(failure_class);
            (base * 2_f64.powi(consecutive.min(4) as i32)).min(1800.0)
        });
        self.health.record_failure(
            &provider.id,
            failure_class,
            Some(latency_ms),
            cooldown,
            Some(now),
        );
        Attempt {
            provider_id: provider.id.clone(),
            failure_class: Some(failure_class.to_string()),
            status,
            latency_ms: Some(latency_ms),
            detail: self.redactor.redact(detail).chars().take(500).collect(),
        }
    }
}

fn usage_int(usage: Option<&Value>, key: &str, fallback: u64) -> u64 {
    if let Some(value) = usage.and_then(|u| u.get(key)) {
        // as_u64 is None for bools, floats and negatives.
        if let Some(n) = value.as_u64() {
            return n;
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::discover_providers;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    fn ok_body(content: &str) -> String {
        ok_body_usage(content, 10, 5)
    }

    fn ok_body_usage(content: &str, prompt_tokens: u64, completion_tokens: u64) -> String {
        json!({
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
        })
        .to_string()
    }

    enum Scripted {
        Response(TransportResponse),
        Timeout,
        Network(String),
    }

    /// Scripted transport: provider id -> queue of responses/errors.
    struct MockTransport {
        script: HashMap<String, VecDeque<Scripted>>,
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl MockTransport {
        fn new(script: Vec<(&str, Vec<Scripted>)>, calls: Rc<RefCell<Vec<String>>>) -> Self {
            Self {
                script: script
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.into()))
                    .collect(),
                calls,
            }
        }
    }

    impl Transport for MockTransport {
        fn send(
            &mut self,
            provider: &Provider,
            _payload: &Value,
            _timeout: f64,
        ) -> Result<TransportResponse, TransportError> {
            self.calls.borrow_mut().push(provider.id.clone());
            let queue = self
                .script
                .get_mut(&provider.id)
                .unwrap_or_else(|| panic!("unexpected call to {}", provider.id));
            match queue
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected call to {}", provider.id))
            {
                Scripted::Response(r) => Ok(r),
                Scripted::Timeout => Err(TransportError::Timeout),
                Scripted::Network(msg) => Err(TransportError::Network(msg)),
            }
        }
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn env2() -> HashMap<String, String> {
        env(&[
            ("GEMINI_API_KEY", "gemini-key-123"),
            ("GROQ_API_KEY", "groq-key-12345"),
        ])
    }

    fn patch_json() -> String {
        json!({
            "summary": "fix it",
            "patch": "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n",
            "files": ["a.py"],
            "risk": "low",
            "tests": ["python -m unittest"],
        })
        .to_string()
    }

    fn make_router(env: &HashMap<String, String>, transport: MockTransport) -> Router {
        let mut router = Router::new(discover_providers(env));
        router.transport = Box::new(transport);
        router.sleep = Box::new(|_| {});
        router.rng = Box::new(|| 0.0);
        router.clock = Box::new(|| 1_000_000.0);
        router
    }

    fn resp(status: u16, body: &str) -> Scripted {
        Scripted::Response(TransportResponse::new(status, body))
    }

    fn calls() -> Rc<RefCell<Vec<String>>> {
        Rc::new(RefCell::new(Vec::new()))
    }

    #[test]
    fn no_providers() {
        let mut router = make_router(&HashMap::new(), MockTransport::new(vec![], calls()));
        assert!(matches!(
            router.route("hi", &RouteOptions::default()),
            Err(RouterError::NoProviders(_))
        ));
    }

    #[test]
    fn first_provider_success() {
        let transport = MockTransport::new(
            vec![("gemini", vec![resp(200, &ok_body("hello"))])],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let result = router.route("hi", &RouteOptions::default()).expect("route");
        assert_eq!(result.provider_id, "gemini");
        assert_eq!(result.content, "hello");
        assert_eq!(result.prompt_tokens, 10);
    }

    #[test]
    fn failover_on_429_then_success() {
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(429, "slow down")]),
                ("groq", vec![resp(200, &ok_body("from groq"))]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let result = router.route("hi", &RouteOptions::default()).expect("route");
        assert_eq!(result.provider_id, "groq");
        assert_eq!(
            result.attempts[0].failure_class.as_deref(),
            Some("rate_limited")
        );
        let health = router.health.peek("gemini");
        assert_eq!(health.last_failure_class.as_deref(), Some("rate_limited"));
        assert!(health.cooldown_until > 1_000_000.0);
    }

    #[test]
    fn failover_on_5xx_timeout_network_bad_json() {
        let mut e = env2();
        e.insert("MISTRAL_API_KEY".into(), "mistral-key-12".into());
        e.insert("DEEPSEEK_API_KEY".into(), "deepseek-key-1".into());
        e.insert("HYPERBOLIC_API_KEY".into(), "hyper-key-1234".into());
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(503, "down")]),
                ("deepseek", vec![Scripted::Timeout]),
                ("groq", vec![Scripted::Network("connection reset".into())]),
                ("mistral", vec![resp(200, "this is not json")]),
                ("hyperbolic", vec![resp(200, &ok_body("finally"))]),
            ],
            calls(),
        );
        let mut router = make_router(&e, transport);
        let result = router.route("hi", &RouteOptions::default()).expect("route");
        assert_eq!(result.provider_id, "hyperbolic");
        let classes: Vec<Option<&str>> = result
            .attempts
            .iter()
            .map(|a| a.failure_class.as_deref())
            .collect();
        assert_eq!(
            classes,
            [
                Some("server_error"),
                Some("timeout"),
                Some("network"),
                Some("bad_json"),
                None
            ]
        );
    }

    #[test]
    fn failover_on_auth_and_schema_invalid() {
        let options = RouteOptions {
            expect: "patch".to_string(),
            ..Default::default()
        };
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(401, "bad key")]),
                ("groq", vec![resp(200, &ok_body(&patch_json()))]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let result = router.route("fix", &options).expect("route");
        assert_eq!(result.parsed["summary"], "fix it");

        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(200, &ok_body("{\"nope\": true}"))]),
                ("groq", vec![resp(200, &ok_body(&patch_json()))]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let result = router.route("fix", &options).expect("route");
        assert_eq!(result.provider_id, "groq");
        assert_eq!(router.health.peek("gemini").parse_successes, 0);
        assert_eq!(router.health.peek("gemini").parse_attempts, 1);
        assert_eq!(router.health.peek("groq").parse_successes, 1);
    }

    #[test]
    fn non_retryable_400_raises_immediately() {
        let log = calls();
        let transport = MockTransport::new(vec![("gemini", vec![resp(400, "bad")])], log.clone());
        let mut router = make_router(&env2(), transport);
        assert!(matches!(
            router.route("hi", &RouteOptions::default()),
            Err(RouterError::NonRetryable { status: 400, .. })
        ));
        assert_eq!(*log.borrow(), ["gemini"]);
    }

    #[test]
    fn all_failed() {
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(500, "")]),
                ("groq", vec![resp(429, "")]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        match router.route("hi", &RouteOptions::default()) {
            Err(RouterError::AllProvidersFailed { attempts }) => {
                assert_eq!(attempts.len(), 2);
            }
            other => panic!("expected AllProvidersFailed, got {other:?}"),
        }
        // Error text never carries a key (checked via Display on a fresh run).
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(500, "")]),
                ("groq", vec![resp(429, "")]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let err = router
            .route("hi", &RouteOptions::default())
            .expect_err("must fail");
        assert!(!err.to_string().contains("gemini-key-123"));
    }

    #[test]
    fn cooldown_provider_skipped() {
        let log = calls();
        let transport =
            MockTransport::new(vec![("groq", vec![resp(200, &ok_body("ok"))])], log.clone());
        let mut router = make_router(&env2(), transport);
        router
            .health
            .record_failure("gemini", "rate_limited", None, 600.0, Some(1_000_000.0));
        let result = router.route("hi", &RouteOptions::default()).expect("route");
        assert_eq!(result.provider_id, "groq");
        assert_eq!(*log.borrow(), ["groq"]);
    }

    #[test]
    fn all_in_cooldown_fails_without_calls() {
        let log = calls();
        let transport = MockTransport::new(vec![], log.clone());
        let mut router = make_router(&env2(), transport);
        for pid in ["gemini", "groq"] {
            router
                .health
                .record_failure(pid, "timeout", None, 60.0, Some(1_000_000.0));
        }
        assert!(matches!(
            router.route("hi", &RouteOptions::default()),
            Err(RouterError::AllProvidersFailed { .. })
        ));
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn health_score_orders_providers() {
        let mut router = make_router(&env2(), MockTransport::new(vec![], calls()));
        for _ in 0..10 {
            router.health.record_success("groq", 100.0, Some(999_000.0));
            router
                .health
                .record_failure("gemini", "server_error", None, 0.0, Some(999_000.0));
        }
        let ids: Vec<String> = router
            .ordered_providers(None)
            .iter()
            .map(|p| p.id.clone())
            .collect();
        assert_eq!(ids, ["groq", "gemini"]);
    }

    #[test]
    fn backoff_uses_injected_sleep_and_rng() {
        let sleeps = Rc::new(RefCell::new(Vec::new()));
        let transport = MockTransport::new(
            vec![
                ("gemini", vec![resp(500, "")]),
                ("groq", vec![resp(200, &ok_body("ok"))]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        let sleeps_clone = sleeps.clone();
        router.sleep = Box::new(move |s| sleeps_clone.borrow_mut().push(s));
        // Deterministic rng in [0, 1): jitter adds at most 25% of base.
        router.rng = Box::new(|| 0.5);
        router.route("hi", &RouteOptions::default()).expect("route");
        let sleeps = sleeps.borrow();
        assert_eq!(sleeps.len(), 1);
        assert!(sleeps[0] >= 0.5);
        assert!(sleeps[0] <= 0.5 * 1.25);
    }

    #[test]
    fn retry_after_header_sets_cooldown() {
        let mut headers = HashMap::new();
        headers.insert("Retry-After".to_string(), "120".to_string());
        let transport = MockTransport::new(
            vec![
                (
                    "gemini",
                    vec![Scripted::Response(TransportResponse::with_headers(
                        429, "", headers,
                    ))],
                ),
                ("groq", vec![resp(200, &ok_body("ok"))]),
            ],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        router.route("hi", &RouteOptions::default()).expect("route");
        assert_eq!(
            router.health.peek("gemini").cooldown_until,
            1_000_000.0 + 120.0
        );
    }

    #[test]
    fn budget_token_limit_blocks_before_call() {
        let log = calls();
        let transport = MockTransport::new(vec![], log.clone());
        let mut router = make_router(&env2(), transport);
        router.budget = Budget::new(10, 10.0);
        let options = RouteOptions {
            max_completion_tokens: 100,
            ..Default::default()
        };
        assert!(matches!(
            router.route("hi", &options),
            Err(RouterError::BudgetExceeded(_))
        ));
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn budget_cost_limit() {
        let log = calls();
        let transport = MockTransport::new(vec![], log.clone());
        let mut router = make_router(&env2(), transport);
        router.budget = Budget::new(1_000_000_000, 0.0);
        assert!(matches!(
            router.route("hi", &RouteOptions::default()),
            Err(RouterError::BudgetExceeded(_))
        ));
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn budget_charged_on_success() {
        let transport = MockTransport::new(
            vec![("gemini", vec![resp(200, &ok_body_usage("ok", 1000, 1000))])],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        router.budget = Budget::new(100_000, 10.0);
        let options = RouteOptions {
            max_completion_tokens: 1000,
            ..Default::default()
        };
        router.route("hi", &options).expect("route");
        assert_eq!(router.budget.used_tokens, 2000);
        assert!(router.budget.used_cost_usd > 0.0);
    }

    #[test]
    fn content_redacted_in_result() {
        let secret = format!("sk-{}", "w".repeat(24));
        let transport = MockTransport::new(
            vec![(
                "gemini",
                vec![resp(200, &ok_body(&format!("leaked {secret}")))],
            )],
            calls(),
        );
        let mut router = make_router(&env2(), transport);
        router.redactor = Redactor::default();
        let result = router.route("hi", &RouteOptions::default()).expect("route");
        assert!(!result.content.contains(&secret));
    }
}
