//! Workflow CLI: route / review / gates / redact / health.
//!
//! Secrets come from the environment only (see providers.rs). Every byte of
//! output passes through the redactor with the exact env secret values, so
//! a key can never reach workflow logs through this CLI.
//!
//! Exit codes: 0 ok · 1 gate/validation failure · 2 no providers configured ·
//! 3 all providers failed / non-retryable · 4 budget exceeded · 5 usage/IO
//! error. Rust port of the retired `scripts/ai_agent/cli.py`.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};

use crate::gates::evaluate_diff;
use crate::guardrails::{
    count_open_ai_prs, error_hash, should_skip_ai, slice_error_context, AntiLoopGuard,
    CONTEXT_RADIUS,
};
use crate::health::{now_epoch, HealthStore};
use crate::providers::discover_providers;
use crate::redactor::{secret_values_from_env, Redactor};
use crate::router::{Budget, RouteOptions, Router, RouterError, Transport};
use crate::schema::{PATCH_SCHEMA_DESCRIPTION, REVIEW_SCHEMA_DESCRIPTION};

pub const EXIT_OK: i32 = 0;
pub const EXIT_GATE: i32 = 1;
pub const EXIT_NO_PROVIDERS: i32 = 2;
pub const EXIT_ALL_FAILED: i32 = 3;
pub const EXIT_BUDGET: i32 = 4;
pub const EXIT_USAGE: i32 = 5;

pub const DEFAULT_HEALTH_FILE: &str = ".ai-agent-health.json";
pub const DEFAULT_STATE_FILE: &str = ".ai-agent-state.json";

const HELP: &str = "\
usage: ai_agent <route|review|gates|redact|health> [options]

Multi-provider AI failover router + guardrails. Secrets are read from the
environment only and never printed.

route/review options:
  --prompt-file F        prompt file (default: stdin)
  --log-file F           log file; error context is sliced in
  --system TEXT          system prompt
  --model NAME           override provider model
  --timeout SECONDS      per-attempt timeout (default 60)
  --max-tokens N         token budget (default 200000)
  --max-cost USD         cost budget (default 1.00)
  --max-completion-tokens N  (default 4096)
  --health-file F        (default .ai-agent-health.json)
  --title TEXT           checked for [skip ai]
  --commit-message TEXT  checked for [skip ai]
  --dry-run              list providers in order, make no call
  --expect text|patch|review   (route only, default text)

gates options:
  --diff-file F          diff file (default: stdin)
  --mode ai-fix|ai-upgrade     (default ai-fix)
  --open-ai-prs N
  --open-prs-file F      JSON list of PRs to count AI PRs from
  --error-file F         error log for the anti-loop retry check
  --state-file F         (default .ai-agent-state.json)
  --title TEXT / --commit-message TEXT

redact options:
  --file F               input file (default: stdin)

health options:
  --health-file F        (default .ai-agent-health.json)

Exit codes: 0 ok, 1 gate failure, 2 no providers, 3 all providers failed,
4 budget exceeded, 5 usage/IO error.
";

#[derive(Debug, Clone)]
struct RouteArgs {
    prompt_file: Option<String>,
    log_file: Option<String>,
    system: Option<String>,
    model: Option<String>,
    timeout: f64,
    max_tokens: u64,
    max_cost: f64,
    max_completion_tokens: u64,
    health_file: String,
    title: Option<String>,
    commit_message: Option<String>,
    dry_run: bool,
    expect: String,
}

impl Default for RouteArgs {
    fn default() -> Self {
        Self {
            prompt_file: None,
            log_file: None,
            system: None,
            model: None,
            timeout: 60.0,
            max_tokens: 200_000,
            max_cost: 1.00,
            max_completion_tokens: 4096,
            health_file: DEFAULT_HEALTH_FILE.to_string(),
            title: None,
            commit_message: None,
            dry_run: false,
            expect: "text".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct GatesArgs {
    diff_file: Option<String>,
    mode: String,
    open_ai_prs: Option<i64>,
    open_prs_file: Option<String>,
    error_file: Option<String>,
    state_file: String,
    title: Option<String>,
    commit_message: Option<String>,
}

impl Default for GatesArgs {
    fn default() -> Self {
        Self {
            diff_file: None,
            mode: "ai-fix".to_string(),
            open_ai_prs: None,
            open_prs_file: None,
            error_file: None,
            state_file: DEFAULT_STATE_FILE.to_string(),
            title: None,
            commit_message: None,
        }
    }
}

#[derive(Debug, Clone)]
enum Command {
    Route(RouteArgs),
    Review(RouteArgs),
    Gates(GatesArgs),
    Redact { file: Option<String> },
    Health { health_file: String },
    Help,
}

/// Split `--flag=value` / `--flag value` pairs. Returns (name, value) where
/// value is None for boolean flags handled by the caller via `is_bool`.
struct ArgParser {
    items: Vec<String>,
    pos: usize,
}

impl ArgParser {
    fn next_flag(&mut self) -> Option<Result<(String, Option<String>), String>> {
        let item = self.items.get(self.pos)?.clone();
        self.pos += 1;
        if let Some(eq) = item.find('=') {
            if item.starts_with("--") {
                return Some(Ok((
                    item[..eq].to_string(),
                    Some(item[eq + 1..].to_string()),
                )));
            }
        }
        Some(Ok((item, None)))
    }

    fn value(&mut self, flag: &str, inline: Option<String>) -> Result<String, String> {
        if let Some(v) = inline {
            return Ok(v);
        }
        match self.items.get(self.pos) {
            Some(v) => {
                self.pos += 1;
                Ok(v.clone())
            }
            None => Err(format!("argument {flag}: expected one argument")),
        }
    }
}

fn parse_f64(flag: &str, raw: &str) -> Result<f64, String> {
    raw.parse::<f64>()
        .map_err(|_| format!("argument {flag}: invalid float value: '{raw}'"))
}

fn parse_i64(flag: &str, raw: &str) -> Result<i64, String> {
    raw.parse::<i64>()
        .map_err(|_| format!("argument {flag}: invalid int value: '{raw}'"))
}

fn parse_u64(flag: &str, raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("argument {flag}: invalid int value: '{raw}'"))
}

fn parse_route_args(parser: &mut ArgParser, allow_expect: bool) -> Result<RouteArgs, String> {
    let mut args = RouteArgs::default();
    while let Some(item) = parser.next_flag() {
        let (flag, inline) = item?;
        match flag.as_str() {
            "--prompt-file" => args.prompt_file = Some(parser.value(&flag, inline)?),
            "--log-file" => args.log_file = Some(parser.value(&flag, inline)?),
            "--system" => args.system = Some(parser.value(&flag, inline)?),
            "--model" => args.model = Some(parser.value(&flag, inline)?),
            "--timeout" => args.timeout = parse_f64(&flag, &parser.value(&flag, inline)?)?,
            "--max-tokens" => args.max_tokens = parse_u64(&flag, &parser.value(&flag, inline)?)?,
            "--max-cost" => args.max_cost = parse_f64(&flag, &parser.value(&flag, inline)?)?,
            "--max-completion-tokens" => {
                args.max_completion_tokens = parse_u64(&flag, &parser.value(&flag, inline)?)?
            }
            "--health-file" => args.health_file = parser.value(&flag, inline)?,
            "--title" => args.title = Some(parser.value(&flag, inline)?),
            "--commit-message" => args.commit_message = Some(parser.value(&flag, inline)?),
            "--dry-run" => args.dry_run = true,
            "--expect" if allow_expect => {
                let value = parser.value(&flag, inline)?;
                if !matches!(value.as_str(), "text" | "patch" | "review") {
                    return Err(format!(
                        "argument --expect: invalid choice: '{value}' (choose from text, patch, review)"
                    ));
                }
                args.expect = value;
            }
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }
    Ok(args)
}

fn parse_gates_args(parser: &mut ArgParser) -> Result<GatesArgs, String> {
    let mut args = GatesArgs::default();
    while let Some(item) = parser.next_flag() {
        let (flag, inline) = item?;
        match flag.as_str() {
            "--diff-file" => args.diff_file = Some(parser.value(&flag, inline)?),
            "--mode" => {
                let value = parser.value(&flag, inline)?;
                if !matches!(value.as_str(), "ai-fix" | "ai-upgrade") {
                    return Err(format!(
                        "argument --mode: invalid choice: '{value}' (choose from ai-fix, ai-upgrade)"
                    ));
                }
                args.mode = value;
            }
            "--open-ai-prs" => {
                args.open_ai_prs = Some(parse_i64(&flag, &parser.value(&flag, inline)?)?)
            }
            "--open-prs-file" => args.open_prs_file = Some(parser.value(&flag, inline)?),
            "--error-file" => args.error_file = Some(parser.value(&flag, inline)?),
            "--state-file" => args.state_file = parser.value(&flag, inline)?,
            "--title" => args.title = Some(parser.value(&flag, inline)?),
            "--commit-message" => args.commit_message = Some(parser.value(&flag, inline)?),
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }
    Ok(args)
}

fn parse_command(argv: &[String]) -> Result<Command, String> {
    let (sub, rest) =
        match argv.split_first() {
            Some((sub, rest)) => (sub.as_str(), rest),
            None => return Err(
                "the following arguments are required: command (route|review|gates|redact|health)"
                    .to_string(),
            ),
        };
    if matches!(sub, "-h" | "--help" | "help") {
        return Ok(Command::Help);
    }
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Command::Help);
    }
    let mut parser = ArgParser {
        items: rest.to_vec(),
        pos: 0,
    };
    match sub {
        "route" => Ok(Command::Route(parse_route_args(&mut parser, true)?)),
        "review" => Ok(Command::Review(parse_route_args(&mut parser, false)?)),
        "gates" => Ok(Command::Gates(parse_gates_args(&mut parser)?)),
        "redact" => {
            let mut file = None;
            while let Some(item) = parser.next_flag() {
                let (flag, inline) = item?;
                match flag.as_str() {
                    "--file" => file = Some(parser.value(&flag, inline)?),
                    other => return Err(format!("unrecognized argument: {other}")),
                }
            }
            Ok(Command::Redact { file })
        }
        "health" => {
            let mut health_file = DEFAULT_HEALTH_FILE.to_string();
            while let Some(item) = parser.next_flag() {
                let (flag, inline) = item?;
                match flag.as_str() {
                    "--health-file" => health_file = parser.value(&flag, inline)?,
                    other => return Err(format!("unrecognized argument: {other}")),
                }
            }
            Ok(Command::Health { health_file })
        }
        other => Err(format!(
            "invalid choice: '{other}' (choose from route, review, gates, redact, health)"
        )),
    }
}

/// Input source: stdin content is consumed on first read (matching the
/// Python CLI, where a second stdin read sees EOF).
struct Input {
    stdin: Option<String>,
}

impl Input {
    fn read(&mut self, path: Option<&str>) -> Result<String, std::io::Error> {
        match path {
            Some(p) if p != "-" => {
                let bytes = std::fs::read(p)?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            }
            _ => Ok(self.stdin.take().unwrap_or_default()),
        }
    }
}

/// Redacting output sink.
struct Out {
    stdout: String,
    stderr: String,
    redactor: Redactor,
}

impl Out {
    fn write(&mut self, text: &str) {
        self.stdout.push_str(&self.redactor.redact(text));
    }

    fn write_err(&mut self, text: &str) {
        self.stderr.push_str(&self.redactor.redact(text));
    }

    fn json(&mut self, payload: &Value) {
        let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".into());
        self.write(&format!("{text}\n"));
    }
}

fn save_health(health: &HealthStore, health_file: &str, out: &mut Out) {
    if let Err(exc) = health.save(Path::new(health_file)) {
        out.write_err(&format!("warning: could not save health file: {exc}\n"));
    }
}

fn cmd_route(
    args: &RouteArgs,
    env: &HashMap<String, String>,
    input: &mut Input,
    out: &mut Out,
    transport: Option<Box<dyn Transport>>,
    expect: &str,
) -> Result<i32, std::io::Error> {
    let mut prompt = input.read(args.prompt_file.as_deref())?;
    if let Some(log_file) = &args.log_file {
        let log_text = input.read(Some(log_file))?;
        let context =
            slice_error_context(&log_text, CONTEXT_RADIUS, 400, 60_000, Some(&out.redactor));
        prompt = format!("{prompt}\n\nError context:\n{context}")
            .trim()
            .to_string();
    }
    prompt = out.redactor.redact(&prompt);
    if prompt.trim().is_empty() {
        out.write_err("error: empty prompt\n");
        return Ok(EXIT_USAGE);
    }

    if should_skip_ai(&[args.title.as_deref(), args.commit_message.as_deref()]) {
        out.json(&json!({"skipped": true, "reason": "[skip ai] guard present"}));
        return Ok(EXIT_OK);
    }

    let providers = discover_providers(env);
    let health = HealthStore::load_or_empty(Path::new(&args.health_file));
    if let Some(warning) = &health.warning {
        out.write_err(&format!("warning: health file recovered: {warning}\n"));
    }
    let mut router = Router::new(providers);
    if let Some(transport) = transport {
        router.transport = transport;
    }
    router.health = health;
    router.budget = Budget::new(args.max_tokens, args.max_cost);
    router.redactor = out.redactor.clone();
    router.exact_secret_values = Some(secret_values_from_env(env));

    if router.providers.is_empty() {
        out.write_err("error: no AI providers configured (env vars unset)\n");
        return Ok(EXIT_NO_PROVIDERS);
    }
    if args.dry_run {
        let in_order: Vec<Value> = router
            .ordered_providers(None)
            .iter()
            .map(|p| p.summary())
            .collect();
        let configured: Vec<String> = router.providers.iter().map(|p| p.id.clone()).collect();
        out.json(&json!({
            "dry_run": true,
            "providers_in_order": in_order,
            "configured": configured,
        }));
        return Ok(EXIT_OK);
    }

    let mut system = args.system.clone();
    if expect == "patch" {
        system = Some(match system {
            Some(s) if !s.is_empty() => format!("{s}\n{PATCH_SCHEMA_DESCRIPTION}"),
            _ => PATCH_SCHEMA_DESCRIPTION.to_string(),
        });
    } else if expect == "review" {
        system = Some(match system {
            Some(s) if !s.is_empty() => format!("{s}\n{REVIEW_SCHEMA_DESCRIPTION}"),
            _ => REVIEW_SCHEMA_DESCRIPTION.to_string(),
        });
    }

    let options = RouteOptions {
        system,
        expect: expect.to_string(),
        model_override: args.model.clone(),
        timeout: args.timeout,
        max_completion_tokens: args.max_completion_tokens,
        temperature: 0.2,
    };
    match router.route(&prompt, &options) {
        Ok(result) => {
            save_health(&router.health, &args.health_file, out);
            out.json(&result.to_dict());
            Ok(EXIT_OK)
        }
        Err(RouterError::BudgetExceeded(msg)) => {
            save_health(&router.health, &args.health_file, out);
            out.write_err(&format!("error: {}\n", RouterError::BudgetExceeded(msg)));
            Ok(EXIT_BUDGET)
        }
        Err(err @ RouterError::AllProvidersFailed { .. })
        | Err(err @ RouterError::NonRetryable { .. }) => {
            save_health(&router.health, &args.health_file, out);
            out.write_err(&format!("error: {err}\n"));
            if let RouterError::AllProvidersFailed { attempts } = &err {
                out.json(&json!({
                    "error": "all_providers_failed",
                    "attempts": attempts.iter().map(|a| json!({
                        "provider": a.provider_id,
                        "failure_class": a.failure_class,
                    })).collect::<Vec<_>>(),
                }));
            }
            Ok(EXIT_ALL_FAILED)
        }
        Err(RouterError::NoProviders(msg)) => {
            out.write_err(&format!("error: {msg}\n"));
            Ok(EXIT_NO_PROVIDERS)
        }
    }
}

fn cmd_gates(
    args: &GatesArgs,
    env: &HashMap<String, String>,
    input: &mut Input,
    out: &mut Out,
) -> Result<i32, std::io::Error> {
    let diff = input.read(args.diff_file.as_deref())?;
    let mut violations: Vec<String> = Vec::new();

    if should_skip_ai(&[args.title.as_deref(), args.commit_message.as_deref()]) {
        out.json(&json!({
            "passed": false,
            "skipped": true,
            "reason": "[skip ai] guard present",
        }));
        return Ok(EXIT_GATE);
    }

    let mut open_ai_prs = args.open_ai_prs;
    if let Some(open_prs_file) = &args.open_prs_file {
        let text = input.read(Some(open_prs_file))?;
        let prs: Value = match serde_json::from_str(&text) {
            Ok(prs) => prs,
            Err(exc) => {
                out.write_err(&format!("error: open PRs file is not valid JSON: {exc}\n"));
                return Ok(EXIT_USAGE);
            }
        };
        match prs.as_array() {
            Some(list) => open_ai_prs = Some(count_open_ai_prs(list)),
            None => {
                out.write_err("error: open PRs file must contain a JSON list\n");
                return Ok(EXIT_USAGE);
            }
        }
    }

    let mut err_hash: Option<String> = None;
    if args.error_file.is_some() || open_ai_prs.is_some() {
        let guard = match AntiLoopGuard::load(Path::new(&args.state_file)) {
            Ok(guard) => guard,
            Err(exc) => {
                out.write_err(&format!("error: {exc}\n"));
                return Ok(EXIT_USAGE);
            }
        };
        let error_text = match &args.error_file {
            Some(error_file) => Some(input.read(Some(error_file))?),
            None => None,
        };
        err_hash = error_text
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(error_hash);
        let (allowed, reason) = guard.check(
            None,
            err_hash.as_deref(),
            open_ai_prs,
            &[args.title.as_deref(), args.commit_message.as_deref()],
        );
        if !allowed {
            violations.push(format!("anti-loop gate: {reason}"));
        }
    }

    let exact = secret_values_from_env(env);
    let result = evaluate_diff(&diff, &args.mode, Some(&exact));
    let mut payload = result.to_dict();
    if !violations.is_empty() {
        let mut all = violations;
        if let Some(existing) = payload["violations"].as_array() {
            all.extend(
                existing
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string)),
            );
        }
        payload["violations"] = json!(all);
        payload["passed"] = json!(false);
    }
    if let Some(hash) = err_hash {
        payload["error_hash"] = json!(hash);
    }
    let passed = payload["passed"].as_bool().unwrap_or(false);
    out.json(&payload);
    Ok(if passed { EXIT_OK } else { EXIT_GATE })
}

fn cmd_health(health_file: &str, env: &HashMap<String, String>, out: &mut Out) -> i32 {
    let providers = discover_providers(env);
    let health = HealthStore::load_or_empty(Path::new(health_file));
    if let Some(warning) = &health.warning {
        out.write_err(&format!("warning: health file recovered: {warning}\n"));
    }
    let now = now_epoch();
    let mut rows: Vec<Value> = Vec::new();
    for provider in &providers {
        let h = health.peek(&provider.id);
        let mut row = provider.summary();
        row["score"] = json!((h.score(now) * 10_000.0).round() / 10_000.0);
        row["successes"] = json!(h.successes);
        row["failures"] = json!(h.failures);
        row["parse_successes"] = json!(h.parse_successes);
        row["parse_attempts"] = json!(h.parse_attempts);
        row["latency_ewma_ms"] = json!(h.latency_ewma_ms);
        row["cooldown_until"] = if h.cooldown_until != 0.0 {
            json!(h.cooldown_until)
        } else {
            Value::Null
        };
        row["in_cooldown"] = json!(h.in_cooldown(now));
        row["last_failure_class"] = json!(h.last_failure_class);
        rows.push(row);
    }
    rows.sort_by(|a, b| {
        let sa = a["score"].as_f64().unwrap_or(0.0);
        let sb = b["score"].as_f64().unwrap_or(0.0);
        sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
    });
    let configured = rows.len();
    out.json(&json!({"providers": rows, "configured": configured}));
    EXIT_OK
}

/// Run the CLI. Returns (exit_code, stdout, stderr); all output is redacted
/// with the exact env secret values. `transport` is injectable for tests;
/// `None` uses the production reqwest transport.
pub fn run(
    argv: &[String],
    env: &HashMap<String, String>,
    stdin_text: &str,
    transport: Option<Box<dyn Transport>>,
) -> (i32, String, String) {
    let redactor = Redactor::from_env(env);
    let mut out = Out {
        stdout: String::new(),
        stderr: String::new(),
        redactor,
    };
    let command = match parse_command(argv) {
        Ok(command) => command,
        Err(msg) => {
            out.write_err(&format!("error: {msg}\n"));
            return (EXIT_USAGE, out.stdout, out.stderr);
        }
    };
    let mut input = Input {
        stdin: Some(stdin_text.to_string()),
    };
    let result: Result<i32, std::io::Error> = match &command {
        Command::Help => {
            out.write(HELP);
            Ok(EXIT_OK)
        }
        Command::Route(args) => {
            let expect = args.expect.clone();
            cmd_route(args, env, &mut input, &mut out, transport, &expect)
        }
        Command::Review(args) => cmd_route(args, env, &mut input, &mut out, transport, "review"),
        Command::Gates(args) => cmd_gates(args, env, &mut input, &mut out),
        Command::Redact { file } => match input.read(file.as_deref()) {
            Ok(text) => {
                out.write(&text);
                Ok(EXIT_OK)
            }
            Err(exc) => Err(exc),
        },
        Command::Health { health_file } => Ok(cmd_health(health_file, env, &mut out)),
    };
    let code = match result {
        Ok(code) => code,
        Err(exc) => {
            out.write_err(&format!("error: {exc}\n"));
            EXIT_USAGE
        }
    };
    (code, out.stdout, out.stderr)
}

/// Whether the parsed command will read stdin (so the binary does not block
/// on a terminal when every input comes from files).
fn needs_stdin(argv: &[String]) -> bool {
    match parse_command(argv) {
        Ok(Command::Route(args)) | Ok(Command::Review(args)) => {
            args.prompt_file.as_deref().is_none_or(|p| p == "-")
                || args.log_file.as_deref() == Some("-")
        }
        Ok(Command::Gates(args)) => {
            args.diff_file.as_deref().is_none_or(|p| p == "-")
                || args.open_prs_file.as_deref() == Some("-")
                || args.error_file.as_deref() == Some("-")
        }
        Ok(Command::Redact { file }) => file.as_deref().is_none_or(|p| p == "-"),
        _ => false,
    }
}

/// Binary entry point: argv/env/stdin from the process.
pub fn main_entry() -> i32 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let env: HashMap<String, String> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let stdin_text = if needs_stdin(&argv) {
        let mut buf = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        String::new()
    };
    let (code, stdout, stderr) = run(&argv, &env, &stdin_text, None);
    print!("{stdout}");
    eprint!("{stderr}");
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Provider;
    use crate::router::TransportResponse;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn env() -> HashMap<String, String> {
        [
            ("GEMINI_API_KEY", "gemini-secret-123"),
            ("GROQ_API_KEY", "groq-secret-1234"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    fn ok(content: &str) -> TransportResponse {
        TransportResponse::new(
            200,
            json!({
                "choices": [{"message": {"content": content}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2},
            })
            .to_string(),
        )
    }

    struct FnTransport<F>(F);
    impl<F> Transport for FnTransport<F>
    where
        F: FnMut(
            &Provider,
            &Value,
            f64,
        ) -> Result<TransportResponse, crate::router::TransportError>,
    {
        fn send(
            &mut self,
            provider: &Provider,
            payload: &Value,
            timeout: f64,
        ) -> Result<TransportResponse, crate::router::TransportError> {
            (self.0)(provider, payload, timeout)
        }
    }

    fn run_cli(
        argv: &[&str],
        env: &HashMap<String, String>,
        stdin_text: &str,
        transport: Option<Box<dyn Transport>>,
    ) -> (i32, String, String) {
        let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
        run(&argv, env, stdin_text, transport)
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ai-agent-cli-test-{}-{}-{tag}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn redact_cmd() {
        let secret = format!("sk-{}", "a".repeat(24));
        let (code, out, _) = run_cli(
            &["redact"],
            &env(),
            &format!("key {secret} and gemini-secret-123\n"),
            None,
        );
        assert_eq!(code, 0);
        assert!(!out.contains(&secret));
        assert!(!out.contains("gemini-secret-123"));
    }

    #[test]
    fn health_lists_providers_without_secrets() {
        let tmp = temp_dir("health");
        let health_file = tmp.join("h.json").to_string_lossy().into_owned();
        let (code, out, _) = run_cli(&["health", "--health-file", &health_file], &env(), "", None);
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["configured"], 2);
        assert!(!out.contains("gemini-secret-123"));
        assert!(!out.contains("groq-secret-1234"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_dry_run() {
        let tmp = temp_dir("dry");
        let health_file = tmp.join("h.json").to_string_lossy().into_owned();
        let (code, out, _) = run_cli(
            &["route", "--dry-run", "--health-file", &health_file],
            &env(),
            "hello",
            None,
        );
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        let ids: Vec<&str> = payload["providers_in_order"]
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|p| p["id"].as_str())
            .collect();
        assert_eq!(ids, ["gemini", "groq"]);
        assert!(!out.contains("secret"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_no_providers_exit_2() {
        let (code, _out, err) = run_cli(&["route"], &HashMap::new(), "hello", None);
        assert_eq!(code, 2);
        assert!(err.contains("no AI providers"));
    }

    #[test]
    fn route_success_and_health_saved() {
        let tmp = temp_dir("route-ok");
        let health_file = tmp.join("h.json").to_string_lossy().into_owned();
        let transport: Box<dyn Transport> = Box::new(FnTransport(
            |_provider: &Provider, _payload: &Value, _timeout: f64| Ok(ok("answer")),
        ));
        let (code, out, _) = run_cli(
            &["route", "--health-file", &health_file],
            &env(),
            "question gemini-secret-123",
            Some(transport),
        );
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["provider"], "gemini");
        assert!(!out.contains("gemini-secret-123"));
        let saved: Value =
            serde_json::from_str(&std::fs::read_to_string(&health_file).expect("health file"))
                .expect("saved json");
        assert_eq!(saved["providers"]["gemini"]["successes"], 1);
        assert!(!saved.to_string().contains("gemini-secret-123"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_failover_and_all_failed_exit_3() {
        let tmp = temp_dir("route-fail");
        let health_file = tmp.join("h.json").to_string_lossy().into_owned();
        let transport: Box<dyn Transport> = Box::new(FnTransport(
            |_provider: &Provider, _payload: &Value, _timeout: f64| {
                Ok(TransportResponse::new(500, "down"))
            },
        ));
        let (code, out, _err) = run_cli(
            &["route", "--health-file", &health_file],
            &env(),
            "hello",
            Some(transport),
        );
        assert_eq!(code, 3);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["attempts"].as_array().expect("array").len(), 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn review_expectation() {
        let tmp = temp_dir("review");
        let health_file = tmp.join("h.json").to_string_lossy().into_owned();
        let review = json!({
            "verdict": "approve",
            "summary": "fine",
            "findings": [],
            "confidence": 0.8,
        })
        .to_string();
        let transport: Box<dyn Transport> = Box::new(FnTransport(
            move |_provider: &Provider, _payload: &Value, _timeout: f64| Ok(ok(&review)),
        ));
        let (code, out, _) = run_cli(
            &["review", "--health-file", &health_file],
            &env(),
            "diff here",
            Some(transport),
        );
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["parsed"]["verdict"], "approve");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_skip_ai() {
        let (code, out, _) = run_cli(
            &["route", "--title", "fix [skip ai]"],
            &env(),
            "hello",
            None,
        );
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["skipped"], true);
    }

    #[test]
    fn gates_pass_and_fail() {
        let good = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n";
        let (code, out, _) = run_cli(&["gates"], &env(), good, None);
        assert_eq!(code, 0);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["passed"], true);

        let bad = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n\
                   +++ b/src/lib.rs\n@@ -1 +1 @@\n-#[test]\n+#[ignore]\n";
        let (code, out, _) = run_cli(&["gates"], &env(), bad, None);
        assert_eq!(code, 1);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["passed"], false);
    }

    #[test]
    fn gates_open_ai_pr_limit() {
        let tmp = temp_dir("gates-pr");
        let state_file = tmp.join("s.json").to_string_lossy().into_owned();
        let good = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n";
        let (code, out, _) = run_cli(
            &["gates", "--open-ai-prs", "3", "--state-file", &state_file],
            &env(),
            good,
            None,
        );
        assert_eq!(code, 1);
        assert!(out.contains("anti-loop"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn gates_skip_ai() {
        let (code, out, _) = run_cli(
            &["gates", "--commit-message", "chore [skip ai]"],
            &env(),
            "",
            None,
        );
        assert_eq!(code, 1);
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["skipped"], true);
    }
}
