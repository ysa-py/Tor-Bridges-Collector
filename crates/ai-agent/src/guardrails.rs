//! Anti-loop circuit breaker and error-span context slicing.
//! Rust port of the retired `scripts/ai_agent/guardrails.py`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::health::{atomic_write_json, now_epoch};
use crate::redactor::Redactor;

pub const MAX_RETRIES_PER_ERROR: u64 = 2;
pub const MAX_OPEN_AI_PRS: i64 = 3;
pub const CONTEXT_RADIUS: i64 = 40;

fn skip_ai_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\[\s*skip\s+ai\s*\]").expect("static skip-ai pattern must compile")
    })
}

/// True if any text carries the `[skip ai]` guard marker.
pub fn should_skip_ai(texts: &[Option<&str>]) -> bool {
    texts
        .iter()
        .any(|t| t.is_some_and(|t| !t.is_empty() && skip_ai_re().is_match(t)))
}

fn normalize_patterns() -> &'static [Regex] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(\.\d+)?(z|[+-]\d{2}:?\d{2})?",
            r"\b\d{2}:\d{2}:\d{2}(\.\d+)?\b",
            r"0x[0-9a-f]+",
            r"\b[0-9a-f]{32,}\b",
            r"(?:/[\w.\-]+)+",  // absolute paths
            r":\d+(?::\d+)?\b", // :line:col
            r"\b\d+(\.\d+)?\s*(ms|s|sec|seconds|m|min)\b",
            r"\b\d+\b",
            r"\s+",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("static normalize pattern must compile"))
        .collect()
    })
}

/// Normalise an error/log excerpt so the same failure hashes equally.
///
/// Timestamps, hex addresses, line/column numbers, durations and absolute
/// paths are volatile between runs and are stripped before hashing.
pub fn normalize_error(text: &str) -> String {
    let mut out = text.to_lowercase();
    for pattern in normalize_patterns() {
        out = pattern.replace_all(&out, " ").into_owned();
    }
    out.trim().to_string()
}

pub fn error_hash(text: &str) -> String {
    let digest = Sha256::digest(normalize_error(text).as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..32].to_string()
}

/// Circuit breaker against AI fix loops.
///
/// Rules (all hard stops):
/// * at most `max_retries` retries for the same error hash — the first
///   attempt plus that many retries; the next attempt is refused;
/// * at most `max_open_ai_prs` concurrently open AI PRs;
/// * a `[skip ai]` marker anywhere in the triggering text refuses work.
#[derive(Debug, Clone)]
pub struct AntiLoopGuard {
    pub max_retries: u64,
    pub max_open_ai_prs: i64,
    /// error hash -> number of failed attempts recorded
    pub attempts: BTreeMap<String, u64>,
    pub last_seen: BTreeMap<String, f64>,
}

impl Default for AntiLoopGuard {
    fn default() -> Self {
        Self {
            max_retries: MAX_RETRIES_PER_ERROR,
            max_open_ai_prs: MAX_OPEN_AI_PRS,
            attempts: BTreeMap::new(),
            last_seen: BTreeMap::new(),
        }
    }
}

impl AntiLoopGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// (allowed, reason). Reason is empty when allowed.
    pub fn check(
        &self,
        error_text: Option<&str>,
        err_hash: Option<&str>,
        open_ai_prs: Option<i64>,
        trigger_texts: &[Option<&str>],
    ) -> (bool, String) {
        if should_skip_ai(trigger_texts) {
            return (false, "[skip ai] guard present".to_string());
        }
        if let Some(open) = open_ai_prs {
            if open >= self.max_open_ai_prs {
                return (
                    false,
                    format!(
                        "open AI PR limit reached ({open} >= {})",
                        self.max_open_ai_prs
                    ),
                );
            }
        }
        let hash = match (err_hash, error_text) {
            (Some(h), _) if !h.is_empty() => Some(h.to_string()),
            (_, Some(text)) if !text.is_empty() => Some(error_hash(text)),
            _ => None,
        };
        if let Some(h) = hash {
            // attempts counts failures so far; the initial attempt plus
            // max_retries retries means failures > max_retries blocks.
            let failed = self.attempts.get(&h).copied().unwrap_or(0);
            if failed > self.max_retries {
                return (
                    false,
                    format!(
                        "retry limit for error {h} reached ({failed} failed attempts, max {} retries)",
                        self.max_retries
                    ),
                );
            }
        }
        (true, String::new())
    }

    pub fn record_failure(
        &mut self,
        error_text: Option<&str>,
        err_hash: Option<&str>,
        now: Option<f64>,
    ) -> String {
        let h = match err_hash {
            Some(h) if !h.is_empty() => h.to_string(),
            _ => error_hash(error_text.unwrap_or("")),
        };
        *self.attempts.entry(h.clone()).or_insert(0) += 1;
        self.last_seen
            .insert(h.clone(), now.unwrap_or_else(now_epoch));
        h
    }

    pub fn record_success(&mut self, error_text: Option<&str>, err_hash: Option<&str>) {
        let hash = match (err_hash, error_text) {
            (Some(h), _) if !h.is_empty() => Some(h.to_string()),
            (_, Some(text)) if !text.is_empty() => Some(error_hash(text)),
            _ => None,
        };
        if let Some(h) = hash {
            self.attempts.remove(&h);
            self.last_seen.remove(&h);
        }
    }

    // -- persistence -----------------------------------------------------
    pub fn to_dict(&self) -> Value {
        json!({
            "version": 1,
            "attempts": self.attempts,
            "last_seen": self.last_seen,
        })
    }

    pub fn from_dict(data: &Value) -> Result<Self, String> {
        let obj = data
            .as_object()
            .filter(|o| o.get("version").and_then(Value::as_i64) == Some(1));
        let obj = match obj {
            Some(o) => o,
            None => return Err("unsupported anti-loop state".to_string()),
        };
        let attempts = obj
            .get("attempts")
            .and_then(Value::as_object)
            .ok_or_else(|| "corrupt anti-loop state".to_string())?;
        let empty = serde_json::Map::new();
        let last_seen = match obj.get("last_seen") {
            None => &empty,
            Some(v) => v
                .as_object()
                .ok_or_else(|| "corrupt anti-loop state".to_string())?,
        };
        let mut guard = Self::new();
        for (key, value) in attempts {
            let count = value
                .as_u64()
                .ok_or_else(|| "corrupt anti-loop attempts".to_string())?;
            guard.attempts.insert(key.clone(), count);
        }
        for (key, value) in last_seen {
            if let Some(ts) = value.as_f64() {
                guard.last_seen.insert(key.clone(), ts);
            }
        }
        Ok(guard)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        atomic_write_json(path, &self.to_dict())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let text = std::fs::read(path).map_err(|e| format!("cannot read anti-loop state: {e}"))?;
        let text =
            String::from_utf8(text).map_err(|e| format!("cannot read anti-loop state: {e}"))?;
        let data: Value =
            serde_json::from_str(&text).map_err(|e| format!("cannot read anti-loop state: {e}"))?;
        Self::from_dict(&data)
    }
}

/// Count open AI PRs from dicts with title/branch/labels/state keys.
pub fn count_open_ai_prs(prs: &[Value]) -> i64 {
    let mut count = 0_i64;
    for pr in prs {
        let state = pr
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_lowercase();
        if state != "open" {
            continue;
        }
        let title = pr.get("title").and_then(Value::as_str).unwrap_or("");
        let branch = pr
            .get("branch")
            .and_then(Value::as_str)
            .or_else(|| pr.get("head").and_then(Value::as_str))
            .unwrap_or("");
        let label_names: HashSet<String> = pr
            .get("labels")
            .and_then(Value::as_array)
            .map(|labels| {
                labels
                    .iter()
                    .map(|lbl| {
                        lbl.get("name")
                            .and_then(Value::as_str)
                            .or_else(|| lbl.as_str())
                            .unwrap_or("")
                            .to_lowercase()
                    })
                    .collect()
            })
            .unwrap_or_default();
        if branch.starts_with("ai/")
            || branch.starts_with("ai-")
            || branch.starts_with("ai-fix")
            || branch.starts_with("ai-upgrade")
            || label_names.contains("ai")
            || label_names.contains("ai-fix")
            || label_names.contains("ai-upgrade")
            || title.to_lowercase().starts_with("[ai]")
            || title.to_lowercase().starts_with("[ai-fix]")
            || title.to_lowercase().starts_with("[ai-upgrade]")
        {
            count += 1;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Error-span context slicer
// ---------------------------------------------------------------------------

fn error_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(error|exception|panic|fatal|failed|failure|traceback|assertion|undefined reference|cannot find|no such file)\b",
        )
        .expect("static error-line pattern must compile")
    })
}

fn file_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?P<file>[\w./\-]+\.[A-Za-z]{1,10}):(?P<line>\d+)(?::(?P<col>\d+))?")
            .expect("static file-line pattern must compile")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorSpan {
    pub file: Option<String>,
    /// 1-indexed line in the log (or in `file` when file is set).
    pub line: i64,
    pub text: String,
}

/// Locate error lines and `file:line` references in a log.
pub fn extract_error_spans(log_text: &str, max_spans: usize) -> Vec<ErrorSpan> {
    let mut spans: Vec<ErrorSpan> = Vec::new();
    let mut seen: HashSet<(Option<String>, i64)> = HashSet::new();
    for (idx, line) in log_text.lines().enumerate() {
        let idx = idx as i64 + 1;
        if !error_line_re().is_match(line) {
            continue;
        }
        let (key, span) = match file_line_re().captures(line) {
            Some(caps) => {
                let file = caps["file"].to_string();
                let lineno: i64 = caps["line"].parse().unwrap_or(idx);
                (
                    (Some(file.clone()), lineno),
                    ErrorSpan {
                        file: Some(file),
                        line: lineno,
                        text: line.trim().to_string(),
                    },
                )
            }
            None => (
                (None, idx),
                ErrorSpan {
                    file: None,
                    line: idx,
                    text: line.trim().to_string(),
                },
            ),
        };
        if !seen.insert(key) {
            continue;
        }
        spans.push(span);
        if spans.len() >= max_spans {
            break;
        }
    }
    spans
}

/// Extract ±`radius` lines around each 1-indexed center line.
///
/// Overlapping windows are merged, output lines are numbered, secrets are
/// redacted, and the result is capped so a huge log cannot blow the token
/// budget. Windows are separated by a `...` marker.
pub fn slice_context(
    text: &str,
    center_lines: &[i64],
    radius: i64,
    max_lines: usize,
    max_chars: usize,
    redactor: Option<&Redactor>,
) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let mut centers: Vec<i64> = center_lines.to_vec();
    centers.sort_unstable();
    centers.dedup();
    let mut windows: Vec<(i64, i64)> = Vec::new();
    for center in centers {
        let start = (center - radius).max(1);
        let end = (center + radius).min(lines.len() as i64);
        if start > end {
            continue;
        }
        if let Some(last) = windows.last_mut() {
            if start <= last.1 + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        windows.push((start, end));
    }
    if windows.is_empty() {
        return String::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut emitted = 0_usize;
    for (wi, (start, end)) in windows.iter().enumerate() {
        if wi > 0 {
            out.push("...".to_string());
        }
        for lineno in *start..=*end {
            if emitted >= max_lines {
                out.push("... [context truncated]".to_string());
                return finish(out.join("\n"), max_chars, redactor);
            }
            out.push(format!("{lineno}: {}", lines[(lineno - 1) as usize]));
            emitted += 1;
        }
    }
    finish(out.join("\n"), max_chars, redactor)
}

fn finish(result: String, max_chars: usize, redactor: Option<&Redactor>) -> String {
    let mut result = result;
    if result.chars().count() > max_chars {
        result = format!(
            "{}\n... [context truncated]",
            result.chars().take(max_chars).collect::<String>()
        );
    }
    if let Some(r) = redactor {
        result = r.redact(&result);
    }
    result
}

/// Slice ±`radius` lines around every error line in a log.
///
/// If no error line is recognised, the tail of the log is returned (the
/// failure is almost always at the end) with the same caps/redaction.
pub fn slice_error_context(
    log_text: &str,
    radius: i64,
    max_lines: usize,
    max_chars: usize,
    redactor: Option<&Redactor>,
) -> String {
    let spans = extract_error_spans(log_text, 20);
    let mut log_centers: Vec<i64> = spans
        .iter()
        .filter(|s| s.file.is_none())
        .map(|s| s.line)
        .collect();
    // file:line spans point into source files, not the log; their log line
    // is still useful context, so find those lines by their text position.
    if !spans.is_empty() && log_centers.is_empty() {
        let lines: Vec<&str> = log_text.lines().collect();
        for span in &spans {
            for (idx, line) in lines.iter().enumerate() {
                if !span.text.is_empty() && line.contains(&span.text) {
                    log_centers.push(idx as i64 + 1);
                    break;
                }
            }
        }
    }
    if log_centers.is_empty() {
        let total = log_text.lines().count() as i64;
        if total > 0 {
            log_centers = vec![total];
        }
    }
    slice_context(
        log_text,
        &log_centers,
        radius,
        max_lines,
        max_chars,
        redactor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn skip_ai_guard() {
        assert!(should_skip_ai(&[Some("fix [skip ai] please")]));
        assert!(should_skip_ai(&[None, Some("[SKIP AI]")]));
        assert!(!should_skip_ai(&[Some("skip the ai step"), None]));
    }

    #[test]
    fn error_hash_normalisation() {
        let a = "2027-01-01T10:00:00Z ERROR src/main.rs:42:7 failed in 1.2s 0xdeadbeef";
        let b = "2027-01-02T11:11:11Z ERROR src/main.rs:99:1 failed in 3.4s 0x1234";
        assert_eq!(error_hash(a), error_hash(b));
        assert_ne!(error_hash(a), error_hash("completely different"));
    }

    #[test]
    fn anti_loop_retry_limit() {
        let mut guard = AntiLoopGuard::new();
        let err = "error: boom";
        assert!(guard.check(Some(err), None, None, &[]).0);
        guard.record_failure(Some(err), None, None); // initial attempt
        assert!(guard.check(Some(err), None, None, &[]).0); // retry 1
        guard.record_failure(Some(err), None, None);
        assert!(guard.check(Some(err), None, None, &[]).0); // retry 2
        guard.record_failure(Some(err), None, None);
        let (allowed, reason) = guard.check(Some(err), None, None, &[]);
        assert!(!allowed);
        assert!(reason.contains("retry limit"));
        // A different error is unaffected; success clears the counter.
        assert!(guard.check(Some("error: other"), None, None, &[]).0);
        guard.record_success(Some(err), None);
        assert!(guard.check(Some(err), None, None, &[]).0);
    }

    #[test]
    fn anti_loop_open_pr_and_skip() {
        let guard = AntiLoopGuard::new();
        assert!(guard.check(None, None, Some(2), &[]).0);
        assert!(!guard.check(None, None, Some(3), &[]).0);
        assert!(!guard.check(None, None, None, &[Some("[skip ai]")]).0);
    }

    #[test]
    fn count_open_ai_prs_test() {
        let prs = vec![
            json!({"title": "[ai-fix] x", "state": "open"}),
            json!({"title": "human", "branch": "ai/fix-1", "state": "open"}),
            json!({"title": "human", "labels": [{"name": "ai"}], "state": "open"}),
            json!({"title": "[ai] done", "state": "closed"}),
            json!({"title": "human pr", "branch": "feat/x", "state": "open"}),
        ];
        assert_eq!(count_open_ai_prs(&prs), 3);
    }

    #[test]
    fn anti_loop_persistence() {
        let tmp: PathBuf = std::env::temp_dir().join(format!(
            "ai-agent-guard-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).expect("temp dir");
        let path = tmp.join("state.json");
        let mut guard = AntiLoopGuard::new();
        guard.record_failure(Some("error: boom"), None, Some(5.0));
        guard.save(&path).expect("save");
        let loaded = AntiLoopGuard::load(&path).expect("load");
        assert_eq!(loaded.attempts, guard.attempts);
        let missing = AntiLoopGuard::load(&tmp.join("nope.json")).expect("missing");
        assert!(missing.attempts.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn context_slicer_radius_and_merge() {
        let text = (1..=200)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let out = slice_context(&text, &[100], 40, 400, 60_000, None);
        assert!(out.contains("60: line 60"));
        assert!(out.contains("140: line 140"));
        assert!(!out.contains("59: line 59"));
        let merged = slice_context(&text, &[50, 60], 40, 400, 60_000, None);
        assert!(!merged.contains("..."));
        let separate = slice_context(&text, &[10, 190], 5, 400, 60_000, None);
        assert!(separate.contains("..."));
    }

    #[test]
    fn context_slicer_caps_and_redacts() {
        let secret = format!("sk-{}", "z".repeat(24));
        let text = (1..500)
            .map(|i| format!("line {i} {secret}"))
            .collect::<Vec<_>>()
            .join("\n");
        let out = slice_context(&text, &[250], 40, 10, 60_000, Some(&Redactor::default()));
        assert!(!out.contains(&secret));
        assert!(out.contains("truncated"));
    }

    #[test]
    fn error_context_from_log() {
        let mut lines: Vec<String> = (1..=100).map(|i| format!("info {i}")).collect();
        lines[49] = "ERROR src/main.rs:12:3 something failed".to_string();
        let text = lines.join("\n");
        let out = slice_error_context(&text, 40, 400, 60_000, None);
        assert!(out.contains("ERROR src/main.rs:12:3"));
        assert!(out.contains("10: info 10")); // 50 - 40
        let spans = extract_error_spans(&text, 20);
        assert_eq!(spans[0].file.as_deref(), Some("src/main.rs"));
        assert_eq!(spans[0].line, 12);
    }

    #[test]
    fn error_context_fallback_tail() {
        let text = (1..=100)
            .map(|i| format!("quiet {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let out = slice_error_context(&text, 5, 400, 60_000, None);
        assert!(out.contains("quiet 100"));
    }
}
