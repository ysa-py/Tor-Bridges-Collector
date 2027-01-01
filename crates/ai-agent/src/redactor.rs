//! Secret redaction for the AI agent.
//!
//! Nothing in this module ever logs or returns a secret value:
//! [`find_secret_kinds`] reports only the *kind* of secret that matched, and
//! [`redact`] replaces secret material with a fixed placeholder.
//! Rust port of the retired `scripts/ai_agent/redactor.py`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

pub const REDACTED: &str = "[REDACTED]";

/// Ordered: longest / most specific first so a PEM block is consumed whole
/// before any inner pattern can partially match it.
fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            let raw: &[(&str, &str)] = &[
                (
                    "pem_private_key",
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                ),
                // Unterminated PEM block (truncated log): redact to end.
                (
                    "pem_private_key",
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*\z",
                ),
                ("github_pat", r"github_pat_[A-Za-z0-9_]{20,}"),
                ("github_token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
                ("google_api_key", r"AIza[0-9A-Za-z_\-]{20,}"),
                ("groq_api_key", r"gsk_[A-Za-z0-9_\-]{16,}"),
                // OpenAI-style keys, including sk-proj-... / sk-ant-... variants.
                ("openai_style_key", r"sk-(?:[A-Za-z]+-)?[A-Za-z0-9_\-]{16,}"),
                (
                    "bearer_token",
                    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}",
                ),
                // Authorization / x-api-key style headers, non-Bearer value.
                (
                    "auth_header",
                    r#"(?i)\b(?:x-api-key|x-portkey-api-key|api[-_]?key)\s*[:=]\s*["']?[A-Za-z0-9._~+/=\-]{8,}"#,
                ),
                // Credentials embedded in a URL: scheme://user:pass@host
                (
                    "url_credentials",
                    r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@",
                ),
            ];
            raw.iter()
                .map(|(kind, pat)| {
                    (
                        *kind,
                        Regex::new(pat).expect("static redactor pattern must compile"),
                    )
                })
                .collect()
        })
        .as_slice()
}

/// Env var names whose *values* must always be treated as secrets when they
/// appear verbatim in text (logs, model output, patches). This is the exact
/// allow-list from the workflow spec; values are read by the caller and
/// passed in, never printed here.
pub fn secret_env_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "GEMINI_API_KEY",
        "DEEPSEEK_API_KEY",
        "GROQ_API_KEY",
        "MISTRAL_API_KEY",
        "HYPERBOLIC_API_KEY",
        "HUGGINGFACE_API_KEY",
        "CEREBRAS_API_KEY",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for i in 1..4 {
        names.push(format!("CEREBRAS_API_KEY_{i}"));
    }
    names.push("PORTKEY_API_KEY".to_string());
    for i in 1..4 {
        names.push(format!("PORTKEY_API_KEY_{i}"));
    }
    names.push("PORTKEY_PROVIDER_KEY".to_string());
    for i in 1..12 {
        names.push(format!("CF_API_TOKEN_{i}"));
    }
    for base in ["CF_WORKER_API_KEY", "CF_WORKER_TOKEN", "CF_WORKER_SECRET"] {
        names.push(base.to_string());
        for i in 1..12 {
            names.push(format!("{base}_{i}"));
        }
    }
    names
}

const MIN_EXACT_LEN: usize = 8;

/// Exact secret values present in *env* (known names only), longest first.
pub fn secret_values_from_env(env: &HashMap<String, String>) -> Vec<String> {
    let mut values: HashSet<String> = HashSet::new();
    for name in secret_env_names() {
        if let Some(raw) = env.get(&name) {
            let value = raw.trim();
            if value.chars().count() >= MIN_EXACT_LEN {
                values.insert(value.to_string());
            }
        }
    }
    let mut out: Vec<String> = values.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

fn exact_values(exact: Option<&[String]>) -> Vec<String> {
    let mut vals: Vec<String> = match exact {
        None => return Vec::new(),
        Some(list) => list
            .iter()
            .filter(|v| v.chars().count() >= MIN_EXACT_LEN)
            .cloned()
            .collect(),
    };
    vals.sort();
    vals.dedup();
    vals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    vals
}

/// Return *text* with every recognised secret replaced by `[REDACTED]`.
///
/// Exact env values are removed first (they may not match any pattern, e.g.
/// a Cloudflare token), then pattern-based secrets.
pub fn redact(text: &str, exact: Option<&[String]>) -> String {
    if text.is_empty() {
        return text.to_string();
    }
    let mut out = text.to_string();
    for value in exact_values(exact) {
        out = out.replace(&value, REDACTED);
    }
    for (kind, pattern) in patterns() {
        if *kind == "url_credentials" {
            out = pattern
                .replace_all(&out, format!("${{1}}{REDACTED}@").as_str())
                .into_owned();
        } else {
            out = pattern.replace_all(&out, REDACTED).into_owned();
        }
    }
    out
}

/// Kinds of secret present in *text* (never the values), de-duplicated.
pub fn find_secret_kinds(text: &str, exact: Option<&[String]>) -> Vec<String> {
    let mut kinds: Vec<String> = Vec::new();
    if text.is_empty() {
        return kinds;
    }
    for value in exact_values(exact) {
        if text.contains(&value) {
            kinds.push("exact_env_value".to_string());
            break;
        }
    }
    for (kind, pattern) in patterns() {
        if !kinds.iter().any(|k| k == kind) && pattern.is_match(text) {
            kinds.push(kind.to_string());
        }
    }
    kinds
}

pub fn contains_secret(text: &str, exact: Option<&[String]>) -> bool {
    !find_secret_kinds(text, exact).is_empty()
}

/// Bound redactor carrying the exact secret values for one run.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    exact: Vec<String>,
}

impl Redactor {
    pub fn new(exact: Option<&[String]>) -> Self {
        Self {
            exact: exact_values(exact),
        }
    }

    pub fn from_env(env: &HashMap<String, String>) -> Self {
        Self::new(Some(&secret_values_from_env(env)))
    }

    pub fn redact(&self, text: &str) -> String {
        redact(text, Some(&self.exact))
    }

    pub fn find_kinds(&self, text: &str) -> Vec<String> {
        find_secret_kinds(text, Some(&self.exact))
    }

    pub fn contains(&self, text: &str) -> bool {
        contains_secret(text, Some(&self.exact))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake secrets are built by concatenation so no secret-shaped literal
    // is committed to the repository (security_scan gate).
    fn fake_sk() -> String {
        format!("sk-{}", "a".repeat(24))
    }
    fn fake_ghp() -> String {
        format!("ghp_{}", "B".repeat(30))
    }
    fn fake_pat() -> String {
        format!("github_pat_{}", "C".repeat(30))
    }
    fn fake_aiza() -> String {
        format!("AIza{}", "D".repeat(30))
    }
    fn fake_gsk() -> String {
        format!("gsk_{}", "E".repeat(30))
    }
    fn fake_pem() -> String {
        // Header/footer assembled from pieces: the literal PEM header must
        // never appear in the tree (security_scan flags it).
        let begin = ["-----BEGIN RSA ", "PRIVATE KEY-----"].concat();
        let end = ["-----END RSA ", "PRIVATE KEY-----"].concat();
        format!("{begin}\n{}\n{end}", "F".repeat(64))
    }

    #[test]
    fn pattern_secrets_redacted() {
        for secret in [fake_sk(), fake_ghp(), fake_pat(), fake_aiza(), fake_gsk()] {
            let out = redact(&format!("key is {secret} ok"), None);
            assert!(!out.contains(&secret), "{out}");
            assert!(out.contains("[REDACTED]"));
        }
    }

    #[test]
    fn pem_block_redacted_wholly() {
        let out = redact(&format!("before\n{}\nafter", fake_pem()), None);
        assert!(!out.contains(&"F".repeat(64)));
        assert!(out.contains("before"));
        assert!(out.contains("after"));
    }

    #[test]
    fn unterminated_pem_redacted() {
        let begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let out = redact(&format!("x\n{begin}\n{}", "G".repeat(40)), None);
        assert!(!out.contains(&"G".repeat(40)));
    }

    #[test]
    fn bearer_and_headers_and_url_credentials() {
        let bearer = ["Bearer ", "abc123token"].concat();
        assert!(!redact(&format!("Authorization: {bearer}"), None).contains("abc123token"));
        let header = ["x-api-key: ", "abc123token"].concat();
        assert!(!redact(&header, None).contains("abc123token"));
        let out = redact("https://user:pass1234@example.com/path", None);
        assert!(!out.contains("pass1234"));
        assert!(out.contains("example.com"));
    }

    #[test]
    fn exact_env_values_redacted() {
        let mut env = HashMap::new();
        env.insert(
            "CF_API_TOKEN_1".to_string(),
            "cf-plain-token-value".to_string(),
        );
        env.insert("OTHER".to_string(), "not-a-secret-1".to_string());
        let values = secret_values_from_env(&env);
        assert!(values.contains(&"cf-plain-token-value".to_string()));
        assert!(!values.contains(&"not-a-secret-1".to_string()));
        let out = redact("token cf-plain-token-value leaked", Some(&values));
        assert!(!out.contains("cf-plain-token-value"));
    }

    #[test]
    fn short_exact_values_ignored() {
        let short = vec!["a".to_string(), "b".to_string()];
        assert_eq!(redact("a b c", Some(&short)), "a b c");
    }

    #[test]
    fn find_kinds_reports_kinds_not_values() {
        let kinds = find_secret_kinds(&format!("{} {}", fake_sk(), fake_ghp()), None);
        assert!(kinds.contains(&"openai_style_key".to_string()));
        assert!(kinds.contains(&"github_token".to_string()));
        assert!(contains_secret(&fake_aiza(), None));
        assert!(!contains_secret("perfectly ordinary log line", None));
    }

    #[test]
    fn redactor_from_env() {
        let mut env = HashMap::new();
        env.insert("GROQ_API_KEY".to_string(), "groq-plain-value-1".to_string());
        let redactor = Redactor::from_env(&env);
        assert!(!redactor
            .redact("k=groq-plain-value-1")
            .contains("groq-plain-value-1"));
        assert!(redactor.contains("groq-plain-value-1"));
    }
}
