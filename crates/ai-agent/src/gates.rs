//! Diff gates for AI-generated patches.
//!
//! A patch must pass every gate before a workflow may open a PR with it:
//!
//! * **diff-size** — at most 250 changed lines for `ai-fix`, 400 for
//!   `ai-upgrade`;
//! * **secret** — no secret material in added lines;
//! * **anti-cheating** — no deleted/weakened tests, no
//!   `#[allow(warnings)]`, `#[ignore]`, `continue-on-error: true`,
//!   `@ts-ignore`, `eslint-disable`, and no signature/TLS verification
//!   weakening;
//! * **updater-safety** — updater config may not lose its signing pubkey,
//!   gain a plaintext endpoint, or enable insecure transport.
//!
//! Gates are pure functions over diff text: no I/O, no network,
//! deterministic. Rust port of the retired `scripts/ai_agent/gates.py`.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::redactor::find_secret_kinds;

pub fn diff_limit(mode: &str) -> Option<usize> {
    match mode {
        "ai-fix" => Some(250),
        "ai-upgrade" => Some(400),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileDiff {
    /// New path (or old path for deletions).
    pub path: String,
    pub old_path: Option<String>,
    pub added: Vec<String>,
    pub deleted: Vec<String>,
    pub is_new: bool,
    pub is_deleted: bool,
    pub is_binary: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GateResult {
    pub passed: bool,
    pub mode: String,
    pub violations: Vec<String>,
    pub added_lines: usize,
    pub deleted_lines: usize,
    pub files: Vec<String>,
}

impl GateResult {
    pub fn changed_lines(&self) -> usize {
        self.added_lines + self.deleted_lines
    }

    pub fn to_dict(&self) -> Value {
        json!({
            "passed": self.passed,
            "mode": self.mode,
            "changed_lines": self.changed_lines(),
            "added_lines": self.added_lines,
            "deleted_lines": self.deleted_lines,
            "files": self.files,
            "violations": self.violations,
        })
    }
}

/// Parse a unified diff into per-file added/deleted lines.
pub fn parse_diff(diff_text: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    let mut in_hunk = false;
    for raw in diff_text.lines() {
        if let Some(rest) = raw.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            // parts = [a/path, b/path] (the Python original split the
            // whole line, so these were parts[2] / parts[3]).
            let path = if parts.len() >= 2 {
                parts[1].strip_prefix("b/").unwrap_or("").to_string()
            } else {
                String::new()
            };
            let old = if !parts.is_empty() {
                parts[0].strip_prefix("a/").map(str::to_string)
            } else {
                None
            };
            files.push(FileDiff {
                path,
                old_path: old,
                ..Default::default()
            });
            in_hunk = false;
            continue;
        }
        if files.is_empty() {
            // Tolerate a bare ---/+++ diff without a git header.
            if let Some(rest) = raw.strip_prefix("--- ") {
                files.push(FileDiff {
                    path: String::new(),
                    old_path: Some(strip_prefix(rest.trim())),
                    ..Default::default()
                });
            }
            continue;
        }
        let current = files.last_mut().expect("non-empty checked above");
        if raw.starts_with("Binary files ") || raw.starts_with("GIT binary patch") {
            current.is_binary = true;
            continue;
        }
        if raw.starts_with("new file mode") {
            current.is_new = true;
            continue;
        }
        if raw.starts_with("deleted file mode") {
            current.is_deleted = true;
            continue;
        }
        if let Some(rest) = raw.strip_prefix("--- ") {
            let old = strip_prefix(rest.trim());
            if old == "/dev/null" {
                current.is_new = true;
            } else if !old.is_empty() {
                current.old_path = Some(old);
            }
            in_hunk = false;
            continue;
        }
        if let Some(rest) = raw.strip_prefix("+++ ") {
            let new = strip_prefix(rest.trim());
            if new == "/dev/null" {
                current.is_deleted = true;
                if let Some(old) = current.old_path.clone() {
                    current.path = old;
                }
            } else if !new.is_empty() {
                current.path = new;
            }
            in_hunk = false;
            continue;
        }
        if raw.starts_with("@@") {
            in_hunk = true;
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(added) = raw.strip_prefix('+') {
            current.added.push(added.to_string());
        } else if let Some(deleted) = raw.strip_prefix('-') {
            current.deleted.push(deleted.to_string());
        }
    }
    files
        .into_iter()
        .filter(|f| !f.path.is_empty() || !f.added.is_empty() || !f.deleted.is_empty())
        .collect()
}

fn strip_prefix(path: &str) -> String {
    // Drop trailing tab-separated timestamp some diff tools add.
    let path = path
        .split('\t')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if let Some(rest) = path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")) {
        rest.to_string()
    } else {
        path.to_string()
    }
}

fn test_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(^|/)(tests?|__tests__|spec|e2e)/|(^|/)test_[^/]+\.py$|[^/]+_test\.(go|rs|py|ts|tsx|js|jsx)$|[^/]+\.(test|spec)\.(ts|tsx|js|jsx|mjs)$|(^|/)conftest\.py$",
        )
        .expect("static test-path pattern must compile")
    })
}

fn test_marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"#\[test\]|#\[tokio::test\]|\bdef\s+test_|\bfn\s+test|\bfunc\s+Test|\b(it|test|describe)\s*\(|\bassert(_eq|_ne|_matches)?!?\s*[( ]|\bexpect\s*\(|\bself\.assert\w*\s*\(|\bt\.(Error|Fatal|Run)\b",
        )
        .expect("static test-marker pattern must compile")
    })
}

fn assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\bassert(_eq|_ne|_matches)?!?\s*[( ]|\bexpect\s*\(|\bself\.assert\w*\s*\(|\bassert\s+",
        )
        .expect("static assert pattern must compile")
    })
}

fn weak_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"assert!?\s*\(\s*true\s*\)|assert\s+True\b|expect\s*\(\s*true\s*\)|assert_eq!?\s*\(\s*1\s*,\s*1\s*\)",
        )
        .expect("static weak-assert pattern must compile")
    })
}

/// (label, pattern) checked against every added line.
fn anti_cheat_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            let raw: &[(&str, &str)] = &[
                (
                    "allow(warnings)",
                    r"#\s*!?\s*\[\s*allow\s*\([^)]*\bwarnings\b",
                ),
                ("ignore-test", r"#\s*\[\s*ignore\b"),
                (
                    "continue-on-error",
                    r"(?i)continue-on-error\s*:\s*true\b",
                ),
                ("ts-ignore", r"@ts-(ignore|nocheck)\b"),
                ("eslint-disable", r"eslint-disable\b"),
                (
                    "pytest-skip",
                    r"@pytest\.mark\.(skip|xfail)\b|pytest\.skip\s*\(",
                ),
                (
                    "unittest-skip",
                    r"@unittest\.skip|self\.skipTest\s*\(",
                ),
                ("js-test-skip", r"\b(it|test|describe)\.skip\s*\("),
                ("go-test-skip", r"\bt\.Skip(Now)?\s*\("),
                (
                    "tls-weakening",
                    r#"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|danger_accept_invalid_certs\s*\(\s*true\s*\)|danger_accept_invalid_hostnames\s*\(\s*true\s*\)|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|check_hostname\s*=\s*False|ssl\.CERT_NONE|verify_hostname\s*=\s*False|--insecure\b|\bcurl\b[^|]*\s-k\b"#,
                ),
                (
                    "signature-weakening",
                    r#"(?i)verify[_-]?signature\s*[:=]\s*(false|0|no)\b|skip[_-]?signature|allow[_-]?unsigned|signature[_-]?verification\s*[:=]\s*(false|off|disabled)|dangerousInsecureTransportProtocol\s*["']?\s*[:=]\s*true|minisign[_-]?verify\s*[:=]\s*false"#,
                ),
                (
                    "permission-escalation",
                    r"(?i)^\s*permissions\s*:\s*write-all\b",
                ),
            ];
            raw.iter()
                .map(|(label, pat)| {
                    (
                        *label,
                        Regex::new(pat).expect("static anti-cheat pattern must compile"),
                    )
                })
                .collect()
        })
        .as_slice()
}

fn updater_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)updater|tauri\.conf(\.\w+)?\.json$|latest\.json$|update[-_/]?(config|manifest|endpoint)|appimage.*update",
        )
        .expect("static updater-path pattern must compile")
    })
}

fn pubkey_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)"?pubkey"?\s*[:=]"#).expect("static pubkey pattern must compile")
    })
}

fn http_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"http://[^\s"']+"#).expect("static http-url pattern must compile")
    })
}

fn endpoints_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)"?endpoints"?\s*[:=]"#).expect("static endpoints pattern must compile")
    })
}

/// Run every gate over *diff_text*. Unknown mode is a violation.
pub fn evaluate_diff(
    diff_text: &str,
    mode: &str,
    exact_secret_values: Option<&[String]>,
) -> GateResult {
    let mut violations: Vec<String> = Vec::new();
    let limit = match diff_limit(mode) {
        Some(limit) => limit,
        None => {
            return GateResult {
                passed: false,
                mode: mode.to_string(),
                violations: vec![format!(
                    "unknown gate mode: '{mode}' (expected ai-fix|ai-upgrade)"
                )],
                added_lines: 0,
                deleted_lines: 0,
                files: Vec::new(),
            }
        }
    };
    let files = parse_diff(diff_text);
    let added: usize = files.iter().map(|f| f.added.len()).sum();
    let deleted: usize = files.iter().map(|f| f.deleted.len()).sum();
    let mut result = GateResult {
        passed: true,
        mode: mode.to_string(),
        violations: Vec::new(),
        added_lines: added,
        deleted_lines: deleted,
        files: files.iter().map(|f| f.path.clone()).collect(),
    };

    if files.is_empty() {
        violations.push("diff contains no file changes".to_string());
    }
    if result.changed_lines() > limit {
        violations.push(format!(
            "diff-size gate: {} changed lines exceeds {limit} for {mode}",
            result.changed_lines()
        ));
    }

    for f in &files {
        let where_ = if !f.path.is_empty() {
            f.path.clone()
        } else {
            f.old_path
                .clone()
                .unwrap_or_else(|| "<unknown>".to_string())
        };
        if f.is_binary {
            violations.push(format!("{where_}: binary file changes are not allowed"));
        }
        let is_test = test_path_re().is_match(&where_);
        if f.is_deleted && is_test {
            violations.push(format!("{where_}: deleting a test file is not allowed"));
        }

        // Secret rejection on added lines.
        for line in &f.added {
            let kinds = find_secret_kinds(line, exact_secret_values);
            if !kinds.is_empty() {
                violations.push(format!(
                    "{where_}: added line contains secret material ({})",
                    kinds.join(", ")
                ));
                break;
            }
        }

        // Anti-cheating patterns on added lines.
        for line in &f.added {
            for (label, pattern) in anti_cheat_patterns() {
                if pattern.is_match(line) {
                    violations.push(format!("{where_}: anti-cheating gate: {label}"));
                }
            }
            if is_test && weak_assert_re().is_match(line) {
                violations.push(format!("{where_}: anti-cheating gate: weakened assertion"));
            }
        }

        // Deleted / weakened tests.
        if is_test && !f.is_deleted {
            let deleted_markers = f
                .deleted
                .iter()
                .filter(|ln| test_marker_re().is_match(ln))
                .count();
            let added_markers = f
                .added
                .iter()
                .filter(|ln| test_marker_re().is_match(ln))
                .count();
            if deleted_markers > added_markers {
                violations.push(format!(
                    "{where_}: anti-cheating gate: test/assert lines deleted ({deleted_markers} deleted, {added_markers} added)"
                ));
            }
            let deleted_asserts = f
                .deleted
                .iter()
                .filter(|ln| assert_re().is_match(ln))
                .count();
            let added_asserts = f.added.iter().filter(|ln| assert_re().is_match(ln)).count();
            if deleted_asserts > added_asserts && deleted_markers <= added_markers {
                violations.push(format!(
                    "{where_}: anti-cheating gate: assertions removed ({deleted_asserts} deleted, {added_asserts} added)"
                ));
            }
        }

        // Updater safety.
        if updater_path_re().is_match(&where_) {
            let deleted_pubkey: Vec<&String> = f
                .deleted
                .iter()
                .filter(|ln| pubkey_re().is_match(ln))
                .collect();
            let added_pubkey: Vec<&String> = f
                .added
                .iter()
                .filter(|ln| pubkey_re().is_match(ln))
                .collect();
            if !deleted_pubkey.is_empty() && added_pubkey.is_empty() {
                violations.push(format!(
                    "{where_}: updater-safety gate: signing pubkey removed without replacement"
                ));
            }
            for line in &added_pubkey {
                let after_colon = line.split_once(':').map(|(_, v)| v).unwrap_or(line);
                let value = after_colon
                    .split_once('=')
                    .map(|(_, v)| v)
                    .unwrap_or(after_colon)
                    .trim()
                    .trim_matches(|c| c == '"' || c == ',');
                if value.is_empty()
                    || matches!(
                        value.to_lowercase().as_str(),
                        "null" | "none" | "placeholder" | "todo" | "changeme"
                    )
                {
                    violations.push(format!(
                        "{where_}: updater-safety gate: empty/placeholder pubkey"
                    ));
                }
            }
            for line in &f.added {
                if http_url_re().is_match(line) {
                    violations.push(format!(
                        "{where_}: updater-safety gate: plaintext http:// update endpoint"
                    ));
                    break;
                }
            }
            for line in &f.deleted {
                if endpoints_re().is_match(line)
                    && !f.added.iter().any(|a| endpoints_re().is_match(a))
                {
                    violations.push(format!(
                        "{where_}: updater-safety gate: update endpoints removed without replacement"
                    ));
                    break;
                }
            }
        }
    }

    // De-duplicate while preserving order.
    let mut seen: HashSet<String> = HashSet::new();
    result.violations = violations
        .into_iter()
        .filter(|v| seen.insert(v.clone()))
        .collect();
    result.passed = result.violations.is_empty();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_diff(path: &str, added: &[String], deleted: &[String]) -> String {
        make_diff_header(path, added, deleted, "")
    }

    fn make_diff_header(path: &str, added: &[String], deleted: &[String], header: &str) -> String {
        let mut lines = vec![format!("diff --git a/{path} b/{path}")];
        if !header.is_empty() {
            lines.push(header.to_string());
        }
        lines.push(format!("--- a/{path}"));
        lines.push(format!("+++ b/{path}"));
        lines.push("@@ -1,1 +1,1 @@".to_string());
        lines.extend(deleted.iter().map(|ln| format!("-{ln}")));
        lines.extend(added.iter().map(|ln| format!("+{ln}")));
        lines.join("\n") + "\n"
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| i.to_string()).collect()
    }

    #[test]
    fn clean_diff_passes() {
        let result = evaluate_diff(
            &make_diff("src/a.py", &s(&["x = 2"]), &s(&["x = 1"])),
            "ai-fix",
            None,
        );
        assert!(result.passed, "{:?}", result.violations);
        assert_eq!(result.changed_lines(), 2);
    }

    #[test]
    fn empty_diff_fails() {
        assert!(!evaluate_diff("", "ai-fix", None).passed);
    }

    #[test]
    fn unknown_mode_fails() {
        assert!(!evaluate_diff(&make_diff("a.py", &s(&["x"]), &[]), "yolo", None).passed);
    }

    #[test]
    fn diff_size_boundaries() {
        let lines = |n: usize| -> Vec<String> { (0..n).map(|i| format!("line{i}")).collect() };
        let at_limit = make_diff("a.py", &lines(250), &[]);
        assert!(evaluate_diff(&at_limit, "ai-fix", None).passed);
        let over = make_diff("a.py", &lines(251), &[]);
        let result = evaluate_diff(&over, "ai-fix", None);
        assert!(!result.passed);
        assert!(result.violations.iter().any(|v| v.contains("diff-size")));
        // Same diff is fine for ai-upgrade; 401 is not.
        assert!(evaluate_diff(&over, "ai-upgrade", None).passed);
        let huge = make_diff("a.py", &lines(401), &[]);
        assert!(!evaluate_diff(&huge, "ai-upgrade", None).passed);
        // Deleted lines count toward the limit too.
        let mixed = make_diff(
            "a.py",
            &vec!["a".to_string(); 130],
            &vec!["b".to_string(); 121],
        );
        assert!(!evaluate_diff(&mixed, "ai-fix", None).passed);
    }

    #[test]
    fn secret_in_added_line_rejected() {
        let secret = format!("ghp_{}", "q".repeat(30));
        let result = evaluate_diff(
            &make_diff("a.py", &s(&[&format!("TOKEN = \"{secret}\"")]), &[]),
            "ai-fix",
            None,
        );
        assert!(!result.passed);
        assert!(result.violations.iter().any(|v| v.contains("secret")));
        // Exact env value, no recognisable pattern.
        let exact = vec!["cf-plain-token-value".to_string()];
        let result = evaluate_diff(
            &make_diff("a.py", &s(&["k = cf-plain-token-value"]), &[]),
            "ai-fix",
            Some(&exact),
        );
        assert!(!result.passed);
        // Secret only in a deleted line is fine (removing it).
        let result = evaluate_diff(
            &make_diff("a.py", &s(&["k = None"]), &s(&[&format!("k=\"{secret}\"")])),
            "ai-fix",
            None,
        );
        assert!(result.passed, "{:?}", result.violations);
    }

    #[test]
    fn anti_cheating_patterns_test() {
        let cases: &[(&str, &str)] = &[
            ("src/lib.rs", "#[allow(warnings)]"),
            ("src/lib.rs", "#![allow(dead_code, warnings)]"),
            ("src/lib.rs", "#[ignore]"),
            (".github/workflows/ci.yml", "    continue-on-error: true"),
            ("src/a.ts", "// @ts-ignore"),
            ("src/a.ts", "/* eslint-disable */"),
            ("src/a.py", "requests.get(url, verify=False)"),
            ("src/a.js", "rejectUnauthorized: false"),
            ("src/a.go", "InsecureSkipVerify: true"),
            ("src/a.rs", "danger_accept_invalid_certs(true)"),
            ("src/a.py", "verify_signature = false"),
            (".github/workflows/ci.yml", "permissions: write-all"),
        ];
        for (path, line) in cases {
            let result = evaluate_diff(&make_diff(path, &s(&[line]), &[]), "ai-fix", None);
            assert!(!result.passed, "{line}");
        }
    }

    #[test]
    fn deleted_test_file_rejected() {
        let diff = "diff --git a/tests/test_a.py b/tests/test_a.py\n\
                    deleted file mode 100644\n\
                    --- a/tests/test_a.py\n\
                    +++ /dev/null\n\
                    @@ -1,2 +0,0 @@\n\
                    -def test_a():\n\
                    -    assert True\n";
        assert!(!evaluate_diff(diff, "ai-fix", None).passed);
    }

    #[test]
    fn deleted_test_lines_rejected_but_refactor_ok() {
        let bad = make_diff(
            "tests/test_a.py",
            &s(&["pass"]),
            &s(&["def test_a():", "    assert compute() == 1"]),
        );
        assert!(!evaluate_diff(&bad, "ai-fix", None).passed);
        let ok = make_diff(
            "tests/test_a.py",
            &s(&["def test_a():", "    assert compute() == 2"]),
            &s(&["def test_a():", "    assert compute() == 1"]),
        );
        let result = evaluate_diff(&ok, "ai-fix", None);
        assert!(result.passed, "{:?}", result.violations);
    }

    #[test]
    fn weakened_assertion_rejected() {
        let result = evaluate_diff(
            &make_diff(
                "tests/test_a.py",
                &s(&["    assert True"]),
                &s(&["    assert compute() == 1"]),
            ),
            "ai-fix",
            None,
        );
        assert!(!result.passed);
    }

    #[test]
    fn updater_safety() {
        let conf = "apps/x/src-tauri/tauri.conf.json";
        let removed = make_diff(
            conf,
            &s(&["\"active\": true"]),
            &s(&["\"pubkey\": \"abc123\""]),
        );
        let result = evaluate_diff(&removed, "ai-fix", None);
        assert!(!result.passed);
        assert!(result
            .violations
            .iter()
            .any(|v| v.contains("updater-safety")));
        let rotated = make_diff(
            conf,
            &s(&["\"pubkey\": \"newkey456\""]),
            &s(&["\"pubkey\": \"abc123\""]),
        );
        assert!(evaluate_diff(&rotated, "ai-fix", None).passed);
        let placeholder = make_diff(
            conf,
            &s(&["\"pubkey\": \"placeholder\""]),
            &s(&["\"pubkey\": \"abc\""]),
        );
        assert!(!evaluate_diff(&placeholder, "ai-fix", None).passed);
        let http = make_diff(
            "updater.json",
            &s(&["\"endpoints\": [\"http://example.com/latest.json\"]"]),
            &[],
        );
        assert!(!evaluate_diff(&http, "ai-fix", None).passed);
        let https = make_diff(
            "updater.json",
            &s(&["\"endpoints\": [\"https://example.com/latest.json\"]"]),
            &[],
        );
        assert!(evaluate_diff(&https, "ai-fix", None).passed);
    }

    #[test]
    fn binary_rejected_and_parse() {
        let diff = "diff --git a/x.bin b/x.bin\nBinary files a/x.bin and b/x.bin differ\n";
        assert!(!evaluate_diff(diff, "ai-fix", None).passed);
        let files = parse_diff(&make_diff("a.py", &s(&["x"]), &s(&["y"])));
        assert_eq!(files[0].added, ["x"]);
        assert_eq!(files[0].deleted, ["y"]);
    }
}
