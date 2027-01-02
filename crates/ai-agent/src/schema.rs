//! Strict JSON schema validation for model patch / review responses.
//!
//! "Strict" means: the model output must be exactly one JSON object (a
//! single ```json fenced block is tolerated), with exactly the documented
//! keys, exact types (bool is not an int), bounded lengths, safe
//! repo-relative paths, and no secret material anywhere in a patch.
//! Anything else is a validation failure and triggers provider failover
//! in the router. Rust port of the retired `scripts/ai_agent/schema.py`.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::redactor::find_secret_kinds;

/// Model output did not match the required schema.
#[derive(Debug, Clone)]
pub struct SchemaError(pub String);

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SchemaError {}

pub const PATCH_SCHEMA_DESCRIPTION: &str = "Respond with ONLY a JSON object: {\"summary\": str, \"patch\": str (unified diff), \"files\": [str], \"risk\": \"low\"|\"medium\"|\"high\", \"tests\": [str]}. No extra keys, no prose outside the JSON.";
pub const REVIEW_SCHEMA_DESCRIPTION: &str = "Respond with ONLY a JSON object: {\"verdict\": \"approve\"|\"request_changes\"|\"reject\", \"summary\": str, \"findings\": [{\"severity\": \"info\"|\"low\"|\"medium\"|\"high\"|\"critical\", \"file\": str, \"line\": int|null, \"message\": str}], \"confidence\": number 0..1}. No extra keys, no prose outside the JSON.";

const MAX_SUMMARY: usize = 2000;
const MAX_PATCH: usize = 200_000;
const MAX_FILES: usize = 50;
const MAX_TESTS: usize = 50;
const MAX_FINDINGS: usize = 100;
const MAX_MESSAGE: usize = 2000;

fn fence_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)\A```(?:json)?\s*\n(.*?)\n?```\s*\z")
            .expect("static fence pattern must compile")
    })
}

/// Parse *content* as exactly one JSON object or raise SchemaError.
pub fn extract_json_object(content: &str) -> Result<Map<String, Value>, SchemaError> {
    if content.trim().is_empty() {
        return Err(SchemaError("empty model output".into()));
    }
    let mut text = content.trim().to_string();
    if let Some(caps) = fence_re().captures(&text.clone()) {
        text = caps[1].trim().to_string();
    }
    let data: Value = serde_json::from_str(&text)
        .map_err(|e| SchemaError(format!("model output is not valid JSON: {e}")))?;
    match data {
        Value::Object(map) => Ok(map),
        _ => Err(SchemaError("model output JSON is not an object".into())),
    }
}

fn py_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|i| format!("'{i}'")).collect();
    format!("[{}]", inner.join(", "))
}

fn exact_keys(data: &Map<String, Value>, required: &[&str], what: &str) -> Result<(), SchemaError> {
    let keys: HashSet<&str> = data.keys().map(String::as_str).collect();
    let required_set: HashSet<&str> = required.iter().copied().collect();
    if keys != required_set {
        let mut missing: Vec<String> = required_set
            .difference(&keys)
            .map(|s| s.to_string())
            .collect();
        let mut extra: Vec<String> = keys
            .difference(&required_set)
            .map(|s| s.to_string())
            .collect();
        missing.sort();
        extra.sort();
        return Err(SchemaError(format!(
            "{what} keys mismatch (missing={}, extra={})",
            py_list(&missing),
            py_list(&extra)
        )));
    }
    Ok(())
}

fn str_field(
    value: &Value,
    name: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<String, SchemaError> {
    let s = value
        .as_str()
        .ok_or_else(|| SchemaError(format!("{name} must be a string")))?;
    if !allow_empty && s.trim().is_empty() {
        return Err(SchemaError(format!("{name} must not be empty")));
    }
    if s.chars().count() > max_len {
        return Err(SchemaError(format!("{name} exceeds {max_len} characters")));
    }
    Ok(s.to_string())
}

fn str_list(
    value: &Value,
    name: &str,
    max_items: usize,
    max_len: usize,
) -> Result<Vec<String>, SchemaError> {
    let items = value
        .as_array()
        .ok_or_else(|| SchemaError(format!("{name} must be a list")))?;
    if items.len() > max_items {
        return Err(SchemaError(format!("{name} exceeds {max_items} items")));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, item)| str_field(item, &format!("{name}[{i}]"), max_len, false))
        .collect()
}

fn safe_path(path: &str, name: &str) -> Result<String, SchemaError> {
    let drive = {
        let bytes = path.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
    };
    if path.starts_with('/') || path.starts_with('\\') || drive {
        return Err(SchemaError(format!(
            "{name} must be a repo-relative path: '{path}'"
        )));
    }
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    if parts.iter().any(|p| matches!(*p, ".." | "" | ".")) {
        return Err(SchemaError(format!(
            "{name} contains an unsafe path component: '{path}'"
        )));
    }
    if parts.first() == Some(&".git") {
        return Err(SchemaError(format!(
            "{name} must not point inside .git: '{path}'"
        )));
    }
    Ok(path.to_string())
}

/// Validate a patch response; returns the normalised dict.
pub fn validate_patch_response(
    content: &str,
    exact_secret_values: Option<&[String]>,
) -> Result<Value, SchemaError> {
    let data = extract_json_object(content)?;
    exact_keys(
        &data,
        &["summary", "patch", "files", "risk", "tests"],
        "patch",
    )?;
    let summary = str_field(&data["summary"], "summary", MAX_SUMMARY, false)?;
    let patch = str_field(&data["patch"], "patch", MAX_PATCH, false)?;
    let files: Result<Vec<String>, SchemaError> =
        str_list(&data["files"], "files", MAX_FILES, 500)?
            .iter()
            .map(|p| safe_path(p, "files[]"))
            .collect();
    let files = files?;
    if files.is_empty() {
        return Err(SchemaError("files must not be empty".into()));
    }
    if files.iter().collect::<HashSet<_>>().len() != files.len() {
        return Err(SchemaError("files contains duplicates".into()));
    }
    let risk = data["risk"].as_str().unwrap_or("");
    if !matches!(risk, "low" | "medium" | "high") {
        return Err(SchemaError("risk must be low|medium|high".into()));
    }
    let tests = str_list(&data["tests"], "tests", MAX_TESTS, 500)?;
    if !(patch.contains("diff --git ") || (patch.starts_with("--- ") && patch.contains("\n+++ "))) {
        return Err(SchemaError("patch is not a unified diff".into()));
    }
    let kinds = find_secret_kinds(&patch, exact_secret_values);
    if !kinds.is_empty() {
        return Err(SchemaError(format!(
            "patch contains secret material ({})",
            kinds.join(", ")
        )));
    }
    let kinds = find_secret_kinds(&summary, exact_secret_values);
    if !kinds.is_empty() {
        return Err(SchemaError(format!(
            "summary contains secret material ({})",
            kinds.join(", ")
        )));
    }
    Ok(json!({
        "summary": summary,
        "patch": patch,
        "files": files,
        "risk": risk,
        "tests": tests,
    }))
}

/// Validate a review response; returns the normalised dict.
pub fn validate_review_response(content: &str) -> Result<Value, SchemaError> {
    let data = extract_json_object(content)?;
    exact_keys(
        &data,
        &["verdict", "summary", "findings", "confidence"],
        "review",
    )?;
    let verdict = data["verdict"].as_str().unwrap_or("");
    if !matches!(verdict, "approve" | "request_changes" | "reject") {
        return Err(SchemaError(
            "verdict must be approve|request_changes|reject".into(),
        ));
    }
    let summary = str_field(&data["summary"], "summary", MAX_SUMMARY, false)?;
    let raw_findings = data["findings"]
        .as_array()
        .ok_or_else(|| SchemaError("findings must be a list".into()))?;
    if raw_findings.len() > MAX_FINDINGS {
        return Err(SchemaError(format!(
            "findings exceeds {MAX_FINDINGS} items"
        )));
    }
    let mut findings = Vec::new();
    for (i, item) in raw_findings.iter().enumerate() {
        let item = item
            .as_object()
            .ok_or_else(|| SchemaError(format!("findings[{i}] must be an object")))?;
        exact_keys(
            item,
            &["severity", "file", "line", "message"],
            &format!("findings[{i}]"),
        )?;
        let severity = item["severity"].as_str().unwrap_or("");
        if !matches!(severity, "info" | "low" | "medium" | "high" | "critical") {
            return Err(SchemaError(format!("findings[{i}].severity is invalid")));
        }
        let file = safe_path(
            &str_field(&item["file"], &format!("findings[{i}].file"), 500, false)?,
            &format!("findings[{i}].file"),
        )?;
        let line = &item["line"];
        let line_value = if line.is_null() {
            Value::Null
        } else if let Some(n) = line.as_i64() {
            // as_i64 is None for floats and bools: bool is not an int.
            if n < 1 {
                return Err(SchemaError(format!(
                    "findings[{i}].line must be a positive int or null"
                )));
            }
            json!(n)
        } else if let Some(n) = line.as_u64() {
            if n < 1 {
                return Err(SchemaError(format!(
                    "findings[{i}].line must be a positive int or null"
                )));
            }
            json!(n)
        } else {
            return Err(SchemaError(format!(
                "findings[{i}].line must be a positive int or null"
            )));
        };
        let message = str_field(
            &item["message"],
            &format!("findings[{i}].message"),
            MAX_MESSAGE,
            false,
        )?;
        findings.push(json!({
            "severity": severity,
            "file": file,
            "line": line_value,
            "message": message,
        }));
    }
    let confidence = data["confidence"].as_f64().filter(|c| {
        // as_f64 is None for bools/strings; ints and floats both accepted.
        (0.0..=1.0).contains(c)
    });
    let confidence = match confidence {
        Some(c) => c,
        None => return Err(SchemaError("confidence must be a number in [0, 1]".into())),
    };
    if verdict == "approve"
        && findings
            .iter()
            .any(|f| matches!(f["severity"].as_str(), Some("high") | Some("critical")))
    {
        return Err(SchemaError(
            "approve verdict contradicts high/critical findings".into(),
        ));
    }
    Ok(json!({
        "verdict": verdict,
        "summary": summary,
        "findings": findings,
        "confidence": confidence,
    }))
}

/// Validate *content* for kind patch|review|text.
pub fn validate_response(
    kind: &str,
    content: &str,
    exact_secret_values: Option<&[String]>,
) -> Result<Value, SchemaError> {
    match kind {
        "patch" => validate_patch_response(content, exact_secret_values),
        "review" => validate_review_response(content),
        "text" => {
            if content.trim().is_empty() {
                return Err(SchemaError("empty model output".into()));
            }
            Ok(Value::String(content.to_string()))
        }
        other => Err(SchemaError(format!("unknown response kind: '{other}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch_obj() -> Value {
        json!({
            "summary": "fix",
            "patch": "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n",
            "files": ["a.py"],
            "risk": "low",
            "tests": [],
        })
    }

    #[test]
    fn valid_patch_and_fence() {
        let patch = patch_obj();
        assert_eq!(
            validate_patch_response(&patch.to_string(), None).expect("valid")["risk"],
            "low"
        );
        let fenced = format!("```json\n{patch}\n```");
        assert_eq!(
            validate_patch_response(&fenced, None).expect("fenced")["summary"],
            "fix"
        );
    }

    #[test]
    fn patch_rejections() {
        let mut bad = patch_obj();
        bad["extra"] = json!(1);
        assert!(validate_patch_response(&bad.to_string(), None).is_err());
        assert!(validate_patch_response("not json at all", None).is_err());
        let mut bad = patch_obj();
        bad["risk"] = json!("yolo");
        assert!(validate_patch_response(&bad.to_string(), None).is_err());
        let mut bad = patch_obj();
        bad["files"] = json!(["../escape.py"]);
        assert!(validate_patch_response(&bad.to_string(), None).is_err());
        let mut bad = patch_obj();
        bad["files"] = json!(["/etc/passwd"]);
        assert!(validate_patch_response(&bad.to_string(), None).is_err());
        let mut bad = patch_obj();
        bad["patch"] = json!("hello");
        assert!(validate_patch_response(&bad.to_string(), None).is_err());
        let mut secret_patch = patch_obj();
        let secret = format!("ghp_{}", "r".repeat(30));
        secret_patch["patch"] = json!(format!(
            "{}+{secret}\n",
            patch_obj()["patch"].as_str().expect("patch str")
        ));
        assert!(validate_patch_response(&secret_patch.to_string(), None).is_err());
    }

    #[test]
    fn valid_review() {
        let review = json!({
            "verdict": "request_changes",
            "summary": "needs work",
            "findings": [
                {"severity": "high", "file": "a.py", "line": 3, "message": "bug"}
            ],
            "confidence": 0.9,
        });
        let parsed = validate_review_response(&review.to_string()).expect("valid");
        assert_eq!(parsed["findings"][0]["line"], 3);
    }

    #[test]
    fn review_rejections() {
        let base = json!({
            "verdict": "approve",
            "summary": "ok",
            "findings": [],
            "confidence": 1,
        });
        assert_eq!(
            validate_review_response(&base.to_string()).expect("valid")["confidence"],
            1.0
        );
        // bool is not a number
        let mut bad = base.clone();
        bad["confidence"] = json!(true);
        assert!(validate_review_response(&bad.to_string()).is_err());
        let mut bad = base.clone();
        bad["confidence"] = json!(1.5);
        assert!(validate_review_response(&bad.to_string()).is_err());
        let mut contradictory = base.clone();
        contradictory["findings"] = json!([
            {"severity": "critical", "file": "a.py", "line": null, "message": "bad"}
        ]);
        assert!(validate_review_response(&contradictory.to_string()).is_err());
        let mut bad_line = base;
        bad_line["verdict"] = json!("reject");
        bad_line["findings"] = json!([
            {"severity": "low", "file": "a.py", "line": 0, "message": "x"}
        ]);
        assert!(validate_review_response(&bad_line.to_string()).is_err());
    }
}
