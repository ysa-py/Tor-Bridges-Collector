//! Publisher output auditor.
//!
//! Re-reads what `publish_verified` wrote to `bridge/` and proves the published
//! snapshot is internally consistent, fresh, valid and free of quarantined
//! bridges. It is deliberately independent of the code that produced the files
//! (it parses the files, not engine memory), so serialization mismatches
//! between `verified_bridges.json`, `verified_all.txt` and the per-transport
//! `verified_<transport>.txt` files are caught before anything is committed.
//!
//! Checks (all are *errors* unless noted):
//! * `verified_bridges.json` exists, has schema `verified_bridges/v1`, and its
//!   `total` / `counts` match the bridge array;
//! * every per-transport TXT file equals the JSON set for that transport
//!   (no missing, extra, duplicate or wrong-transport lines) and
//!   `verified_all.txt` equals the union;
//! * every line passes [`crate::bridge_validation::validate_bridge_line`]
//!   and no two lines share a canonical identity;
//! * every entry is `ACTIVE`, was live-verified within `max_age`, is not dated
//!   in the future, and its most recent probe is a fully verified `live_tor`
//!   proof;
//! * when a quarantine state file is supplied: no published line is
//!   `SUSPECT` / `QUARANTINE` / `PROBATION` / `COOLDOWN_BANNED` there.
//! * (warning) the snapshot itself is older than `max_age`; a published line is
//!   unknown to the state file; confidence lower bound is below 0.5.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::bridge_validation::validate_bridge_line;
use crate::live_verification::PUBLISHED_TRANSPORTS;

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

/// One audit finding.
#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub code: String,
    pub detail: String,
}

/// Result of an audit run.
#[derive(Debug, Clone, Serialize)]
pub struct OutputAuditReport {
    pub ok: bool,
    pub errors: usize,
    pub warnings: usize,
    pub published_total: usize,
    pub per_transport: BTreeMap<String, usize>,
    pub findings: Vec<AuditFinding>,
}

struct Collector {
    findings: Vec<AuditFinding>,
}

impl Collector {
    fn error(&mut self, code: &str, detail: impl Into<String>) {
        self.findings.push(AuditFinding {
            severity: Severity::Error,
            code: code.to_string(),
            detail: detail.into(),
        });
    }
    fn warn(&mut self, code: &str, detail: impl Into<String>) {
        self.findings.push(AuditFinding {
            severity: Severity::Warning,
            code: code.to_string(),
            detail: detail.into(),
        });
    }
}

fn read_lines(path: &Path) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn strip_bridge_prefix(s: &str) -> &str {
    s.trim().strip_prefix("Bridge ").unwrap_or(s.trim())
}

fn parse_ts(v: Option<&Value>) -> Option<DateTime<Utc>> {
    v.and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// Audits `bridge_dir` (and optionally the strict quarantine state file).
pub fn audit_published_outputs(
    bridge_dir: &Path,
    quarantine_state: Option<&Path>,
    now: DateTime<Utc>,
    max_age: TimeDelta,
) -> OutputAuditReport {
    let mut c = Collector {
        findings: Vec::new(),
    };
    let mut per_transport: BTreeMap<String, usize> = BTreeMap::new();
    let mut published_total = 0usize;

    let json_path = bridge_dir.join("verified_bridges.json");
    let doc: Option<Value> = match fs::read_to_string(&json_path) {
        Ok(t) => match serde_json::from_str(&t) {
            Ok(v) => Some(v),
            Err(e) => {
                c.error("json_unparseable", format!("{}: {e}", json_path.display()));
                None
            }
        },
        Err(e) => {
            c.error("json_missing", format!("{}: {e}", json_path.display()));
            None
        }
    };

    // Index of the quarantine state, keyed by normalized raw line.
    let mut line_states: HashMap<String, String> = HashMap::new();
    if let Some(sp) = quarantine_state {
        match fs::read_to_string(sp)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        {
            Some(v) => {
                if let Some(map) = v.get("bridges").and_then(Value::as_object) {
                    for rec in map.values() {
                        if let (Some(raw), Some(st)) = (
                            rec.get("raw_line").and_then(Value::as_str),
                            rec.get("state").and_then(Value::as_str),
                        ) {
                            let key = strip_bridge_prefix(raw).to_string();
                            // ACTIVE wins if the same line appears twice.
                            let entry = line_states.entry(key).or_insert_with(|| st.to_string());
                            if st == "ACTIVE" {
                                *entry = "ACTIVE".to_string();
                            }
                        }
                    }
                }
            }
            None => c.error("quarantine_state_unreadable", format!("{}", sp.display())),
        }
    }

    let mut json_by_transport: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(doc) = &doc {
        if doc.get("schema").and_then(Value::as_str) != Some("verified_bridges/v1") {
            c.error("bad_schema", "schema is not verified_bridges/v1");
        }
        if let Some(g) = parse_ts(doc.get("generated_at")) {
            if now.signed_duration_since(g) > max_age {
                c.warn(
                    "snapshot_older_than_max_age",
                    format!("generated_at={g} is older than {}s", max_age.num_seconds()),
                );
            }
        } else {
            c.error("bad_generated_at", "generated_at missing or not RFC 3339");
        }
        let empty = Vec::new();
        let bridges = doc
            .get("bridges")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        published_total = bridges.len();
        if doc.get("total").and_then(Value::as_u64) != Some(bridges.len() as u64) {
            c.error(
                "total_mismatch",
                format!(
                    "total={:?} but {} bridges listed",
                    doc.get("total"),
                    bridges.len()
                ),
            );
        }
        let mut seen_identity: BTreeSet<String> = BTreeSet::new();
        for b in bridges {
            let line = b.get("line").and_then(Value::as_str).unwrap_or("");
            let transport = b.get("transport").and_then(Value::as_str).unwrap_or("");
            match validate_bridge_line(line) {
                Ok(p) => {
                    if p.transport != transport {
                        c.error(
                            "transport_mismatch",
                            format!(
                                "json says {transport}, line parses as {}: {line}",
                                p.transport
                            ),
                        );
                    }
                    if !seen_identity.insert(p.canonical_key()) {
                        c.error("duplicate_identity", line.to_string());
                    }
                }
                Err(reason) => c.error("invalid_line", format!("{reason}: {line}")),
            }
            json_by_transport
                .entry(transport.to_string())
                .or_default()
                .insert(line.to_string());
            *per_transport.entry(transport.to_string()).or_default() += 1;

            if b.get("state").and_then(Value::as_str) != Some("ACTIVE") {
                c.error("published_not_active", line.to_string());
            }
            match parse_ts(b.get("last_verified_at")) {
                None => c.error("never_verified", line.to_string()),
                Some(t) => {
                    if now.signed_duration_since(t) > max_age {
                        c.error("stale_verification", format!("{t}: {line}"));
                    }
                    if t.signed_duration_since(now) > TimeDelta::minutes(5) {
                        c.error("verification_in_future", format!("{t}: {line}"));
                    }
                }
            }
            if b.get("live_verified_probes").and_then(Value::as_u64) == Some(0)
                || b.get("live_verified_probes").is_none()
            {
                c.error("no_live_probe_count", line.to_string());
            }
            let last = b
                .get("recent_probes")
                .and_then(Value::as_array)
                .and_then(|a| a.last());
            let last_ok = last.is_some_and(|p| {
                p.get("fully_verified").and_then(Value::as_bool) == Some(true)
                    && p.get("evidence").and_then(Value::as_str) == Some("live_tor")
            });
            if !last_ok {
                c.error("last_probe_not_live_verified", line.to_string());
            }
            if b.get("confidence_lower_bound")
                .and_then(Value::as_f64)
                .is_some_and(|x| x < 0.5)
            {
                c.warn("low_confidence", line.to_string());
            }
            if !line_states.is_empty() {
                match line_states.get(strip_bridge_prefix(line)) {
                    Some(st) if st != "ACTIVE" => {
                        c.error("published_but_quarantined", format!("{st}: {line}"))
                    }
                    Some(_) => {}
                    None => c.warn("published_unknown_to_state", line.to_string()),
                }
            }
        }
        // counts block
        if let Some(counts) = doc.get("counts").and_then(Value::as_object) {
            for (t, n) in counts {
                let actual = per_transport.get(t).copied().unwrap_or(0) as u64;
                if n.as_u64() != Some(actual) {
                    c.error(
                        "counts_mismatch",
                        format!("counts[{t}]={n} but {actual} bridges listed"),
                    );
                }
            }
            for t in per_transport.keys() {
                if !counts.contains_key(t) {
                    c.error("counts_missing_transport", t.clone());
                }
            }
        } else {
            c.error("counts_missing", "counts object missing");
        }
    }

    // TXT files vs JSON.
    let mut union_txt: BTreeSet<String> = BTreeSet::new();
    for t in PUBLISHED_TRANSPORTS {
        let path = bridge_dir.join(format!("verified_{t}.txt"));
        let lines = match read_lines(&path) {
            Ok(l) => l,
            Err(e) => {
                c.error("txt_missing", e);
                continue;
            }
        };
        let set: BTreeSet<String> = lines.iter().cloned().collect();
        if set.len() != lines.len() {
            c.error("duplicate_line_in_txt", format!("verified_{t}.txt"));
        }
        for l in &set {
            match validate_bridge_line(l) {
                Ok(p) if p.transport == t => {}
                Ok(p) => c.error(
                    "wrong_transport_in_file",
                    format!("verified_{t}.txt contains {} line: {l}", p.transport),
                ),
                Err(r) => c.error("invalid_line", format!("{r}: {l}")),
            }
        }
        if doc.is_some() {
            let expected = json_by_transport.get(t).cloned().unwrap_or_default();
            for missing in expected.difference(&set) {
                c.error(
                    "missing_in_txt",
                    format!("verified_{t}.txt lacks {missing}"),
                );
            }
            for extra in set.difference(&expected) {
                c.error(
                    "extra_in_txt",
                    format!("verified_{t}.txt has unlisted {extra}"),
                );
            }
        }
        union_txt.extend(set);
    }
    match read_lines(&bridge_dir.join("verified_all.txt")) {
        Ok(lines) => {
            let set: BTreeSet<String> = lines.iter().cloned().collect();
            if set.len() != lines.len() {
                c.error("duplicate_line_in_txt", "verified_all.txt");
            }
            if set != union_txt {
                c.error(
                    "all_txt_mismatch",
                    format!(
                        "verified_all.txt has {} lines, per-transport union has {}",
                        set.len(),
                        union_txt.len()
                    ),
                );
            }
        }
        Err(e) => c.error("txt_missing", e),
    }

    let errors = c
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = c.findings.len() - errors;
    OutputAuditReport {
        ok: errors == 0,
        errors,
        warnings,
        published_total,
        per_transport,
        findings: c.findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    const FP1: &str = "A4B2F2A51F73D408530FA6C8AF63A7FAFFDAA0FC";
    const FP2: &str = "D08C694485A0031692FAFE8C3205FBBBDBCD9402";

    fn scratch() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "oa-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn bridge(line: &str, now: DateTime<Utc>) -> Value {
        json!({
            "line": line, "transport": "vanilla", "state": "ACTIVE",
            "confidence_lower_bound": 0.8,
            "last_verified_at": (now - TimeDelta::hours(1)).to_rfc3339(),
            "live_verified_probes": 3,
            "recent_probes": [{"fully_verified": true, "evidence": "live_tor"}],
        })
    }

    fn write_good(dir: &Path, now: DateTime<Utc>) {
        let l1 = format!("1.2.3.4:9001 {FP1}");
        let l2 = format!("5.6.7.8:443 {FP2}");
        let doc = json!({
            "schema": "verified_bridges/v1",
            "generated_at": now.to_rfc3339(),
            "counts": {"obfs4":0,"webtunnel":0,"snowflake":0,"meek_lite":0,"vanilla":2},
            "total": 2,
            "bridges": [bridge(&l1, now), bridge(&l2, now)],
        });
        fs::write(dir.join("verified_bridges.json"), doc.to_string()).unwrap();
        for t in PUBLISHED_TRANSPORTS {
            let body = if t == "vanilla" {
                format!("{l1}\n{l2}\n")
            } else {
                String::new()
            };
            fs::write(dir.join(format!("verified_{t}.txt")), body).unwrap();
        }
        fs::write(dir.join("verified_all.txt"), format!("{l1}\n{l2}\n")).unwrap();
    }

    fn codes(r: &OutputAuditReport) -> Vec<String> {
        r.findings.iter().map(|f| f.code.clone()).collect()
    }

    #[test]
    fn consistent_snapshot_passes() {
        let d = scratch();
        let now = Utc::now();
        write_good(&d, now);
        let r = audit_published_outputs(&d, None, now, TimeDelta::hours(12));
        assert!(r.ok, "{:?}", r.findings);
        assert_eq!(r.published_total, 2);
        assert_eq!(r.per_transport.get("vanilla"), Some(&2));
    }

    #[test]
    fn detects_per_transport_file_that_is_a_copy_of_all() {
        let d = scratch();
        let now = Utc::now();
        write_good(&d, now);
        // The historical serialization bug: verified_obfs4.txt == verified_all.txt.
        fs::copy(d.join("verified_all.txt"), d.join("verified_obfs4.txt")).unwrap();
        let r = audit_published_outputs(&d, None, now, TimeDelta::hours(12));
        assert!(!r.ok);
        let c = codes(&r);
        assert!(c.contains(&"wrong_transport_in_file".to_string()), "{c:?}");
        assert!(c.contains(&"extra_in_txt".to_string()), "{c:?}");
    }

    #[test]
    fn detects_stale_verification_and_count_drift() {
        let d = scratch();
        let now = Utc::now();
        write_good(&d, now);
        let later = now + TimeDelta::hours(30);
        let r = audit_published_outputs(&d, None, later, TimeDelta::hours(12));
        assert!(codes(&r).contains(&"stale_verification".to_string()));
        assert!(codes(&r).contains(&"snapshot_older_than_max_age".to_string()));

        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(d.join("verified_bridges.json")).unwrap())
                .unwrap();
        doc["total"] = json!(9);
        doc["counts"]["vanilla"] = json!(7);
        fs::write(d.join("verified_bridges.json"), doc.to_string()).unwrap();
        let r = audit_published_outputs(&d, None, now, TimeDelta::hours(12));
        let c = codes(&r);
        assert!(c.contains(&"total_mismatch".to_string()), "{c:?}");
        assert!(c.contains(&"counts_mismatch".to_string()), "{c:?}");
    }

    #[test]
    fn detects_quarantined_line_and_future_timestamp() {
        let d = scratch();
        let now = Utc::now();
        write_good(&d, now);
        let state = json!({"bridges": {
            "a": {"raw_line": format!("Bridge 1.2.3.4:9001 {FP1}"), "state": "QUARANTINE"},
            "b": {"raw_line": format!("5.6.7.8:443 {FP2}"), "state": "ACTIVE"},
        }});
        let sp = d.join("state.json");
        fs::write(&sp, state.to_string()).unwrap();
        let r = audit_published_outputs(&d, Some(&sp), now, TimeDelta::hours(12));
        assert!(codes(&r).contains(&"published_but_quarantined".to_string()));

        let r = audit_published_outputs(&d, None, now - TimeDelta::hours(5), TimeDelta::hours(12));
        assert!(codes(&r).contains(&"verification_in_future".to_string()));
    }

    #[test]
    fn detects_unverified_last_probe_invalid_and_duplicate_lines() {
        let d = scratch();
        let now = Utc::now();
        write_good(&d, now);
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(d.join("verified_bridges.json")).unwrap())
                .unwrap();
        doc["bridges"][0]["recent_probes"] =
            json!([{"fully_verified": false, "evidence": "live_tor"}]);
        doc["bridges"][1]["line"] = json!(format!("10.0.0.1:443 {FP2}"));
        fs::write(d.join("verified_bridges.json"), doc.to_string()).unwrap();
        let r = audit_published_outputs(&d, None, now, TimeDelta::hours(12));
        let c = codes(&r);
        assert!(
            c.contains(&"last_probe_not_live_verified".to_string()),
            "{c:?}"
        );
        assert!(c.contains(&"invalid_line".to_string()), "{c:?}");

        let d2 = scratch();
        write_good(&d2, now);
        let l1 = format!("1.2.3.4:9001 {FP1}");
        fs::write(d2.join("verified_vanilla.txt"), format!("{l1}\n{l1}\n")).unwrap();
        let r = audit_published_outputs(&d2, None, now, TimeDelta::hours(12));
        assert!(codes(&r).contains(&"duplicate_line_in_txt".to_string()));
    }

    #[test]
    fn missing_files_are_errors_not_panics() {
        let d = scratch();
        let r = audit_published_outputs(&d, None, Utc::now(), TimeDelta::hours(12));
        assert!(!r.ok);
        assert!(codes(&r).contains(&"json_missing".to_string()));
        assert!(codes(&r).contains(&"txt_missing".to_string()));
    }
}
