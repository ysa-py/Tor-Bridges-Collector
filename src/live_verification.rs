//! Live verification pipeline: candidate selection, bounded-concurrency real
//! probing, bracketed canary protection, state application and publishing.
//!
//! Design rules enforced here:
//! * Only genuinely observed evidence moves state (see `EvidenceKind`).
//! * Release from quarantine requires a fresh live end-to-end proof taken *in
//!   this run*; elapsed time only makes a bridge *eligible to be probed*.
//! * Demotions are applied only if the known-good control (direct Tor) passed
//!   both **before and after** the batch, so a runner that dies mid-run cannot
//!   mass-quarantine healthy bridges.
//! * A transport whose every probe fails in a large batch is treated as a
//!   locally broken client (blackout guard) rather than as 100 % dead bridges.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::time::Instant;

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::task::JoinSet;

use crate::bridge_validation::{heal_known_damaged_fingerprint, validate_bridge_line};
use crate::real_tor_probe::BridgeCandidate;
use crate::strict_ml_quarantine_engine::{
    select_diverse_healthy_bridges, AdaptiveConcurrencyGovernor, BridgeLifecycleState,
    CanaryHealthReport, EvidenceKind, MultiStageProbeProof, StrictQuarantineEngine,
};

/// Transports published as separate TXT files.
pub const PUBLISHED_TRANSPORTS: [&str; 5] =
    ["obfs4", "webtunnel", "snowflake", "meek_lite", "vanilla"];

/// Minimum LiveTor probes of one transport before the blackout guard may fire.
pub const BLACKOUT_GUARD_MIN_PROBES: usize = 10;

/// Parses `(transport, host, port, fingerprint)` from a stored bridge line.
pub fn parse_bridge_endpoint(
    raw_line: &str,
    default_transport: &str,
) -> (String, String, u16, Option<String>) {
    let cleaned = raw_line.trim();
    let cleaned = cleaned.strip_prefix("Bridge ").unwrap_or(cleaned);
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("");
    let is_endpoint = first.contains(':') || first.contains('.');
    let (transport, ep_idx) = if is_endpoint || first.is_empty() {
        ("vanilla".to_string(), 0usize)
    } else {
        (first.to_ascii_lowercase(), 1usize)
    };
    let transport = if transport == "vanilla" && !default_transport.is_empty() && !is_endpoint {
        default_transport.to_ascii_lowercase()
    } else {
        transport
    };
    let ep = tokens.get(ep_idx).copied().unwrap_or("");
    let (host, port) = match ep.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            p.parse::<u16>().unwrap_or(0),
        ),
        None => (ep.to_string(), 0),
    };
    let fp = tokens.iter().find_map(|tok| {
        let t = tok.strip_prefix("fingerprint=").unwrap_or(tok);
        (t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit())).then(|| t.to_ascii_uppercase())
    });
    (transport, host, port, fp)
}

/// What happened while building the candidate universe.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UniverseReport {
    pub history_records: usize,
    pub accepted: usize,
    pub rejected_total: usize,
    /// Rejections by stable reason code (see `RejectReason::as_str`).
    pub rejected_by_reason: BTreeMap<String, usize>,
    /// Records collapsed because they share a canonical identity with an
    /// earlier record (same bridge, different spelling / CDN edge address).
    pub duplicates_collapsed: usize,
    /// Lines repaired from a *known* damaged official fingerprint.
    pub healed_known_damage: usize,
}

/// Loads the candidate universe from `bridge_history.json`.
pub fn load_universe(bridge_dir: &Path) -> Vec<BridgeCandidate> {
    load_universe_with_report(bridge_dir).0
}

/// Like [`load_universe`], but strictly validates every line and collapses
/// duplicates by canonical identity, reporting what was dropped and why.
/// Invalid lines (reserved addresses, malformed `cert=`, missing `url=`, ...)
/// never consume a real Tor probe and can never be published.
pub fn load_universe_with_report(bridge_dir: &Path) -> (Vec<BridgeCandidate>, UniverseReport) {
    let mut report = UniverseReport::default();
    let path = bridge_dir.join("bridge_history.json");
    let Some(val) = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    else {
        return (Vec::new(), report);
    };
    let Some(map) = val.as_object() else {
        return (Vec::new(), report);
    };
    report.history_records = map.len();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // `map` iterates in key order (BTreeMap or sorted serde_json map), so the
    // surviving representative of a duplicate group is deterministic.
    for (key, rec) in map {
        let Some(obj) = rec.as_object() else {
            continue;
        };
        let raw = obj
            .get("raw")
            .and_then(Value::as_str)
            .unwrap_or(key.as_str())
            .trim();
        let (healed_raw, was_healed) = heal_known_damaged_fingerprint(raw);
        if was_healed {
            report.healed_known_damage += 1;
        }
        let raw = healed_raw.as_str();
        let parsed = match validate_bridge_line(raw) {
            Ok(p) => p,
            Err(reason) => {
                report.rejected_total += 1;
                *report
                    .rejected_by_reason
                    .entry(reason.as_str().to_string())
                    .or_default() += 1;
                continue;
            }
        };
        if !seen.insert(parsed.canonical_key()) {
            report.duplicates_collapsed += 1;
            continue;
        }
        out.push(BridgeCandidate {
            bridge_id: key.clone(),
            raw_line: raw.to_string(),
            default_transport: parsed.transport.clone(),
            host: parsed.host.clone(),
            port: parsed.port,
            fingerprint: parsed.fingerprint.clone(),
            asn: obj.get("asn").and_then(Value::as_str).map(str::to_string),
        });
    }
    report.accepted = out.len();
    (out, report)
}

/// Why a candidate was selected for a live probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeReason {
    ExitGate,
    Probation,
    Suspect,
    Unknown,
    StaleActive,
}

fn parse_ts(s: &Option<String>) -> Option<DateTime<Utc>> {
    s.as_deref()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// Chooses which bridges to probe this run. Quarantined bridges whose
/// cooldown has not elapsed are never probed (nothing could release them).
pub fn select_probe_candidates(
    engine: &StrictQuarantineEngine,
    universe: &[BridgeCandidate],
    supports: &dyn Fn(&str) -> bool,
    now: DateTime<Utc>,
    limit: usize,
) -> (Vec<(BridgeCandidate, ProbeReason)>, usize) {
    let mut gate = Vec::new();
    let mut probation = Vec::new();
    let mut suspect = Vec::new();
    let mut unknown = Vec::new();
    let mut active = Vec::new();
    let mut skipped_unsupported = 0usize;
    let mut clean_passes: BTreeMap<&str, u32> = BTreeMap::new();

    for c in universe {
        if !supports(&c.default_transport) {
            skipped_unsupported += 1;
            continue;
        }
        match engine.state.bridges.get(&c.bridge_id) {
            None => unknown.push((c, None::<DateTime<Utc>>)),
            Some(rec) => {
                let last = parse_ts(&rec.last_probe_at);
                match rec.state {
                    BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => {
                        if engine.is_eligible_for_exit_gate_probe(&c.bridge_id, now) {
                            gate.push((c, last));
                        }
                    }
                    BridgeLifecycleState::Probation => probation.push((c, last)),
                    BridgeLifecycleState::Suspect => {
                        clean_passes.insert(c.bridge_id.as_str(), rec.consecutive_clean_probes);
                        suspect.push((c, last));
                    }
                    BridgeLifecycleState::Active => {
                        active.push((c, parse_ts(&rec.last_verified_at).or(last)))
                    }
                }
            }
        }
    }
    for b in [&mut gate, &mut probation, &mut active] {
        b.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.0.bridge_id.cmp(&b.0.bridge_id))
        });
    }
    // Suspects one live pass away from ACTIVE are confirmed first; then oldest probe.
    suspect.sort_by(|a, b| {
        let ca = clean_passes
            .get(a.0.bridge_id.as_str())
            .copied()
            .unwrap_or(0);
        let cb = clean_passes
            .get(b.0.bridge_id.as_str())
            .copied()
            .unwrap_or(0);
        cb.cmp(&ca)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.0.bridge_id.cmp(&b.0.bridge_id))
    });
    unknown.sort_by(|a, b| a.0.bridge_id.cmp(&b.0.bridge_id));

    let mut buckets: Vec<(ProbeReason, Vec<&BridgeCandidate>, usize)> = vec![
        (
            ProbeReason::ExitGate,
            gate.iter().map(|x| x.0).collect(),
            limit * 20 / 100,
        ),
        (
            ProbeReason::Probation,
            probation.iter().map(|x| x.0).collect(),
            limit * 15 / 100,
        ),
        (
            ProbeReason::Suspect,
            suspect.iter().map(|x| x.0).collect(),
            limit * 35 / 100,
        ),
        (
            ProbeReason::Unknown,
            unknown.iter().map(|x| x.0).collect(),
            limit * 15 / 100,
        ),
        (
            ProbeReason::StaleActive,
            active.iter().map(|x| x.0).collect(),
            limit * 15 / 100,
        ),
    ];
    let mut picked: Vec<(BridgeCandidate, ProbeReason)> = Vec::new();
    let mut cursor = vec![0usize; buckets.len()];
    // Pass 1: guaranteed quotas.
    for (i, (reason, items, quota)) in buckets.iter_mut().enumerate() {
        let take = (*quota).min(items.len());
        for c in &items[..take] {
            picked.push(((*c).clone(), *reason));
        }
        cursor[i] = take;
    }
    // Pass 2: fill the remainder by value of information: probation and suspect
    // bridges (closest to ACTIVE) before unknown, exit-gate retries, stale ACTIVE.
    let fill_order = [1usize, 2, 3, 0, 4];
    for i in fill_order {
        let (reason, items, _) = &buckets[i];
        while picked.len() < limit && cursor[i] < items.len() {
            picked.push((items[cursor[i]].clone(), *reason));
            cursor[i] += 1;
        }
    }
    picked.truncate(limit);
    (picked, skipped_unsupported)
}

/// Stream-probes candidates with bounded, adaptive concurrency.
///
/// Proofs are only *collected* here; they are applied after the closing
/// canary so a mid-run runner failure cannot corrupt state.
pub async fn collect_live_proofs<F, Fut>(
    candidates: Vec<(BridgeCandidate, ProbeReason)>,
    prober: F,
    governor: &AdaptiveConcurrencyGovernor,
    deadline: Option<Instant>,
) -> (Vec<MultiStageProbeProof>, bool)
where
    F: Fn(BridgeCandidate) -> Fut,
    Fut: Future<Output = MultiStageProbeProof> + Send + 'static,
{
    let mut set: JoinSet<MultiStageProbeProof> = JoinSet::new();
    let mut iter = candidates.into_iter();
    let mut proofs = Vec::new();
    let mut window_total = 0usize;
    let mut window_unavailable = 0usize;
    let mut deadline_hit = false;
    let mut exhausted = false;

    loop {
        while !exhausted && !deadline_hit && set.len() < governor.current_concurrency_limit() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                deadline_hit = true;
                break;
            }
            match iter.next() {
                Some((c, _)) => {
                    set.spawn(prober(c));
                }
                None => exhausted = true,
            }
        }
        let Some(joined) = set.join_next().await else {
            break;
        };
        // A panicked probe task is infrastructure failure: ignore it.
        let Ok(proof) = joined else {
            window_total += 1;
            window_unavailable += 1;
            continue;
        };
        window_total += 1;
        if proof.evidence == EvidenceKind::Unavailable {
            window_unavailable += 1;
        }
        proofs.push(proof);
        if window_total >= 16 {
            governor.record_batch_pressure(window_total, window_unavailable);
            window_total = 0;
            window_unavailable = 0;
        }
    }
    (proofs, deadline_hit)
}

/// Transports where >= `BLACKOUT_GUARD_MIN_PROBES` live probes ALL failed.
/// That pattern points to a broken local client/PT binary far more often than
/// to every single bridge of a transport dying simultaneously.
pub fn transport_blackout_guard(proofs: &[MultiStageProbeProof]) -> BTreeSet<String> {
    let mut stats: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for p in proofs
        .iter()
        .filter(|p| p.evidence == EvidenceKind::LiveTor)
    {
        let e = stats.entry(p.transport.as_str()).or_default();
        e.0 += 1;
        if p.is_fully_verified() {
            e.1 += 1;
        }
    }
    stats
        .into_iter()
        .filter(|(_, (n, ok))| *n >= BLACKOUT_GUARD_MIN_PROBES && *ok == 0)
        .map(|(t, _)| t.to_string())
        .collect()
}

/// Outcome counters of applying a round.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoundApplyReport {
    pub proofs_total: usize,
    pub live_tor: usize,
    pub live_transport_only: usize,
    pub unavailable: usize,
    pub fully_verified: usize,
    pub failed_real: usize,
    pub blackout_transports: Vec<String>,
    pub demotions_frozen: bool,
    pub released_to_probation: usize,
    pub promoted_to_active: usize,
    pub demoted_or_quarantined: usize,
}

/// Applies collected proofs to the engine, honouring canary and blackout guards.
pub fn apply_live_proofs(
    engine: &mut StrictQuarantineEngine,
    proofs: &[MultiStageProbeProof],
    canary: &CanaryHealthReport,
    now: DateTime<Utc>,
) -> RoundApplyReport {
    let blackout = transport_blackout_guard(proofs);
    let mut rep = RoundApplyReport {
        proofs_total: proofs.len(),
        blackout_transports: blackout.iter().cloned().collect(),
        demotions_frozen: canary.quarantine_demotions_frozen,
        ..Default::default()
    };
    for p in proofs {
        match p.evidence {
            EvidenceKind::LiveTor => rep.live_tor += 1,
            EvidenceKind::LiveTransportOnly => rep.live_transport_only += 1,
            EvidenceKind::Unavailable => rep.unavailable += 1,
            EvidenceKind::Simulated => {}
        }
        let full = p.is_fully_verified() && p.evidence == EvidenceKind::LiveTor;
        if full {
            rep.fully_verified += 1;
        } else if p.evidence == EvidenceKind::LiveTor {
            rep.failed_real += 1;
        }
        // Blackout transports: failures are not attributed to bridges.
        if blackout.contains(&p.transport) && !full {
            continue;
        }
        let before = engine.state.bridges.get(&p.bridge_id).map(|r| r.state);
        engine.ingest_multistage_probe(p, canary, now);
        let after = engine.state.bridges.get(&p.bridge_id).map(|r| r.state);
        if before != after {
            match (before, after) {
                (
                    Some(BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned),
                    Some(BridgeLifecycleState::Probation),
                ) => rep.released_to_probation += 1,
                (_, Some(BridgeLifecycleState::Active)) => rep.promoted_to_active += 1,
                (
                    _,
                    Some(BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned),
                ) => rep.demoted_or_quarantined += 1,
                _ => {}
            }
        }
    }
    rep
}

/// Merges the start- and end-of-run canaries: demotions are frozen unless
/// both were healthy (a runner that dies mid-batch must not condemn bridges).
pub fn merge_canaries(start: &CanaryHealthReport, end: &CanaryHealthReport) -> CanaryHealthReport {
    let mut merged = start.clone();
    if !(start.runner_network_healthy && end.runner_network_healthy) {
        merged.runner_network_healthy = false;
        merged.quarantine_demotions_frozen = true;
        merged.reason = format!(
            "bracketed_canary_failed(start='{}', end='{}')",
            start.reason, end.reason
        );
    }
    merged.known_bad_targets_lied += end.known_bad_targets_lied;
    merged
}

fn strip_bridge_prefix(raw: &str) -> &str {
    raw.trim().strip_prefix("Bridge ").unwrap_or(raw.trim())
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

/// Writes `verified_<transport>.txt`, `verified_all.txt` and
/// `verified_bridges.json`. Only `ACTIVE` bridges with a *fresh* live
/// end-to-end verification are emitted, with ASN/subnet/fingerprint diversity.
pub fn publish_verified(
    engine: &StrictQuarantineEngine,
    bridge_dir: &Path,
    now: DateTime<Utc>,
    max_age: TimeDelta,
    per_transport_limit: usize,
) -> std::io::Result<Value> {
    let fresh = engine.active_admissible_fresh(now, max_age);
    let mut by_transport: BTreeMap<
        String,
        Vec<&crate::strict_ml_quarantine_engine::BridgeStateRecord>,
    > = BTreeMap::new();
    for t in PUBLISHED_TRANSPORTS {
        by_transport.insert(t.to_string(), Vec::new());
    }
    // Root-cause fix (AegisTor audit): the stored `r.transport` can disagree
    // with the raw line (verified_snowflake.txt / verified_meek_lite.txt
    // contained webtunnel lines). The line itself is the only trustworthy
    // transport source; invalid lines are never published as verified.
    let mut skipped_invalid = 0usize;
    for r in &fresh {
        match line_transport(&r.raw_line) {
            Some(transport) => {
                by_transport.entry(transport).or_default().push(r);
            }
            None => skipped_invalid += 1,
        }
    }
    let mut all_lines = Vec::new();
    let mut detail = Vec::new();
    let mut counts = serde_json::Map::new();
    for (transport, recs) in &by_transport {
        let selected = select_diverse_healthy_bridges(recs, 2, 6, per_transport_limit);
        let mut lines = Vec::new();
        for r in &selected {
            let line = strip_bridge_prefix(&r.raw_line).to_string();
            lines.push(line.clone());
            all_lines.push(line.clone());
            detail.push(json!({
                "line": line,
                "transport": transport,
                "state": r.state.as_str(),
                "score": r.latest_score,
                "confidence_lower_bound": r.confidence_lower_bound,
                "last_verified_at": r.last_verified_at,
                "last_probe_at": r.last_probe_at,
                "last_tor_version": r.last_tor_version,
                "live_verified_probes": r.live_verified_probes,
                "vantage": "github_actions_runner",
                "recent_probes": r.recent_probes,
            }));
        }
        counts.insert(transport.clone(), json!(lines.len()));
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        write_atomic(&bridge_dir.join(format!("verified_{transport}.txt")), &body)?;
    }
    let mut body = all_lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    write_atomic(&bridge_dir.join("verified_all.txt"), &body)?;
    let doc = json!({
        "schema": "verified_bridges/v1",
        "generated_at": now.to_rfc3339(),
        "max_verification_age_secs": max_age.num_seconds(),
        "vantage_note": "Verified from a GitHub Actions runner (datacenter) with a real Tor client. This is NOT proof of reachability from any censored ISP (e.g. Iran).",
        "counts": counts,
        "total": all_lines.len(),
        "skipped_invalid": skipped_invalid,
        "bridges": detail,
    });
    write_atomic(
        &bridge_dir.join("verified_bridges.json"),
        &format!(
            "{}\n",
            serde_json::to_string_pretty(&doc).unwrap_or_default()
        ),
    )?;
    Ok(doc)
}

/// Transport derived from the bridge line itself, never from a stored
/// record field or a filename (audit root cause: verified_snowflake.txt /
/// verified_meek_lite.txt contained webtunnel lines). `None` = invalid
/// line, which must never be published as verified.
fn line_transport(raw_line: &str) -> Option<String> {
    validate_bridge_line(strip_bridge_prefix(raw_line))
        .ok()
        .map(|parsed| parsed.transport)
}

#[cfg(test)]
mod tests_line_transport {
    use super::line_transport;

    #[test]
    fn transport_comes_from_line_not_filename() {
        // A webtunnel line mis-filed as snowflake must group as webtunnel.
        let line = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/path";
        assert_eq!(line_transport(line).as_deref(), Some("webtunnel"));
        assert_eq!(
            line_transport(&format!("Bridge {line}")).as_deref(),
            Some("webtunnel")
        );
    }

    #[test]
    fn invalid_line_is_never_published() {
        assert_eq!(line_transport("not a bridge line at all"), None);
        assert_eq!(line_transport(""), None);
    }
}
