//! Contract tests for the v4 live-evidence quarantine engine.
//!
//! These tests exercise the production configuration of the engine
//! (`allow_simulated_evidence == false`) and a full probe pipeline against a fake
//! `tor` executable plus a real in-process SOCKS5 server.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use torshield_ir_ultra::live_verification::{
    apply_live_proofs, collect_live_proofs, merge_canaries, parse_bridge_endpoint,
    publish_verified, select_probe_candidates, transport_blackout_guard, ProbeReason,
};
use torshield_ir_ultra::real_tor_probe::{
    observation_to_proof, probe_bridge_with_tor, run_direct_tor_canary, BridgeCandidate,
    LiveObservation, TorProbeConfig,
};
use torshield_ir_ultra::strict_ml_quarantine_engine::{
    build_evidence_from_history_hint, AdaptiveConcurrencyGovernor, BridgeLifecycleState,
    BridgeStateRecord, CanaryHealthReport, EvidenceKind, MultiStageProbeProof, ProbeVantageKind,
    StrictQuarantineEngine,
};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "lvc-{label}-{}-{}",
        std::process::id(),
        DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn prod_engine(label: &str) -> (StrictQuarantineEngine, PathBuf) {
    let d = scratch(label);
    let e = StrictQuarantineEngine::load_or_init(
        &d.join("state.json"),
        &d.join("audit.jsonl"),
        &d.join("ml.json"),
    );
    assert!(
        !e.allow_simulated_evidence,
        "production default must be strict"
    );
    (e, d)
}

fn probe_cfg(tor_bin: &str, work: &Path) -> TorProbeConfig {
    TorProbeConfig {
        tor_bin: PathBuf::from(tor_bin),
        tor_version: Some("Tor version fake-0.0.1".into()),
        obfs4_bin: None,
        snowflake_bin: None,
        webtunnel_bin: None,
        bootstrap_timeout: Duration::from_secs(8),
        stall_timeout: Duration::from_secs(1),
        request_timeout: Duration::from_secs(3),
        rounds: 3,
        check_host: "check.test".into(),
        check_port: 80,
        check_path: "/api/ip".into(),
        bulk_target: Some(("bulk.test".into(), 80, "/bulk".into())),
        max_bulk_bytes: 128 * 1024,
        work_root: work.to_path_buf(),
        vantage: ProbeVantageKind::GithubActionsRunner,
    }
}

fn cand(id: &str, transport: &str, host: &str) -> BridgeCandidate {
    BridgeCandidate {
        bridge_id: id.to_string(),
        raw_line: format!("{host}:443 0123456789ABCDEF0123456789ABCDEF01234567"),
        default_transport: transport.to_string(),
        host: host.to_string(),
        port: 443,
        fingerprint: Some("0123456789ABCDEF0123456789ABCDEF01234567".into()),
        asn: Some("AS64500".into()),
    }
}

fn good_obs() -> LiveObservation {
    LiveObservation {
        max_bootstrap_percent: 100,
        last_tag: "done".into(),
        bootstrap_ms: 8200.0,
        transport_connected: true,
        handshake_done: true,
        round_rtts_ms: vec![900.0, 1100.0, 1000.0],
        rounds_attempted: 3,
        rounds_ok: 3,
        fetched_bytes: 70_000,
        throughput_kbps: 420.0,
        bulk_ok: true,
        ..Default::default()
    }
}

fn bad_obs() -> LiveObservation {
    LiveObservation {
        max_bootstrap_percent: 10,
        last_tag: "conn_done".into(),
        bootstrap_ms: 40_000.0,
        transport_connected: true,
        handshake_done: false,
        stalled: true,
        ..Default::default()
    }
}

fn proof_for(c: &BridgeCandidate, ok: bool) -> MultiStageProbeProof {
    let cfg = probe_cfg("/nonexistent", &std::env::temp_dir());
    let obs = if ok { good_obs() } else { bad_obs() };
    observation_to_proof(c, &c.default_transport, &cfg, &obs)
}

fn healthy() -> CanaryHealthReport {
    CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0)
}

fn state_of(e: &StrictQuarantineEngine, id: &str) -> Option<BridgeLifecycleState> {
    e.state.bridges.get(id).map(|r| r.state)
}

#[test]
fn live_proof_is_fully_verified_and_failed_stall_is_not() {
    let c = cand("b1", "vanilla", "203.0.113.5");
    let ok = proof_for(&c, true);
    assert_eq!(ok.evidence, EvidenceKind::LiveTor);
    assert!(ok.is_fully_verified() && ok.real_request_ok);
    assert_eq!(ok.tor_version.as_deref(), Some("Tor version fake-0.0.1"));
    let bad = proof_for(&c, false);
    assert!(!bad.is_fully_verified());
    // A 10%-stuck bridge is a plain failure, not a "deceptive Stage-1 pass".
    assert!(!bad.is_deceptive_superficial_pass());
    assert!(bad.stage2.stalled_mid_bootstrap);
}

#[test]
fn production_engine_ignores_simulated_history_evidence_entirely() {
    let (mut e, _d) = prod_engine("sim-inert");
    let now = Utc::now();
    let sim = build_evidence_from_history_hint(
        "ghost",
        "1.2.3.4:443 AA",
        "vanilla",
        "1.2.3.4",
        443,
        None,
        None,
        &now.to_rfc3339(),
        true,
        Some(100.0),
        50,
        0,
    );
    assert!(
        sim.is_fully_verified(),
        "structurally perfect but synthetic"
    );
    for _ in 0..5 {
        e.ingest_multistage_probe(&sim, &healthy(), now);
    }
    assert!(
        e.state.bridges.is_empty(),
        "synthetic proofs must not even create records"
    );
    assert_eq!(
        e.ml_model.training_steps, 0,
        "synthetic proofs must not train the model"
    );
}

#[test]
fn strict_exit_gate_requires_fresh_live_proof_after_cooldown_then_probation() {
    let (mut e, _d) = prod_engine("gate");
    let c = cand("gate-1", "vanilla", "203.0.113.10");
    let t0 = Utc::now();
    let fail = proof_for(&c, false);
    for i in 0..4 {
        e.ingest_multistage_probe(&fail, &healthy(), t0 + TimeDelta::minutes(i));
        if state_of(&e, "gate-1") == Some(BridgeLifecycleState::Quarantine) {
            break;
        }
    }
    assert_eq!(
        state_of(&e, "gate-1"),
        Some(BridgeLifecycleState::Quarantine)
    );
    let good = proof_for(&c, true);

    // 1. Live pass BEFORE cooldown expiry cannot release.
    e.ingest_multistage_probe(&good, &healthy(), t0 + TimeDelta::minutes(10));
    assert_eq!(
        state_of(&e, "gate-1"),
        Some(BridgeLifecycleState::Quarantine)
    );

    // 2. After cooldown, none of these may release the bridge.
    let later = t0 + TimeDelta::hours(3);
    let mut sim = good.clone();
    sim.evidence = EvidenceKind::Simulated;
    let mut transport_only = good.clone();
    transport_only.evidence = EvidenceKind::LiveTransportOnly;
    let mut unavailable = good.clone();
    unavailable.evidence = EvidenceKind::Unavailable;
    for p in [&sim, &transport_only, &unavailable] {
        e.ingest_multistage_probe(p, &healthy(), later);
        assert_eq!(
            state_of(&e, "gate-1"),
            Some(BridgeLifecycleState::Quarantine),
            "evidence {:?} must not release",
            p.evidence
        );
    }
    assert_eq!(e.active_admissible_bridges().len(), 0);

    // 3. A failed live probe at the gate keeps it quarantined and extends backoff.
    let q_before = e.state.bridges["gate-1"].quarantine_count;
    let cd_before = e.state.bridges["gate-1"].cooldown_until.clone();
    e.ingest_multistage_probe(&fail, &healthy(), later);
    let rec = &e.state.bridges["gate-1"];
    assert!(rec.state.is_restricted() && rec.state != BridgeLifecycleState::Probation);
    assert!(rec.quarantine_count > q_before);
    assert_ne!(rec.cooldown_until, cd_before);

    // 4. After the (extended) cooldown a fresh live pass -> PROBATION, not ACTIVE.
    let much_later = later + TimeDelta::days(8);
    e.ingest_multistage_probe(&good, &healthy(), much_later);
    assert_eq!(
        state_of(&e, "gate-1"),
        Some(BridgeLifecycleState::Probation)
    );
    assert!(e.active_admissible_bridges().is_empty());

    // 5. Probation requires several consecutive live passes.
    e.ingest_multistage_probe(&good, &healthy(), much_later + TimeDelta::hours(4));
    assert_eq!(
        state_of(&e, "gate-1"),
        Some(BridgeLifecycleState::Probation)
    );
    e.ingest_multistage_probe(&good, &healthy(), much_later + TimeDelta::hours(8));
    assert_eq!(state_of(&e, "gate-1"), Some(BridgeLifecycleState::Active));
    let rec = &e.state.bridges["gate-1"];
    assert!(rec.live_verified_probes >= 3);
    assert!(rec.recent_probes.len() >= 3 && rec.last_tor_version.is_some());
    // Audit trail contains the gate transition.
    let audit = std::fs::read_to_string(_d.join("audit.jsonl")).unwrap_or_default();
    assert!(audit.contains("strict_exit_gate_passed_live_3stage_verification_entering_probation"));
}

#[test]
fn unavailable_and_transport_only_passes_never_demote_or_promote() {
    let (mut e, _d) = prod_engine("inert");
    let c = cand("inert-1", "vanilla", "203.0.113.20");
    let t0 = Utc::now();
    for i in 0..2 {
        e.ingest_multistage_probe(&proof_for(&c, true), &healthy(), t0 + TimeDelta::hours(i));
    }
    assert_eq!(state_of(&e, "inert-1"), Some(BridgeLifecycleState::Active));
    let mut unavailable = proof_for(&c, false);
    unavailable.evidence = EvidenceKind::Unavailable;
    let mut tr_only_pass = proof_for(&c, true);
    tr_only_pass.evidence = EvidenceKind::LiveTransportOnly;
    for i in 0..10 {
        e.ingest_multistage_probe(&unavailable, &healthy(), t0 + TimeDelta::hours(3 + i));
        e.ingest_multistage_probe(&tr_only_pass, &healthy(), t0 + TimeDelta::hours(3 + i));
    }
    assert_eq!(state_of(&e, "inert-1"), Some(BridgeLifecycleState::Active));
}

#[test]
fn frozen_canary_blocks_demotion_but_real_success_still_counts() {
    let (mut e, _d) = prod_engine("frozen");
    let c = cand("frz-1", "vanilla", "203.0.113.30");
    let t0 = Utc::now();
    for i in 0..2 {
        e.ingest_multistage_probe(&proof_for(&c, true), &healthy(), t0 + TimeDelta::hours(i));
    }
    let outage = CanaryHealthReport::evaluate_from_counts(2, 0, 3, 0);
    assert!(outage.quarantine_demotions_frozen);
    for i in 0..8 {
        e.ingest_multistage_probe(&proof_for(&c, false), &outage, t0 + TimeDelta::hours(3 + i));
    }
    assert_eq!(state_of(&e, "frz-1"), Some(BridgeLifecycleState::Active));
}

#[test]
fn legacy_v3_state_is_migrated_so_fabricated_active_verdicts_are_not_trusted() {
    let (mut e, d) = prod_engine("migrate");
    let now = Utc::now();
    let mk = |id: &str, st: BridgeLifecycleState| {
        let mut r = BridgeStateRecord::new_cold_start(
            id,
            "1.2.3.4:443 AA",
            "vanilla",
            "1.2.3.4",
            443,
            None,
            None,
            now,
        );
        r.state = st;
        r.last_verified_at = Some(now.to_rfc3339());
        r.cooldown_until = Some((now + TimeDelta::days(5)).to_rfc3339());
        r.quarantine_count = 9;
        r
    };
    e.state
        .bridges
        .insert("act".into(), mk("act", BridgeLifecycleState::Active));
    e.state.bridges.insert(
        "ban".into(),
        mk("ban", BridgeLifecycleState::CooldownBanned),
    );
    e.state.schema_version = "3.2.0".into();
    let mut json: serde_json::Value = serde_json::to_value(&e.state).unwrap();
    // Simulate a genuine legacy file that predates the new fields.
    for rec in json["bridges"].as_object_mut().unwrap().values_mut() {
        let o = rec.as_object_mut().unwrap();
        o.remove("recent_probes");
        o.remove("last_tor_version");
        o.remove("live_verified_probes");
    }
    std::fs::write(d.join("state.json"), serde_json::to_string(&json).unwrap()).unwrap();
    let reloaded = StrictQuarantineEngine::load_or_init(
        &d.join("state.json"),
        &d.join("a.jsonl"),
        &d.join("m.json"),
    );
    assert_eq!(reloaded.state.schema_version, "4.0.0");
    assert_eq!(
        state_of(&reloaded, "act"),
        Some(BridgeLifecycleState::Suspect)
    );
    assert!(reloaded.state.bridges["act"].last_verified_at.is_none());
    assert_eq!(
        state_of(&reloaded, "ban"),
        Some(BridgeLifecycleState::Quarantine)
    );
    assert!(reloaded.state.bridges["ban"].cooldown_until.is_none());
    assert!(reloaded.active_admissible_bridges().is_empty());
}

#[test]
fn publishing_requires_fresh_live_verification_and_excludes_restricted() {
    let (mut e, d) = prod_engine("publish");
    let t0 = Utc::now() - TimeDelta::hours(30);
    let fresh = cand("fresh", "vanilla", "198.51.100.1");
    let stale = cand("stale", "vanilla", "198.51.101.1");
    let bad = cand("bad", "vanilla", "198.51.102.1");
    for (c, base) in [(&stale, t0), (&fresh, Utc::now() - TimeDelta::hours(2))] {
        for i in 0..2 {
            e.ingest_multistage_probe(
                &proof_for(c, true),
                &healthy(),
                base + TimeDelta::minutes(i),
            );
        }
    }
    for i in 0..3 {
        e.ingest_multistage_probe(
            &proof_for(&bad, false),
            &healthy(),
            Utc::now() - TimeDelta::minutes(30 - i),
        );
    }
    assert_eq!(state_of(&e, "stale"), Some(BridgeLifecycleState::Active));
    assert_eq!(
        e.active_admissible_bridges().len(),
        2,
        "both ACTIVE by state"
    );
    let now = Utc::now();
    let doc = publish_verified(&e, &d, now, TimeDelta::hours(12), 50).unwrap();
    assert_eq!(doc["total"], 1, "stale verification must not be published");
    let txt = std::fs::read_to_string(d.join("verified_vanilla.txt")).unwrap();
    assert!(
        txt.contains("198.51.100.1")
            && !txt.contains("198.51.101.1")
            && !txt.contains("198.51.102.1")
    );
    assert_eq!(
        std::fs::read_to_string(d.join("verified_obfs4.txt")).unwrap(),
        ""
    );
    let js: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(d.join("verified_bridges.json")).unwrap())
            .unwrap();
    let b0 = &js["bridges"][0];
    assert!(b0["recent_probes"].as_array().unwrap().len() >= 2);
    assert_eq!(b0["last_tor_version"], "Tor version fake-0.0.1");
    assert!(js["vantage_note"].as_str().unwrap().contains("NOT proof"));
}

#[test]
fn blackout_guard_prevents_mass_quarantine_when_a_whole_transport_fails() {
    let (mut e, _d) = prod_engine("blackout");
    let t0 = Utc::now();
    let mut proofs = Vec::new();
    for i in 0..12 {
        proofs.push(proof_for(
            &cand(
                &format!("sf-{i}"),
                "snowflake",
                &format!("203.0.113.{}", 40 + i),
            ),
            false,
        ));
    }
    for i in 0..3 {
        proofs.push(proof_for(
            &cand(
                &format!("v-{i}"),
                "vanilla",
                &format!("203.0.114.{}", 40 + i),
            ),
            false,
        ));
    }
    let g = transport_blackout_guard(&proofs);
    assert_eq!(g, BTreeSet::from(["snowflake".to_string()]));
    // Pre-seed two active snowflake bridges.
    for i in 0..2 {
        for k in 0..2 {
            let c = cand(
                &format!("sf-{i}"),
                "snowflake",
                &format!("203.0.113.{}", 40 + i),
            );
            e.ingest_multistage_probe(
                &proof_for(&c, true),
                &healthy(),
                t0 - TimeDelta::hours(10 - k),
            );
        }
    }
    let rep = apply_live_proofs(&mut e, &proofs, &healthy(), t0);
    assert_eq!(rep.blackout_transports, vec!["snowflake".to_string()]);
    assert_eq!(state_of(&e, "sf-0"), Some(BridgeLifecycleState::Active));
    assert_eq!(state_of(&e, "sf-1"), Some(BridgeLifecycleState::Active));
    assert_eq!(rep.live_tor, 15);
}

#[test]
fn bracketed_canary_freezes_when_end_control_fails() {
    let ok = healthy();
    let bad = CanaryHealthReport::evaluate_from_counts(2, 0, 3, 0);
    assert!(!merge_canaries(&ok, &ok).quarantine_demotions_frozen);
    let m = merge_canaries(&ok, &bad);
    assert!(m.quarantine_demotions_frozen && !m.runner_network_healthy);
    assert!(m.reason.contains("bracketed_canary_failed"));
}

#[test]
fn candidate_selection_respects_cooldown_support_and_quotas() {
    let (mut e, _d) = prod_engine("select");
    let now = Utc::now();
    let mut universe = Vec::new();
    let mut put =
        |id: String, tr: &str, st: Option<(BridgeLifecycleState, Option<DateTime<Utc>>)>| {
            let c = cand(&id, tr, "203.0.113.99");
            if let Some((state, cd)) = st {
                let mut r = BridgeStateRecord::new_cold_start(
                    &id,
                    &c.raw_line,
                    tr,
                    &c.host,
                    443,
                    None,
                    None,
                    now,
                );
                r.state = state;
                r.cooldown_until = cd.map(|t| t.to_rfc3339());
                e.state.bridges.insert(id.clone(), r);
            }
            universe.push(c);
        };
    for i in 0..10 {
        put(
            format!("gate{i}"),
            "vanilla",
            Some((BridgeLifecycleState::Quarantine, None)),
        );
    }
    for i in 0..5 {
        put(
            format!("locked{i}"),
            "vanilla",
            Some((
                BridgeLifecycleState::Quarantine,
                Some(now + TimeDelta::hours(5)),
            )),
        );
    }
    for i in 0..5 {
        put(format!("wt{i}"), "webtunnel", None);
    }
    for i in 0..20 {
        put(format!("new{i}"), "vanilla", None);
    }
    for i in 0..10 {
        put(
            format!("act{i}"),
            "vanilla",
            Some((BridgeLifecycleState::Active, None)),
        );
    }
    let supports = |t: &str| t != "webtunnel";
    let (picked, skipped) = select_probe_candidates(&e, &universe, &supports, now, 20);
    assert_eq!(skipped, 5);
    assert_eq!(picked.len(), 20);
    assert!(picked
        .iter()
        .all(|(c, _)| !c.bridge_id.starts_with("locked") && !c.bridge_id.starts_with("wt")));
    let gate_n = picked
        .iter()
        .filter(|(_, r)| *r == ProbeReason::ExitGate)
        .count();
    assert_eq!(
        gate_n, 4,
        "exit-gate retries are capped at their 20% quota here"
    );
    assert!(
        picked
            .iter()
            .filter(|(_, r)| *r == ProbeReason::Unknown)
            .count()
            >= 10,
        "unknown bridges outrank repeat exit-gate retries when filling"
    );
    assert!(picked.iter().any(|(_, r)| *r == ProbeReason::StaleActive));
    let ids: BTreeSet<_> = picked.iter().map(|(c, _)| c.bridge_id.clone()).collect();
    assert_eq!(ids.len(), picked.len(), "no duplicate probes");
}

#[test]
fn suspects_one_pass_from_active_are_confirmed_first() {
    let (mut e, _d) = prod_engine("suspect-order");
    let now = Utc::now();
    let mut universe = Vec::new();
    for i in 0..6 {
        let id = format!("s{i}");
        let c = cand(&id, "vanilla", "203.0.113.55");
        let mut r = BridgeStateRecord::new_cold_start(
            &id,
            &c.raw_line,
            "vanilla",
            &c.host,
            443,
            None,
            None,
            now,
        );
        r.state = BridgeLifecycleState::Suspect;
        r.consecutive_clean_probes = u32::from(i == 4);
        r.last_probe_at = Some((now - TimeDelta::hours(i64::from(i) + 1)).to_rfc3339());
        e.state.bridges.insert(id, r);
        universe.push(c);
    }
    let (picked, _) = select_probe_candidates(&e, &universe, &|_| true, now, 3);
    assert_eq!(
        picked[0].0.bridge_id, "s4",
        "one clean live pass => confirm first"
    );
    assert_eq!(picked[1].0.bridge_id, "s5", "then the stalest probe");
}

#[tokio::test]
async fn collector_bounds_concurrency_and_honours_deadline() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let make = |n: usize| -> Vec<(BridgeCandidate, ProbeReason)> {
        (0..n)
            .map(|i| {
                (
                    cand(&format!("c{i}"), "vanilla", "203.0.113.7"),
                    ProbeReason::Unknown,
                )
            })
            .collect()
    };
    let (i2, p2) = (in_flight.clone(), peak.clone());
    let gov = AdaptiveConcurrencyGovernor::new(3, 1, 3);
    let (proofs, hit) = collect_live_proofs(
        make(12),
        move |c| {
            let (i3, p3) = (i2.clone(), p2.clone());
            async move {
                let now = i3.fetch_add(1, Ordering::SeqCst) + 1;
                p3.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                i3.fetch_sub(1, Ordering::SeqCst);
                proof_for(&c, true)
            }
        },
        &gov,
        None,
    )
    .await;
    assert_eq!(proofs.len(), 12);
    assert!(!hit);
    let pk = peak.load(Ordering::SeqCst);
    assert!(
        (2..=3).contains(&pk),
        "peak concurrency {pk} must respect limit 3"
    );

    let (none, hit) = collect_live_proofs(
        make(5),
        |c| async move { proof_for(&c, true) },
        &gov,
        Some(Instant::now() - Duration::from_secs(1)),
    )
    .await;
    assert!(none.is_empty() && hit);
}

#[test]
fn bridge_line_parsing_handles_vanilla_pt_and_ipv6() {
    assert_eq!(
        parse_bridge_endpoint(
            "Bridge 1.2.3.4:443 06C9034124A0E8D401E3378F17CA7F9EE00E94EE",
            "vanilla"
        ),
        (
            "vanilla".into(),
            "1.2.3.4".into(),
            443,
            Some("06C9034124A0E8D401E3378F17CA7F9EE00E94EE".into())
        )
    );
    let (t, h, p, fp) = parse_bridge_endpoint(
        "obfs4 [2001:db8::1]:9001 06C9034124A0E8D401E3378F17CA7F9EE00E94EE cert=x iat-mode=0",
        "obfs4",
    );
    assert_eq!((t.as_str(), h.as_str(), p), ("obfs4", "2001:db8::1", 9001));
    assert!(fp.is_some());
    let (t, ..) = parse_bridge_endpoint("webtunnel 1.2.3.4:443 FP url=https://x/ ver=0.0.1", "");
    assert_eq!(t, "webtunnel");
}

// ───────────────────────── fake tor + real SOCKS5 server ─────────────────────────

async fn spawn_socks_server(istor: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() || g != [5, 1, 2] {
                    return;
                }
                let _ = s.write_all(&[5, 2]).await;
                let mut ah = [0u8; 2];
                if s.read_exact(&mut ah).await.is_err() {
                    return;
                }
                let mut user = vec![0u8; ah[1] as usize + 2];
                let _ = s.read_exact(&mut user).await;
                let _ = s.write_all(&[1, 0]).await;
                let mut rh = [0u8; 5];
                if s.read_exact(&mut rh).await.is_err() {
                    return;
                }
                let mut rest = vec![0u8; rh[4] as usize + 2];
                let _ = s.read_exact(&mut rest).await;
                let host = String::from_utf8_lossy(&rest[..rh[4] as usize]).to_string();
                let _ = s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let mut req = Vec::new();
                let mut b = [0u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let body: Vec<u8> = if host == "bulk.test" {
                    vec![b'x'; 64 * 1024]
                } else if istor {
                    br#"{"IsTor":true,"IP":"185.220.101.1"}"#.to_vec()
                } else {
                    br#"{"IsTor":false,"IP":"203.0.113.9"}"#.to_vec()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    port
}

fn write_fake_tor(dir: &Path, name: &str, socks_port: u16, lines: &[&str]) -> PathBuf {
    let path = dir.join(name);
    let mut script = String::from("#!/bin/sh\n");
    script.push_str(&format!(
        "echo '[notice] Socks listener listening on port {socks_port}.'\n"
    ));
    for l in lines {
        script.push_str(&format!("echo \"{l}\"\n"));
    }
    script.push_str("sleep 30\n");
    let _ = std::fs::remove_file(&path);
    {
        let mut f = std::fs::File::create(&path).unwrap();
        std::io::Write::write_all(&mut f, script.as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

const FULL: [&str; 6] = [
    "[notice] Bootstrapped 5% (conn): Connecting to a relay",
    "[notice] Bootstrapped 10% (conn_done): Connected to a relay",
    "[notice] Bootstrapped 15% (handshake_done): Handshake with a relay done",
    "[notice] Bootstrapped 75% (enough_dirinfo): Loaded enough directory info",
    "[notice] Bootstrapped 95% (circuit_create): Establishing a Tor circuit",
    "[notice] Bootstrapped 100% (done): Done",
];

/// All process-spawning scenarios run sequentially in one test to avoid the
/// classic ETXTBSY fork/exec race on freshly written executables.
#[tokio::test]
async fn real_probe_pipeline_against_fake_tor_and_real_socks_server() {
    let dir = scratch("faketor");
    let c = cand("fake-1", "vanilla", "203.0.113.77");

    // Scenario 1: full bootstrap + real requests through SOCKS => fully verified.
    let port = spawn_socks_server(true).await;
    let tor = write_fake_tor(&dir, "tor_ok", port, &FULL);
    let cfg = probe_cfg(tor.to_str().unwrap(), &dir);
    let p = probe_bridge_with_tor(&cfg, &c).await;
    assert_eq!(p.evidence, EvidenceKind::LiveTor);
    assert!(p.is_fully_verified(), "{p:?}");
    assert!(p.real_request_ok);
    assert_eq!(p.stage2.bootstrap_percent, 100);
    assert_eq!(p.stage3.rounds_succeeded, 3);
    assert!(p.stage3.throughput_kbps > 0.0 && p.fetched_bytes >= 64 * 1024);
    assert!(p.stage3.round_rtts_ms.len() == 3 && p.stage3.mean_rtt_ms > 0.0);
    // No leaked per-probe data dirs.
    let leftovers = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("bp-"))
        .count();
    assert_eq!(leftovers, 0);

    // Scenario 2: bootstrap stalls at 25% => Stage 2 fails, bridge NOT verified.
    let tor = write_fake_tor(
        &dir,
        "tor_stall",
        port,
        &FULL[..3]
            .iter()
            .copied()
            .chain([
                "[notice] Bootstrapped 25% (requesting_status): Asking for networkstatus consensus",
            ])
            .collect::<Vec<_>>(),
    );
    let cfg2 = probe_cfg(tor.to_str().unwrap(), &dir);
    let t0 = Instant::now();
    let p = probe_bridge_with_tor(&cfg2, &c).await;
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "stall detector must abort early"
    );
    assert_eq!(p.evidence, EvidenceKind::LiveTor);
    assert!(!p.is_fully_verified());
    assert!(p.stage1.passed && p.stage2.stalled_mid_bootstrap && !p.stage2.passed);
    assert_eq!(p.stage2.bootstrap_percent, 25);
    assert!(
        p.is_deceptive_superficial_pass(),
        "passed handshake then stalled => deception signal"
    );

    // Scenario 3: bootstrap ok but the check says IsTor:false (captive portal) => fail.
    let port_false = spawn_socks_server(false).await;
    let tor = write_fake_tor(&dir, "tor_portal", port_false, &FULL);
    let cfg3 = probe_cfg(tor.to_str().unwrap(), &dir);
    let p = probe_bridge_with_tor(&cfg3, &c).await;
    assert!(p.stage2.passed && !p.stage3.passed && !p.is_fully_verified() && !p.real_request_ok);

    // Scenario 4: explicit Tor failure warning => classified, no address leak.
    let tor = write_fake_tor(&dir, "tor_warn", port, &["[notice] Bootstrapped 10% (conn_done): Connected to a relay", "[warn] Problem bootstrapping. Stuck at 10% (conn_done): Connected to a relay. (DONE; DONE; count 1; recommendation warn; host AAAA at 203.0.113.77:443)"]);
    let cfg4 = probe_cfg(tor.to_str().unwrap(), &dir);
    let p = probe_bridge_with_tor(&cfg4, &c).await;
    assert!(!p.is_fully_verified() && !p.stage1.passed);
    assert_eq!(
        p.stage1.error_class.as_deref(),
        Some("bootstrap_failed_at_10_conn_done")
    );

    // Scenario 5: missing tor binary => Unavailable (never a bridge verdict).
    let cfg5 = probe_cfg("/nonexistent/tor", &dir);
    let p = probe_bridge_with_tor(&cfg5, &c).await;
    assert_eq!(p.evidence, EvidenceKind::Unavailable);

    // Scenario 6: injection attempt in the stored bridge line is refused.
    let mut evil = c.clone();
    evil.raw_line = "1.2.3.4:443 AAAA\nControlPort 9051".into();
    let p = probe_bridge_with_tor(&cfg, &evil).await;
    assert_eq!(p.evidence, EvidenceKind::Unavailable);

    // Scenario 7: unsupported transport (no PT binary) => Unavailable.
    let mut wt = c.clone();
    wt.raw_line = "webtunnel 1.2.3.4:443 AAAA url=https://x/ ver=0.0.1".into();
    wt.default_transport = "webtunnel".into();
    let p = probe_bridge_with_tor(&cfg, &wt).await;
    assert_eq!(p.evidence, EvidenceKind::Unavailable);

    // Scenario 8: direct canary healthy / unhealthy.
    let ok = run_direct_tor_canary(&cfg).await;
    assert!(ok.bootstrapped && ok.request_ok);
    let bad = run_direct_tor_canary(&cfg2).await;
    assert!(!bad.bootstrapped && !bad.request_ok);

    // End-to-end: the live proofs drive the production state machine.
    let (mut e, _d) = prod_engine("e2e");
    let good = probe_bridge_with_tor(&cfg, &c).await;
    let t = Utc::now();
    e.ingest_multistage_probe(&good, &healthy(), t);
    e.ingest_multistage_probe(&good, &healthy(), t + TimeDelta::hours(4));
    assert_eq!(state_of(&e, "fake-1"), Some(BridgeLifecycleState::Active));
    assert_eq!(
        e.active_admissible_fresh(t + TimeDelta::hours(5), TimeDelta::hours(12))
            .len(),
        1
    );
    assert_eq!(
        e.active_admissible_fresh(t + TimeDelta::hours(30), TimeDelta::hours(12))
            .len(),
        0,
        "old verification expires"
    );
}
