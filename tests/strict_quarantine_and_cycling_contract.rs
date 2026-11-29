//! Integration contract tests for the TorShield-IR v3.0 Multi-Stage Probing,
//! Strict 5-State Quarantine Engine, Local Dynamic AI/ML Engine, Canary Guard,
//! and Disconnect -> Reconnect Session Cycling Engine.

use chrono::{TimeDelta, Utc};
use torshield_ir_ultra::quarantine_manager::QuarantineManager;
use torshield_ir_ultra::session_cycling_engine::{
    detect_session_brownout_trend, run_deterministic_session_cycling_simulation, LiveSessionPhase,
    SessionCyclingEngine, SessionCyclingPolicy, SessionDisconnectReason, SessionHeartbeatTelemetry,
};
use torshield_ir_ultra::strict_ml_quarantine_engine::{
    build_evidence_from_history_hint, compute_beta_credible_interval_95,
    detect_active_dpi_deception_signature, resolve_effective_probe_target,
    resolve_probe_auth_token, run_deterministic_backtest_replay, select_diverse_healthy_bridges,
    summarize_vantage_reachability, verify_obfs4_cert_and_params, AdaptiveConcurrencyGovernor,
    BridgeLifecycleState, CanaryHealthReport, CircuitBreakerRecoveryScheduler, LocalDynamicMlModel,
    StrictQuarantineEngine, DEFAULT_PROBATION_CLEAN_ROUNDS,
};

#[test]
fn contract_quarantine_never_releases_on_elapsed_time_or_superficial_stage1_pass() {
    let dir = std::env::temp_dir().join(format!(
        "torshield-contract-strict-gate-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let state_p = dir.join("strict_quarantine_state.json");
    let log_p = dir.join("strict_quarantine_audit.jsonl");
    let ml_p = dir.join("local_ml_model_state.json");

    let mut engine = StrictQuarantineEngine::load_or_init(&state_p, &log_p, &ml_p);
    engine.allow_simulated_evidence = true; // deterministic simulation scratch engine
    let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    let t0 = Utc::now() - TimeDelta::hours(48);

    let bid = "obfs4-test-bridge-1";
    let raw =
        "obfs4 198.18.55.10:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=dGVzdA== iat-mode=1";

    // 1. Deceptive bridge passes TCP Stage 1 but stalls Stage 2 twice -> enters QUARANTINE
    for step in 0..2 {
        // Spaced beyond the independent-evidence window so both failures count.
        let now = t0 + TimeDelta::minutes(step * 40);
        let mut deceptive_proof = build_evidence_from_history_hint(
            bid,
            raw,
            "obfs4",
            "198.18.55.10",
            443,
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
            Some("AS64500".to_string()),
            &now.to_rfc3339(),
            true,
            Some(12.0),
            1,
            8,
        );
        deceptive_proof.stage1.passed = true;
        deceptive_proof.stage1.tcp_connected = true;
        deceptive_proof.stage2.passed = false;
        deceptive_proof.stage2.bootstrap_percent = 15;
        deceptive_proof.stage2.stalled_mid_bootstrap = true;
        deceptive_proof.stage3.passed = false;
        deceptive_proof.stage3.transfer_stalled = true;

        engine.ingest_multistage_probe(&deceptive_proof, &canary, now);
    }

    assert_eq!(
        engine.state.bridges[bid].state,
        BridgeLifecycleState::Quarantine
    );
    assert!(!engine.state.bridges[bid]
        .state
        .is_admissible_for_working_pool());

    // 2. Advance 72 hours: elapsed time alone MUST NOT release the bridge
    let t_after_72h = t0 + TimeDelta::hours(72);
    assert_eq!(engine.evaluate_time_only_tick(t_after_72h), 0);
    assert_eq!(
        engine.state.bridges[bid].state,
        BridgeLifecycleState::Quarantine
    );

    // 3. Re-probe at Exit Gate with another partial/unhealed result -> remains QUARANTINE
    let mut still_broken = build_evidence_from_history_hint(
        bid,
        raw,
        "obfs4",
        "198.18.55.10",
        443,
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        Some("AS64500".to_string()),
        &t_after_72h.to_rfc3339(),
        true,
        Some(55.0),
        1,
        8,
    );
    still_broken.stage1.passed = true;
    still_broken.stage2.passed = false;
    still_broken.stage3.passed = false;
    engine.ingest_multistage_probe(&still_broken, &canary, t_after_72h);
    assert_eq!(
        engine.state.bridges[bid].state,
        BridgeLifecycleState::Quarantine
    );

    // 4. Advance past updated backoff and supply a FULL 3-stage verified pass -> enters PROBATION (not ACTIVE yet!)
    let t_healed = t_after_72h + TimeDelta::hours(12);
    let healed_proof = build_evidence_from_history_hint(
        bid,
        raw,
        "obfs4",
        "198.18.55.10",
        443,
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        Some("AS64500".to_string()),
        &t_healed.to_rfc3339(),
        true,
        Some(68.0),
        15,
        1,
    );
    assert!(healed_proof.is_fully_verified());
    engine.ingest_multistage_probe(&healed_proof, &canary, t_healed);
    assert_eq!(
        engine.state.bridges[bid].state,
        BridgeLifecycleState::Probation
    );

    // 5. Complete remaining probation rounds -> graduates to ACTIVE
    for r in 2..=DEFAULT_PROBATION_CLEAN_ROUNDS {
        let t_prob = t_healed + TimeDelta::hours(i64::from(r));
        engine.ingest_multistage_probe(&healed_proof, &canary, t_prob);
    }
    assert_eq!(
        engine.state.bridges[bid].state,
        BridgeLifecycleState::Active
    );

    // 6. Persist and reload across simulated runner restart
    engine.save_all().expect("save state and ML model");
    let reloaded = StrictQuarantineEngine::load_or_init(&state_p, &log_p, &ml_p);
    assert_eq!(
        reloaded.state.bridges[bid].state,
        BridgeLifecycleState::Active
    );
    assert!(reloaded.ml_model.training_steps >= 5);

    // Verify legacy QuarantineManager strict gate method as well
    let qm_state = dir.join("legacy_qm.json");
    let qm_log = dir.join("legacy_qm.jsonl");
    let mut qm = QuarantineManager::new(&qm_state, &qm_log).unwrap();
    qm.quarantine("198.18.55.10", 3.4, "anomaly_spike").unwrap();
    assert!(!qm
        .release_with_live_verification_gate("198.18.55.10", "exit_attempt", true, false, false)
        .unwrap());
    assert!(qm.is_quarantined("198.18.55.10"));
    assert!(qm
        .release_with_live_verification_gate("198.18.55.10", "verified_3stage", true, true, true)
        .unwrap());
    assert!(!qm.is_quarantined("198.18.55.10"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_session_cycling_tears_down_stalled_bridge_and_reconnects_to_highest_scored() {
    let dir =
        std::env::temp_dir().join(format!("torshield-contract-cycling-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mut engine = StrictQuarantineEngine::load_or_init(
        &dir.join("q.json"),
        &dir.join("q.jsonl"),
        &dir.join("ml.json"),
    );
    engine.allow_simulated_evidence = true; // deterministic simulation scratch engine

    let report = run_deterministic_session_cycling_simulation(&mut engine);
    assert_eq!(report.active_phase, LiveSessionPhase::Connected);
    assert_eq!(report.total_disconnect_reconnect_cycles, 2);
    assert_eq!(
        report.cycle_events[0].disconnect_reason,
        SessionDisconnectReason::CircuitStalledOrTimedOut
    );
    assert_eq!(
        report.cycle_events[1].disconnect_reason,
        SessionDisconnectReason::ThroughputCollapsed
    );
    assert!(report.current_bridge_id.is_some());

    // Also test explicit score-drop disconnect trigger
    let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    let mut custom_cycler = SessionCyclingEngine::new(SessionCyclingPolicy {
        min_score_threshold: 0.99, // Set high threshold so next heartbeat triggers ScoreBelowThreshold
        ..SessionCyclingPolicy::default()
    });
    custom_cycler.active_bridge_id = report.current_bridge_id.clone();
    custom_cycler.phase = LiveSessionPhase::Connected;
    let hb = SessionHeartbeatTelemetry {
        observed_at: Utc::now().to_rfc3339(),
        rtt_ms: 85.0,
        jitter_ms: 5.0,
        throughput_kbps: 500.0,
        stall_duration_ms: 0,
        heartbeat_ok: true,
    };
    let evt = custom_cycler
        .evaluate_heartbeat_and_cycle_if_needed(&mut engine, &hb, &canary, Utc::now())
        .expect("should cycle when score is below 0.99 threshold");
    assert_eq!(
        evt.disconnect_reason,
        SessionDisconnectReason::ScoreBelowThreshold
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_backtest_replay_and_auxiliary_capabilities_zero_defects() {
    let bt = run_deterministic_backtest_replay();
    assert_eq!(bt.unhealed_quarantine_escapes, 0);
    assert_eq!(bt.runner_outage_false_quarantines, 0);
    assert_eq!(bt.false_positives, 0);
    assert_eq!(bt.false_negatives, 0);

    let gov = AdaptiveConcurrencyGovernor::new(40, 8, 64);
    assert!(gov.record_batch_pressure(50, 40) < 40);
    assert!(resolve_probe_auth_token(None, Some("valid_probe_auth_token_123456")).is_some());
    let empty_pool = Vec::new();
    assert!(select_diverse_healthy_bridges(&empty_pool, 2, 3, 10).is_empty());

    let (ci_lo, ci_hi) = compute_beta_credible_interval_95(25.0, 3.0);
    assert!(ci_lo > 0.72 && ci_hi <= 1.0 && ci_lo < ci_hi);

    let dir =
        std::env::temp_dir().join(format!("torshield-contract-vantage-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mut eng = StrictQuarantineEngine::load_or_init(
        &dir.join("q.json"),
        &dir.join("q.jsonl"),
        &dir.join("ml.json"),
    );
    eng.allow_simulated_evidence = true; // deterministic simulation scratch engine
    let now = Utc::now();
    let mut tarpit = build_evidence_from_history_hint(
        "tarpit-1",
        "obfs4 198.18.77.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=1",
        "obfs4",
        "198.18.77.1",
        443,
        None,
        None,
        &now.to_rfc3339(),
        true,
        Some(40.0),
        1,
        5,
    );
    tarpit.stage1.passed = true;
    tarpit.stage2.passed = false;
    tarpit.stage2.stalled_mid_bootstrap = true;
    assert_eq!(
        detect_active_dpi_deception_signature(&tarpit),
        Some("stage1_accept_stage2_bootstrap_tarpit")
    );
    let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    eng.ingest_multistage_probe(&tarpit, &canary, now - TimeDelta::hours(10));
    // A repeat at the very same instant is correlated, not independent: only a
    // later probe counts toward quarantine.
    eng.ingest_multistage_probe(&tarpit, &canary, now - TimeDelta::hours(9));
    let sched = CircuitBreakerRecoveryScheduler::new(10);
    assert_eq!(
        sched.select_exit_gate_candidates(&eng, now),
        vec!["tarpit-1".to_string()]
    );
    let vb = summarize_vantage_reachability(&eng, 1, now);
    assert_eq!(vb.deceptive_middlebox_detected, 1);
    assert_eq!(vb.eligible_half_open_recovery_candidates, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_v32_transport_target_resolution_obfs4_cert_drift_and_brownout() {
    // 1. WebTunnel with RFC 5737 dummy host resolves to real URL host & port 443
    let wt = resolve_effective_probe_target(
        "webtunnel 192.0.2.3:80 1111111111111111111111111111111111111111 url=https://edge.cdn.example:8443/secret ver=0.0.2",
        "webtunnel",
        "192.0.2.3",
        80,
    );
    assert_eq!(wt.dial_host, "edge.cdn.example");
    assert_eq!(wt.dial_port, 8443);
    assert_eq!(wt.sni_hostname, "edge.cdn.example");
    assert_eq!(wt.url_path.as_deref(), Some("/secret"));
    assert!(wt.is_fronted_or_tunnelled);
    assert!(!wt.unroutable_dummy_direct_endpoint);

    // 2. Direct obfs4 with RFC 5737 dummy host is flagged as unroutable placeholder
    let bad_obfs4 = resolve_effective_probe_target(
        "obfs4 192.0.2.99:443 1111111111111111111111111111111111111111 cert=dGVzdA== iat-mode=1",
        "obfs4",
        "192.0.2.99",
        443,
    );
    assert!(bad_obfs4.unroutable_dummy_direct_endpoint);

    // 3. obfs4 52-byte (70 base64 char) ntor certificate verification
    let raw_52 = [0x5Au8; 52];
    use base64::Engine as _;
    let cert_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw_52);
    let line = format!(
        "obfs4 198.18.10.20:443 1111111111111111111111111111111111111111 cert={cert_b64} iat-mode=2"
    );
    let cert_desc = verify_obfs4_cert_and_params(&line).expect("valid obfs4 cert");
    assert_eq!(cert_desc.decoded_len, 52);
    assert_eq!(cert_desc.iat_mode, 2);
    assert!(cert_desc.standard_52byte_ntor_layout);

    // 4. Concept-drift plasticity governor recovers AdaGrad learning rate under censorship wave
    let mut model = LocalDynamicMlModel::default();
    model.adagrad_accum = vec![16.0; model.adagrad_accum.len()];
    assert!(model.check_and_recover_concept_drift(0.35));
    assert!(model.adagrad_accum.iter().all(|&a| (a - 8.0).abs() < 1e-6));

    // 5. Pre-emptive session brownout trend detector fires before complete stall
    assert!(detect_session_brownout_trend(
        &[120.0, 340.0, 720.0],
        &[680.0, 410.0, 220.0]
    ));
    assert!(!detect_session_brownout_trend(
        &[110.0, 118.0, 122.0],
        &[680.0, 660.0, 650.0]
    ));
}

#[test]
fn contract_v33_recent_test_history_four_hour_sla_and_socks5_verifier() {
    use std::fs;
    use torshield_ir_ultra::strict_ml_quarantine_engine::{
        build_socks5_connect_request, build_socks5_greeting, detect_local_tor_and_pt_version,
        verify_socks5_server_reply,
    };
    assert_eq!(build_socks5_greeting(), [0x05, 0x01, 0x00]);
    let req = build_socks5_connect_request("1.1.1.1", 443).expect("valid ipv4 socks5 req");
    assert_eq!(&req[0..4], &[0x05, 0x01, 0x00, 0x01]);
    assert!(verify_socks5_server_reply(&[0x05, 0x00, 0x00, 0x01, 1, 1, 1, 1, 1, 1]).is_ok());
    assert!(!detect_local_tor_and_pt_version().is_empty());

    let scratch =
        std::env::temp_dir().join(format!("torshield-contract-v33-{}", std::process::id()));
    let _ = fs::create_dir_all(&scratch);
    let mut engine = StrictQuarantineEngine::load_or_init(
        &scratch.join("q.json"),
        &scratch.join("q.jsonl"),
        &scratch.join("ml.json"),
    );
    // Deterministic scratch engine: simulated evidence is allowed only here.
    engine.allow_simulated_evidence = true;
    let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    let t0 = Utc::now() - TimeDelta::hours(5);

    let raw = "obfs4 198.18.88.10:8443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=1";
    let p = build_evidence_from_history_hint(
        "v33-bridge",
        raw,
        "obfs4",
        "198.18.88.10",
        8443,
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        Some("AS64588".to_string()),
        &t0.to_rfc3339(),
        true,
        Some(42.0),
        4,
        0,
    );
    engine.ingest_multistage_probe(&p, &canary, t0);
    // 1st pass alone must NOT promote cold-start Suspect to Active
    assert_eq!(
        engine.state.bridges["v33-bridge"].state,
        BridgeLifecycleState::Suspect
    );

    // Probes must be spaced beyond the independence window to count as a 2nd pass.
    let t1 = t0 + TimeDelta::minutes(45);
    let mut p2 = p.clone();
    p2.observed_at = t1.to_rfc3339();
    engine.ingest_multistage_probe(&p2, &canary, t1);
    assert_eq!(
        engine.state.bridges["v33-bridge"].state,
        BridgeLifecycleState::Active
    );
    assert_eq!(
        engine.state.bridges["v33-bridge"].recent_test_history.len(),
        2
    );

    // 4-hour SLA demotes stale Active bridge back to Suspect
    let demoted = engine.enforce_four_hour_reprobe_sla(Utc::now(), 4);
    assert_eq!(demoted, vec!["v33-bridge".to_string()]);
    assert_eq!(
        engine.state.bridges["v33-bridge"].state,
        BridgeLifecycleState::Suspect
    );
}
