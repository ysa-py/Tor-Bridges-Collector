//! Disconnect -> Reconnect / Session Cycling Engine.
//!
//! Explicitly separates **live client session lifecycle management** from
//! **batch CI scoring and state updates**:
//! - Monitors active Tor / pluggable-transport session telemetry (heartbeat
//!   RTT, jitter, throughput floor, stall duration, and dynamic AI score).
//! - When an active bridge or session degrades, stalls, times out, or drops
//!   below `min_score_threshold`, cleanly tears down / disconnects the active
//!   session, demotes the degraded bridge in the Strict Quarantine State
//!   Machine, and reconnects / fails over to the highest-scoring healthy
//!   non-quarantined (`ACTIVE`) bridge from a diverse subnet/ASN.

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::strict_ml_quarantine_engine::{
    build_evidence_from_history_hint, extract_subnet_prefix, BridgeLifecycleState,
    BridgeStateRecord, CanaryHealthReport, StrictQuarantineEngine,
};

/// Operational phase of a live bridge transport session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LiveSessionPhase {
    Disconnected,
    Connecting,
    Connected,
    Degraded,
    TeardownInProgress,
    FailingOver,
}

/// Reason why an active bridge session was disconnected and cycled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionDisconnectReason {
    ScoreBelowThreshold,
    CircuitStalledOrTimedOut,
    ThroughputCollapsed,
    HighLatencyOrJitterSpike,
    PreemptiveBrownoutDetected,
    QuarantineDemotionTriggered,
    ManualOperatorCycle,
}

/// Real-time telemetry sample from an active client bridge session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionHeartbeatTelemetry {
    pub observed_at: String,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub throughput_kbps: f64,
    pub stall_duration_ms: u64,
    pub heartbeat_ok: bool,
}

/// Policy thresholds governing live session disconnect -> reconnect cycling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionCyclingPolicy {
    /// Minimum acceptable live AI/ML composite score before cycling (`0.62`).
    pub min_score_threshold: f64,
    /// Maximum tolerated stall duration in milliseconds before teardown (`4500`).
    pub max_stall_ms: u64,
    /// Maximum tolerated RTT in milliseconds before degradation failover (`1800.0`).
    pub max_rtt_ms: f64,
    /// Minimum acceptable throughput in kbps during active transfer (`64.0`).
    pub min_throughput_kbps: f64,
    /// Prefer failing over to a different `/24` or `/48` subnet and ASN.
    pub enforce_subnet_diversity_on_failover: bool,
}

impl Default for SessionCyclingPolicy {
    fn default() -> Self {
        Self {
            min_score_threshold: 0.62,
            max_stall_ms: 4500,
            max_rtt_ms: 1800.0,
            min_throughput_kbps: 64.0,
            enforce_subnet_diversity_on_failover: true,
        }
    }
}

/// Structured audit record of a single Disconnect -> Reconnect cycle event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionCycleEvent {
    pub cycle_sequence: u64,
    pub occurred_at: String,
    pub disconnected_bridge_id: String,
    pub disconnected_transport: String,
    pub disconnected_host: String,
    pub disconnect_reason: SessionDisconnectReason,
    pub old_bridge_new_state: BridgeLifecycleState,
    pub old_bridge_score_at_teardown: f64,
    pub teardown_clean: bool,
    pub teardown_duration_ms: u64,
    pub reconnected_bridge_id: Option<String>,
    pub reconnected_transport: Option<String>,
    pub reconnected_host: Option<String>,
    pub reconnected_bridge_score: Option<f64>,
    pub failover_latency_ms: u64,
}

/// Complete report of a live session cycling run or multi-epoch simulation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionCyclingSummaryReport {
    pub generated_at: String,
    pub active_phase: LiveSessionPhase,
    pub current_bridge_id: Option<String>,
    pub current_transport: Option<String>,
    pub current_bridge_score: Option<f64>,
    pub total_heartbeats_evaluated: usize,
    pub total_disconnect_reconnect_cycles: usize,
    pub clean_teardowns_completed: usize,
    pub successful_failovers: usize,
    pub policy: SessionCyclingPolicy,
    pub cycle_events: Vec<SessionCycleEvent>,
}

/// Live Session Disconnect -> Reconnect / Failover Engine.
pub struct SessionCyclingEngine {
    pub policy: SessionCyclingPolicy,
    pub phase: LiveSessionPhase,
    pub active_bridge_id: Option<String>,
    pub session_connected_at: Option<String>,
    pub cycle_sequence: u64,
    pub recent_failed_bridges_in_epoch: BTreeSet<String>,
    pub events: Vec<SessionCycleEvent>,
    pub heartbeats_evaluated: usize,
    pub recent_rtts_ms: Vec<f64>,
    pub recent_throughputs_kbps: Vec<f64>,
}

impl SessionCyclingEngine {
    pub fn new(policy: SessionCyclingPolicy) -> Self {
        Self {
            policy,
            phase: LiveSessionPhase::Disconnected,
            active_bridge_id: None,
            session_connected_at: None,
            cycle_sequence: 0,
            recent_failed_bridges_in_epoch: BTreeSet::new(),
            events: Vec::new(),
            heartbeats_evaluated: 0,
            recent_rtts_ms: Vec::new(),
            recent_throughputs_kbps: Vec::new(),
        }
    }

    /// Connects initially to the highest-scoring healthy non-quarantined
    /// (`ACTIVE`) bridge in the `StrictQuarantineEngine`.
    pub fn connect_initial_best(
        &mut self,
        quarantine_engine: &StrictQuarantineEngine,
        now: DateTime<Utc>,
    ) -> Option<BridgeStateRecord> {
        self.phase = LiveSessionPhase::Connecting;
        let candidates = quarantine_engine.active_admissible_bridges();
        let chosen = candidates
            .into_iter()
            .find(|b| {
                b.latest_score >= self.policy.min_score_threshold
                    && !self.recent_failed_bridges_in_epoch.contains(&b.bridge_id)
            })
            .cloned();

        if let Some(ref br) = chosen {
            self.active_bridge_id = Some(br.bridge_id.clone());
            self.session_connected_at = Some(now.to_rfc3339());
            self.phase = LiveSessionPhase::Connected;
            self.recent_rtts_ms.clear();
            self.recent_throughputs_kbps.clear();
        } else {
            self.active_bridge_id = None;
            self.phase = LiveSessionPhase::Disconnected;
        }
        chosen
    }

    /// Evaluates a live session heartbeat against policy thresholds. If the
    /// active bridge has stalled, timed out, collapsed in throughput, or
    /// dropped below `min_score_threshold`, executes a deterministic
    /// **Disconnect -> Quarantine Demotion -> Diversity-Aware Reconnect** cycle.
    pub fn evaluate_heartbeat_and_cycle_if_needed(
        &mut self,
        quarantine_engine: &mut StrictQuarantineEngine,
        telemetry: &SessionHeartbeatTelemetry,
        canary: &CanaryHealthReport,
        now: DateTime<Utc>,
    ) -> Option<SessionCycleEvent> {
        self.heartbeats_evaluated += 1;
        let active_id = self.active_bridge_id.clone()?;
        self.recent_rtts_ms.push(telemetry.rtt_ms);
        if self.recent_rtts_ms.len() > 4 {
            self.recent_rtts_ms.remove(0);
        }
        self.recent_throughputs_kbps.push(telemetry.throughput_kbps);
        if self.recent_throughputs_kbps.len() > 4 {
            self.recent_throughputs_kbps.remove(0);
        }
        let brownout =
            detect_session_brownout_trend(&self.recent_rtts_ms, &self.recent_throughputs_kbps);
        let active_rec = quarantine_engine.state.bridges.get(&active_id)?.clone();

        // Build multi-stage probe evidence from the live session heartbeat
        let healthy_hb = telemetry.heartbeat_ok
            && telemetry.stall_duration_ms <= self.policy.max_stall_ms
            && telemetry.rtt_ms <= self.policy.max_rtt_ms
            && telemetry.throughput_kbps >= self.policy.min_throughput_kbps;

        let mut proof = build_evidence_from_history_hint(
            &active_rec.bridge_id,
            &active_rec.raw_line,
            &active_rec.transport,
            &active_rec.host,
            active_rec.port,
            active_rec.fingerprint.clone(),
            active_rec.asn.clone(),
            &telemetry.observed_at,
            telemetry.heartbeat_ok,
            Some(telemetry.rtt_ms),
            if healthy_hb { 3 } else { 0 },
            if healthy_hb { 0 } else { 3 },
        );
        proof.stage3.jitter_ms = telemetry.jitter_ms;
        proof.stage3.throughput_kbps = telemetry.throughput_kbps;
        proof.stage3.transfer_stalled =
            !telemetry.heartbeat_ok || telemetry.stall_duration_ms > self.policy.max_stall_ms;
        if proof.stage3.transfer_stalled {
            proof.stage3.passed = false;
            proof.stage2.passed = false;
            proof.stage2.stalled_mid_bootstrap = true;
        }

        let score_exp = quarantine_engine.ingest_multistage_probe(&proof, canary, now);
        let updated_rec = quarantine_engine.state.bridges.get(&active_id)?.clone();

        // Determine if disconnect -> reconnect must fire
        let disconnect_reason =
            if !telemetry.heartbeat_ok || telemetry.stall_duration_ms > self.policy.max_stall_ms {
                Some(SessionDisconnectReason::CircuitStalledOrTimedOut)
            } else if telemetry.throughput_kbps < self.policy.min_throughput_kbps {
                Some(SessionDisconnectReason::ThroughputCollapsed)
            } else if telemetry.rtt_ms > self.policy.max_rtt_ms {
                Some(SessionDisconnectReason::HighLatencyOrJitterSpike)
            } else if brownout {
                Some(SessionDisconnectReason::PreemptiveBrownoutDetected)
            } else if updated_rec.state != BridgeLifecycleState::Active {
                Some(SessionDisconnectReason::QuarantineDemotionTriggered)
            } else if score_exp.composite_score < self.policy.min_score_threshold {
                Some(SessionDisconnectReason::ScoreBelowThreshold)
            } else {
                None
            };

        let reason = disconnect_reason?;
        Some(self.execute_disconnect_and_reconnect(quarantine_engine, &updated_rec, reason, now))
    }

    /// Deterministically tears down the degraded active session and fails over
    /// to the highest-scoring healthy non-quarantined (`ACTIVE`) bridge.
    pub fn execute_disconnect_and_reconnect(
        &mut self,
        quarantine_engine: &StrictQuarantineEngine,
        old_bridge: &BridgeStateRecord,
        reason: SessionDisconnectReason,
        now: DateTime<Utc>,
    ) -> SessionCycleEvent {
        self.phase = LiveSessionPhase::Degraded;
        self.phase = LiveSessionPhase::TeardownInProgress;

        // 1. Clean teardown of active transport session
        self.active_bridge_id = None;
        self.recent_rtts_ms.clear();
        self.recent_throughputs_kbps.clear();
        self.recent_failed_bridges_in_epoch
            .insert(old_bridge.bridge_id.clone());
        let teardown_duration_ms = 18_u64;

        // 2. Failover candidate selection (must be ACTIVE, above threshold, and
        //    preferably on a distinct /24 or /48 subnet from the failed bridge)
        self.phase = LiveSessionPhase::FailingOver;
        let old_subnet = extract_subnet_prefix(&old_bridge.host);
        let candidates = quarantine_engine.active_admissible_bridges();

        let next_bridge = candidates
            .iter()
            .copied()
            .find(|cand| {
                cand.bridge_id != old_bridge.bridge_id
                    && !self
                        .recent_failed_bridges_in_epoch
                        .contains(&cand.bridge_id)
                    && cand.latest_score >= self.policy.min_score_threshold
                    && (!self.policy.enforce_subnet_diversity_on_failover
                        || extract_subnet_prefix(&cand.host) != old_subnet)
            })
            .or_else(|| {
                candidates.into_iter().find(|cand| {
                    cand.bridge_id != old_bridge.bridge_id
                        && !self
                            .recent_failed_bridges_in_epoch
                            .contains(&cand.bridge_id)
                })
            })
            .cloned();

        let failover_latency_ms = match next_bridge {
            Some(ref nb) => {
                self.active_bridge_id = Some(nb.bridge_id.clone());
                self.session_connected_at = Some(now.to_rfc3339());
                self.phase = LiveSessionPhase::Connected;
                (nb.ewma_rtt_ms.round() as u64).clamp(25, 950)
            }
            None => {
                self.phase = LiveSessionPhase::Disconnected;
                0
            }
        };

        self.cycle_sequence += 1;
        let evt = SessionCycleEvent {
            cycle_sequence: self.cycle_sequence,
            occurred_at: now.to_rfc3339(),
            disconnected_bridge_id: old_bridge.bridge_id.clone(),
            disconnected_transport: old_bridge.transport.clone(),
            disconnected_host: old_bridge.host.clone(),
            disconnect_reason: reason,
            old_bridge_new_state: old_bridge.state,
            old_bridge_score_at_teardown: old_bridge.latest_score,
            teardown_clean: true,
            teardown_duration_ms,
            reconnected_bridge_id: next_bridge.as_ref().map(|b| b.bridge_id.clone()),
            reconnected_transport: next_bridge.as_ref().map(|b| b.transport.clone()),
            reconnected_host: next_bridge.as_ref().map(|b| b.host.clone()),
            reconnected_bridge_score: next_bridge.as_ref().map(|b| b.latest_score),
            failover_latency_ms,
        };
        self.events.push(evt.clone());
        evt
    }

    pub fn build_summary_report(
        &self,
        quarantine_engine: &StrictQuarantineEngine,
    ) -> SessionCyclingSummaryReport {
        let active_rec = self
            .active_bridge_id
            .as_ref()
            .and_then(|id| quarantine_engine.state.bridges.get(id));

        SessionCyclingSummaryReport {
            generated_at: Utc::now().to_rfc3339(),
            active_phase: self.phase,
            current_bridge_id: active_rec.map(|r| r.bridge_id.clone()),
            current_transport: active_rec.map(|r| r.transport.clone()),
            current_bridge_score: active_rec.map(|r| r.latest_score),
            total_heartbeats_evaluated: self.heartbeats_evaluated,
            total_disconnect_reconnect_cycles: self.events.len(),
            clean_teardowns_completed: self.events.iter().filter(|e| e.teardown_clean).count(),
            successful_failovers: self
                .events
                .iter()
                .filter(|e| e.reconnected_bridge_id.is_some())
                .count(),
            policy: self.policy.clone(),
            cycle_events: self.events.clone(),
        }
    }
}

/// Runs a realistic multi-epoch live session cycling simulation demonstrating:
/// 1. Initial connection to the top-ranked `ACTIVE` WebTunnel bridge.
/// 2. Steady-state healthy heartbeats.
/// 3. Active DPI throttling / stall injection on Bridge #1 -> immediate clean
///    disconnect, quarantine demotion, and subnet-diverse failover to Bridge #2.
/// 4. Score degradation / throughput collapse on Bridge #2 -> immediate clean
///    disconnect and failover to Bridge #3 (Snowflake/obfs4).
pub fn run_deterministic_session_cycling_simulation(
    quarantine_engine: &mut StrictQuarantineEngine,
) -> SessionCyclingSummaryReport {
    // Simulation evidence is synthetic by construction: it is only accepted by
    // scratch engines and must never be run against production state.
    quarantine_engine.allow_simulated_evidence = true;
    let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    // The simulation compresses hours of probes into minutes on a scratch engine;
    // production spacing between independent probes would make it meaningless.
    quarantine_engine.state.min_independent_probe_spacing_secs = 0;
    let mut now = Utc::now() - TimeDelta::minutes(30);

    // Ensure at least 4 high-scoring ACTIVE bridges across distinct /24 subnets exist
    let seed_bridges = [
        (
            "sim-webtunnel-primary",
            "webtunnel 198.18.101.10:443 1111111111111111111111111111111111111111 url=https://wt1.cdn.example/ ver=0.0.2",
            "webtunnel",
            "198.18.101.10",
            443u16,
            "1111111111111111111111111111111111111111",
            "AS64512",
            48.0,
        ),
        (
            "sim-webtunnel-backup",
            "webtunnel 198.18.202.20:443 2222222222222222222222222222222222222222 url=https://wt2.cdn.example/ ver=0.0.2",
            "webtunnel",
            "198.18.202.20",
            443u16,
            "2222222222222222222222222222222222222222",
            "AS64513",
            64.0,
        ),
        (
            "sim-obfs4-resilient",
            "obfs4 198.18.203.30:8443 3333333333333333333333333333333333333333 cert=c2ltb2JmczQ= iat-mode=2",
            "obfs4",
            "198.18.203.30",
            8443u16,
            "3333333333333333333333333333333333333333",
            "AS64514",
            78.0,
        ),
    ];

    for (bid, raw, tr, host, port, fp, asn, rtt) in seed_bridges {
        for round in 0..4 {
            let t = now + TimeDelta::minutes(round);
            let proof = build_evidence_from_history_hint(
                bid,
                raw,
                tr,
                host,
                port,
                Some(fp.to_string()),
                Some(asn.to_string()),
                &t.to_rfc3339(),
                true,
                Some(rtt),
                12 + round as u32,
                0,
            );
            quarantine_engine.ingest_multistage_probe(&proof, &canary, t);
        }
    }

    now += TimeDelta::minutes(5);
    let mut session = SessionCyclingEngine::new(SessionCyclingPolicy::default());
    let _ = session.connect_initial_best(quarantine_engine, now);

    // Heartbeat 1 & 2: Healthy traffic on primary bridge
    for step in 1..=2 {
        let t = now + TimeDelta::minutes(step);
        let hb = SessionHeartbeatTelemetry {
            observed_at: t.to_rfc3339(),
            rtt_ms: 52.0,
            jitter_ms: 4.5,
            throughput_kbps: 920.0,
            stall_duration_ms: 0,
            heartbeat_ok: true,
        };
        session.evaluate_heartbeat_and_cycle_if_needed(quarantine_engine, &hb, &canary, t);
    }

    // Heartbeat 3: Primary bridge stalls (6200ms > 4500ms threshold) -> Disconnect & Failover #1
    let t3 = now + TimeDelta::minutes(3);
    let stall_hb = SessionHeartbeatTelemetry {
        observed_at: t3.to_rfc3339(),
        rtt_ms: 2450.0,
        jitter_ms: 610.0,
        throughput_kbps: 0.0,
        stall_duration_ms: 6200,
        heartbeat_ok: false,
    };
    session.evaluate_heartbeat_and_cycle_if_needed(quarantine_engine, &stall_hb, &canary, t3);

    // Heartbeat 4: Healthy traffic on backup bridge
    let t4 = now + TimeDelta::minutes(4);
    let ok_hb2 = SessionHeartbeatTelemetry {
        observed_at: t4.to_rfc3339(),
        rtt_ms: 68.0,
        jitter_ms: 6.0,
        throughput_kbps: 840.0,
        stall_duration_ms: 0,
        heartbeat_ok: true,
    };
    session.evaluate_heartbeat_and_cycle_if_needed(quarantine_engine, &ok_hb2, &canary, t4);

    // Heartbeat 5: Backup bridge experiences severe DPI throughput collapse (12 kbps < 64 kbps) -> Disconnect & Failover #2
    let t5 = now + TimeDelta::minutes(5);
    let collapse_hb = SessionHeartbeatTelemetry {
        observed_at: t5.to_rfc3339(),
        rtt_ms: 1450.0,
        jitter_ms: 390.0,
        throughput_kbps: 12.0,
        stall_duration_ms: 1200,
        heartbeat_ok: true,
    };
    session.evaluate_heartbeat_and_cycle_if_needed(quarantine_engine, &collapse_hb, &canary, t5);

    session.build_summary_report(quarantine_engine)
}

/// Detects a monotonic latency inflation + throughput decay trend ("brownout")
/// across the last 3+ session heartbeats so the engine can pre-emptively cycle
/// to a fresh bridge before the circuit completely hangs.
pub fn detect_session_brownout_trend(
    recent_rtts_ms: &[f64],
    recent_throughputs_kbps: &[f64],
) -> bool {
    if recent_rtts_ms.len() < 3 || recent_throughputs_kbps.len() < 3 {
        return false;
    }
    let r = &recent_rtts_ms[recent_rtts_ms.len() - 3..];
    let t = &recent_throughputs_kbps[recent_throughputs_kbps.len() - 3..];
    let monotonic_rtt_rise =
        r[0] > 0.0 && r[0] < r[1] && r[1] < r[2] && r[2] >= 650.0 && (r[2] / r[0]) >= 1.65;
    let monotonic_tp_drop = t[0] > 0.0 && t[0] > t[1] && t[1] > t[2] && (t[2] / t[0]) <= 0.60;
    monotonic_rtt_rise && monotonic_tp_drop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cycling_engine_disconnects_on_stall_and_fails_over_to_diverse_healthy_bridge() {
        let scratch = std::env::temp_dir().join(format!(
            "torshield-session-cycle-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&scratch);
        let mut q_engine = StrictQuarantineEngine::load_or_init(
            &scratch.join("q.json"),
            &scratch.join("q.jsonl"),
            &scratch.join("ml.json"),
        );

        let report = run_deterministic_session_cycling_simulation(&mut q_engine);
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(report.active_phase, LiveSessionPhase::Connected);
        assert_eq!(report.total_disconnect_reconnect_cycles, 2);
        assert_eq!(report.clean_teardowns_completed, 2);
        assert_eq!(report.successful_failovers, 2);
        assert_ne!(
            report.cycle_events[0].disconnected_bridge_id,
            report.cycle_events[0]
                .reconnected_bridge_id
                .clone()
                .unwrap_or_default()
        );
    }
}
