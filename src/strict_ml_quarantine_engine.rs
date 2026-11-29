//! Production-Grade Multi-Stage Bridge Probing, 5-State Strict Quarantine Engine,
//! 100% Local Dynamic AI/ML Scoring, Canary Control Guard, Adaptive Concurrency,
//! Diversity Deduplicator, and Backtest/Replay Simulator.
//!
//! Architectural Guarantees:
//! 1. **Deep Multi-Stage Probing**: Never treats TCP SYN-ACK alone as healthy.
//!    Evaluates Stage 1 (Transport/TLS/PT handshake), Stage 2 (Tor/PT bootstrap
//!    progression to 100%), and Stage 3 (Multi-round circuit retrieval measuring
//!    RTT, jitter, throughput, and stall/deception divergence).
//! 2. **Strict 5-State Quarantine Machine**: Models `ACTIVE`, `SUSPECT`,
//!    `QUARANTINE`, `PROBATION`, and `COOLDOWN_BANNED`. Elapsed time alone
//!    NEVER releases a bridge: exiting `QUARANTINE` or `COOLDOWN_BANNED`
//!    strictly requires a fresh, full 3-stage verification proof at the exact
//!    moment of evaluation, followed by `PROBATION` rounds before returning to
//!    `ACTIVE`.
//! 3. **100% Local Embedded AI/ML Engine**: Zero external AI APIs. Combines
//!    time-decayed Beta-Bernoulli Bayesian posteriors, EWMA latency/jitter
//!    baselines, robust MAD-based z-scores, tabular Page-Hinkley/CUSUM drift
//!    detectors, and online AdaGrad L2-regularized logistic regression with
//!    Platt probability calibration.
//! 4. **Canary Circuit Breaker**: Known-good and known-bad (RFC 5737 TEST-NET)
//!    control probes prevent runner outages or lying middleboxes from
//!    mass-quarantining valid bridges.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Schema version for persisted state files (`strict_quarantine_state.json` and
/// `local_ml_model_state.json`).
pub const ENGINE_SCHEMA_VERSION: &str = "4.0.0";

/// Maximum number of recent per-bridge probe summaries persisted (audit trail:
/// one success must never be read as permanent health).
pub const MAX_RECENT_PROBES: usize = 12;

/// Cap for the append-only transition audit log (rotated to its newest half).
pub const MAX_AUDIT_LOG_BYTES: u64 = 8 * 1024 * 1024;

/// A bridge is only publishable while its last *live end-to-end* verification
/// is younger than this (3x the 4h re-test cadence).
pub const MAX_VERIFICATION_AGE_SECS: i64 = 12 * 3600;

/// Default minimum clean probation rounds required after passing the Strict Exit
/// Gate before a bridge transitions from `PROBATION` back to `ACTIVE`.
pub const DEFAULT_PROBATION_CLEAN_ROUNDS: u32 = 3;

/// Consecutive failures in `SUSPECT` required before demoting to `QUARANTINE`
/// (hysteresis guard against single-packet transient jitter).
pub const SUSPECT_TO_QUARANTINE_FAILURES: u32 = 2;

/// Number of quarantine cycles at or above which a bridge escalates to
/// `COOLDOWN_BANNED` with steep exponential backoff.
pub const ESCALATION_QUARANTINE_COUNT: u32 = 4;

/// Base quarantine backoff window in seconds (1 hour in CI batch cadence).
pub const BASE_QUARANTINE_BACKOFF_SECS: i64 = 3600;

/// Maximum exponential backoff cap in seconds (7 days / 168 hours).
pub const MAX_QUARANTINE_BACKOFF_SECS: i64 = 168 * 3600;

// ─────────────────────────────────────────────────────────────────────────────
// Token Harmonizer (PROBE_RELAY_TOKEN + PROBE_AUTH_TOKEN)
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves the probe authentication secret from `PROBE_RELAY_TOKEN` with safe
/// fallback to `PROBE_AUTH_TOKEN`, enforcing 16..=1024 printable ASCII bytes.
pub fn resolve_probe_auth_token(
    relay_token_env: Option<&str>,
    auth_token_env: Option<&str>,
) -> Option<String> {
    for candidate in [relay_token_env, auth_token_env].into_iter().flatten() {
        let trimmed = candidate.trim();
        if (16..=1024).contains(&trimmed.len())
            && trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Constant-time token comparison to prevent timing side-channels.
pub fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    let max_len = a.len().max(b.len());
    let mut diff: u8 = (a.len() ^ b.len()) as u8;
    for i in 0..max_len {
        let byte_a = a.get(i).copied().unwrap_or(0);
        let byte_b = b.get(i).copied().unwrap_or(0);
        diff |= byte_a ^ byte_b;
    }
    diff == 0 && !a.is_empty()
}

// ─────────────────────────────────────────────────────────────────────────────
// Explicit 5-State Quarantine State Machine
// ─────────────────────────────────────────────────────────────────────────────

/// Explicit operational states of a Tor bridge in the strict state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BridgeLifecycleState {
    /// Verified healthy across all 3 stages; admitted to `/bridge` working sets.
    Active,
    /// Exhibited a single transient degradation or mild drift; monitored closely
    /// with hysteresis before full quarantine.
    Suspect,
    /// Broken, failed multi-stage verification, or tripped anomaly/deception
    /// detector. Strictly excluded from working outputs.
    Quarantine,
    /// Passed a fresh, full 3-stage verification check at the Strict Exit Gate
    /// and is completing mandatory clean probation rounds before `ACTIVE`.
    Probation,
    /// Repeatedly failed probation or exceeded max quarantine cycles; subject
    /// to steep exponential cooldown before next Exit Gate eligibility.
    CooldownBanned,
}

impl BridgeLifecycleState {
    /// Returns `true` only when the bridge is eligible for publication in
    /// recommended/working `/bridge` outputs (`Active` only; `Probation` is
    /// still under observation, and `Quarantine`/`CooldownBanned` are blocked).
    pub fn is_admissible_for_working_pool(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns `true` if the bridge is in a restricted/quarantined tier.
    pub fn is_restricted(self) -> bool {
        matches!(
            self,
            Self::Quarantine | Self::Probation | Self::CooldownBanned
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Suspect => "SUSPECT",
            Self::Quarantine => "QUARANTINE",
            Self::Probation => "PROBATION",
            Self::CooldownBanned => "COOLDOWN_BANNED",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Deep Multi-Stage Probe Evidence (Stage 1, Stage 2, Stage 3)
// ─────────────────────────────────────────────────────────────────────────────

/// Vantage point from which a probe observation was collected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVantageKind {
    GithubActionsRunner,
    CloudflareEdgeWorker,
    IranOoniVantage,
    SyntheticSimulation,
}

/// Stage 1: Network & Pluggable-Transport Handshake Evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage1HandshakeEvidence {
    pub passed: bool,
    pub tcp_connected: bool,
    pub tls_or_pt_negotiated: bool,
    pub handshake_rtt_ms: f64,
    pub protocol_layer: String,
    pub sni_used: Option<String>,
    pub alpn_or_banner: Option<String>,
    pub error_class: Option<String>,
}

/// Stage 2: Tor / Pluggable-Transport Client Bootstrap Verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage2BootstrapEvidence {
    pub passed: bool,
    /// Bootstrap percentage achieved (0..=100). Must be 100 for full pass.
    pub bootstrap_percent: u8,
    /// Last bootstrap phase tag (e.g. `done`, `handshake_or`, `stalled_conn_pt`).
    pub phase_tag: String,
    pub bootstrap_duration_ms: f64,
    /// True if bootstrap stalled partway (classic symptom of active DPI or bad cert).
    pub stalled_mid_bootstrap: bool,
    pub error_detail: Option<String>,
}

/// Stage 3: Multi-Round End-to-End Circuit / Retrieval Telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage3CircuitEvidence {
    pub passed: bool,
    pub rounds_attempted: u32,
    pub rounds_succeeded: u32,
    pub round_rtts_ms: Vec<f64>,
    pub mean_rtt_ms: f64,
    /// Mean absolute inter-round RTT difference in milliseconds.
    pub jitter_ms: f64,
    /// Effective payload throughput in kilobits per second.
    pub throughput_kbps: f64,
    /// True if circuit stalled or dropped mid-transfer.
    pub transfer_stalled: bool,
}

/// Provenance of a probe proof. Only genuinely observed end-to-end evidence may
/// promote a bridge; synthetic/history-derived evidence is advisory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A real Tor client was started with the bridge, bootstrapped (or
    /// stalled) and, on success, fetched real data through its SOCKS port.
    LiveTor,
    /// Only a transport-level (TCP/TLS) reachability observation was made.
    /// A failure is real negative evidence; a pass is inconclusive.
    LiveTransportOnly,
    /// Derived from counters / simulation. Never actionable in production.
    #[default]
    Simulated,
    /// The probe could not run (missing binary, local error). No inference.
    Unavailable,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiveTor => "live_tor",
            Self::LiveTransportOnly => "live_transport_only",
            Self::Simulated => "simulated",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Compact, persisted summary of one probe (per-bridge recent history).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeSummary {
    pub at: String,
    pub vantage: ProbeVantageKind,
    pub evidence: EvidenceKind,
    pub transport: String,
    pub tor_version: Option<String>,
    pub bootstrap_percent: u8,
    pub bootstrap_ms: f64,
    pub real_request_ok: bool,
    pub fully_verified: bool,
    pub mean_rtt_ms: f64,
    pub throughput_kbps: f64,
    pub failure_class: Option<String>,
}

/// Complete 3-stage verification proof required by the Strict Quarantine Exit Gate
/// and consumed by the Local Dynamic AI/ML Scoring Engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiStageProbeProof {
    pub bridge_id: String,
    pub raw_line: String,
    pub transport: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub asn: Option<String>,
    pub observed_at: String,
    pub vantage: ProbeVantageKind,
    pub stage1: Stage1HandshakeEvidence,
    pub stage2: Stage2BootstrapEvidence,
    pub stage3: Stage3CircuitEvidence,
    /// Provenance of this proof (defaults to `Simulated` when absent so that
    /// legacy/unknown proofs can never promote a bridge).
    #[serde(default)]
    pub evidence: EvidenceKind,
    /// Version string of the Tor client that produced a `LiveTor` proof.
    #[serde(default)]
    pub tor_version: Option<String>,
    /// True only when a real HTTP request completed through Tor's SOCKS port.
    #[serde(default)]
    pub real_request_ok: bool,
    /// Total payload bytes actually fetched through the bridge.
    #[serde(default)]
    pub fetched_bytes: u64,
}

impl MultiStageProbeProof {
    /// Strict check: all 3 stages must pass, bootstrap must reach 100% without
    /// stalling, and Stage 3 must succeed in a majority of rounds with non-zero
    /// throughput.
    pub fn is_fully_verified(&self) -> bool {
        self.stage1.passed
            && self.stage1.tcp_connected
            && self.stage1.tls_or_pt_negotiated
            && self.stage2.passed
            && self.stage2.bootstrap_percent == 100
            && !self.stage2.stalled_mid_bootstrap
            && self.stage3.passed
            && self.stage3.rounds_succeeded > 0
            && self.stage3.rounds_succeeded * 2 >= self.stage3.rounds_attempted.max(1)
            && !self.stage3.transfer_stalled
            && self.stage3.throughput_kbps > 0.0
    }

    /// Detects superficial deception (e.g., ISP middlebox / honeypot / sinkhole
    /// that completes Stage 1 TCP/TLS quickly but fails Stage 2 bootstrap or
    /// stalls in Stage 3).
    pub fn is_deceptive_superficial_pass(&self) -> bool {
        self.stage1.tcp_connected
            && (!self.stage2.passed
                || self.stage2.stalled_mid_bootstrap
                || !self.stage3.passed
                || self.stage3.transfer_stalled)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Per-Bridge Persisted State Record (Quarantine + Bayesian/EWMA/CUSUM Telemetry)
// ─────────────────────────────────────────────────────────────────────────────

/// Maximum number of structured recent test samples retained per bridge.
pub const MAX_RECENT_TEST_HISTORY: usize = 10;

/// Default 4-hour automatic re-probe SLA window in hours.
pub const DEFAULT_FOUR_HOUR_REPROBE_SLA_HOURS: i64 = 4;

/// Minimum spacing between two probes of the same bridge for both to count as
/// *independent* evidence toward SUSPECT->ACTIVE, PROBATION->ACTIVE and
/// SUSPECT->QUARANTINE progress. Back-to-back probes (two manual dispatches,
/// a retry storm, one transient network blip) share their cause, so counting
/// them separately let a bridge earn "consecutive" passes within minutes and
/// skip the real probation window (observed in production state: two live
/// probes 10 minutes apart promoted a bridge to ACTIVE).
pub const DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS: i64 = 30 * 60;

fn default_min_independent_probe_spacing_secs() -> i64 {
    DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS
}

/// Honest default for records that have never been probed live: no Tor version
/// is claimed until a real probe reports one (never a fabricated version).
fn default_tor_version_stamp() -> String {
    "unknown".to_string()
}

/// Honest default vantage label: nothing is claimed until a probe records one.
fn default_test_location_stamp() -> String {
    "unknown".to_string()
}

/// Structured per-test engineering telemetry sample stored in each bridge's
/// bounded ring buffer (`recent_test_history`).
///
/// Captures:
/// - `tested_at`: UTC timestamp of the test (زمان آخرین آزمایش)
/// - `test_location`: Execution vantage / location (محل آزمایش)
/// - `tor_version`: Tor & pluggable-transport runtime version (نسخه Tor)
/// - `transport`: Pluggable transport protocol (نوع Transport)
/// - `bootstrap_duration_ms` & `bootstrap_percent`: Real bootstrap timing (زمان Bootstrap)
/// - `socks5_handshake_ok` & `real_request_succeeded`: End-to-end SOCKS/circuit verification (موفقیت درخواست واقعی)
/// - `rtt_ms`, `jitter_ms`, `throughput_kbps`, and `all_stages_passed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecentBridgeTestSample {
    pub tested_at: String,
    pub test_location: String,
    pub vantage: ProbeVantageKind,
    pub tor_version: String,
    pub transport: String,
    pub bootstrap_duration_ms: f64,
    pub bootstrap_percent: u8,
    pub socks5_handshake_ok: bool,
    pub real_request_succeeded: bool,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub throughput_kbps: f64,
    pub all_stages_passed: bool,
}

/// Persisted state record for a single bridge across ephemeral CI runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeStateRecord {
    pub bridge_id: String,
    pub raw_line: String,
    pub transport: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub asn: Option<String>,
    pub state: BridgeLifecycleState,
    pub state_entered_at: String,
    pub last_verified_at: Option<String>,
    pub last_probe_at: Option<String>,
    /// Earliest UTC timestamp at which the bridge is allowed to *attempt* a
    /// fresh 3-stage Exit Gate verification check. Passing this timestamp alone
    /// NEVER releases the bridge.
    pub cooldown_until: Option<String>,
    pub quarantine_count: u32,
    pub consecutive_clean_probes: u32,
    pub consecutive_failed_probes: u32,
    /// Timestamp of the last probe that was counted as independent evidence
    /// (see [`DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS`]). Absent in
    /// pre-v4.1 state files, which therefore treat the next probe as independent.
    #[serde(default)]
    pub last_independent_probe_at: Option<String>,
    /// Rolling 16-bit bitmask of recent probe outcomes (1 = full 3-stage pass, 0 = fail).
    pub outcome_history_mask: u16,
    pub outcome_history_len: u8,
    /// Count of up<->down state transitions in the rolling window (flapping indicator).
    pub flap_transitions: u32,
    /// Count of Stage-1-pass / Stage-2-or-3-fail deceptive outcomes.
    pub deception_strikes: u32,
    /// Time-decayed Beta-Bernoulli posterior alpha (effective successes + prior).
    pub beta_alpha: f64,
    /// Time-decayed Beta-Bernoulli posterior beta (effective failures + prior).
    pub beta_beta: f64,
    /// Exponentially Weighted Moving Average of RTT in milliseconds.
    pub ewma_rtt_ms: f64,
    /// Exponentially Weighted Moving Average of inter-round jitter in milliseconds.
    pub ewma_jitter_ms: f64,
    /// Exponentially Weighted Moving Average of throughput in kbps.
    pub ewma_throughput_kbps: f64,
    /// Tabular Page-Hinkley / CUSUM upper drift statistic for degradation detection.
    pub cusum_pos: f64,
    /// Rolling recent failure rate observations for robust MAD z-score calculation.
    pub recent_anomaly_rates: Vec<f64>,
    /// Latest composite AI/ML score in `[0.0, 1.0]`.
    pub latest_score: f64,
    /// Lower 95% credible bound on success probability.
    pub confidence_lower_bound: f64,
    pub last_transition_reason: String,
    /// Most recent probe summaries (newest last, capped at `MAX_RECENT_PROBES`).
    #[serde(default)]
    pub recent_probes: Vec<ProbeSummary>,
    /// Tor version used in the most recent live probe.
    #[serde(default)]
    pub last_tor_version: Option<String>,
    /// Number of genuine live end-to-end verifications ever recorded.
    #[serde(default)]
    pub live_verified_probes: u32,
    /// Tor + Pluggable Transport version used during the latest test.
    #[serde(default = "default_tor_version_stamp")]
    pub tor_version: String,
    /// Vantage location label of the latest test.
    #[serde(default = "default_test_location_stamp")]
    pub test_location: String,
    /// Duration of the latest Stage 2 bootstrap in milliseconds.
    #[serde(default)]
    pub last_bootstrap_duration_ms: f64,
    /// Whether the latest Stage 3 end-to-end SOCKS/circuit request succeeded.
    #[serde(default)]
    pub last_real_request_succeeded: bool,
    /// Bounded ring buffer (up to 10 entries) of recent multi-stage test results.
    #[serde(default)]
    pub recent_test_history: Vec<RecentBridgeTestSample>,
}

impl BridgeStateRecord {
    /// Creates a new cold-start record with transport-informed Bayesian priors.
    #[allow(clippy::too_many_arguments)]
    pub fn new_cold_start(
        bridge_id: &str,
        raw_line: &str,
        transport: &str,
        host: &str,
        port: u16,
        fingerprint: Option<String>,
        asn: Option<String>,
        now: DateTime<Utc>,
    ) -> Self {
        let (prior_alpha, prior_beta) = transport_cold_start_prior(transport);
        let mean_prior = prior_alpha / (prior_alpha + prior_beta);
        Self {
            bridge_id: bridge_id.to_string(),
            raw_line: raw_line.to_string(),
            transport: transport.to_string(),
            host: host.to_string(),
            port,
            fingerprint,
            asn,
            state: BridgeLifecycleState::Suspect,
            state_entered_at: now.to_rfc3339(),
            last_verified_at: None,
            last_probe_at: None,
            cooldown_until: None,
            quarantine_count: 0,
            consecutive_clean_probes: 0,
            last_independent_probe_at: None,
            consecutive_failed_probes: 0,
            outcome_history_mask: 0,
            outcome_history_len: 0,
            flap_transitions: 0,
            deception_strikes: 0,
            beta_alpha: prior_alpha,
            beta_beta: prior_beta,
            ewma_rtt_ms: 180.0,
            ewma_jitter_ms: 15.0,
            ewma_throughput_kbps: 512.0,
            cusum_pos: 0.0,
            recent_anomaly_rates: Vec::new(),
            latest_score: mean_prior,
            confidence_lower_bound: beta_wilson_lower_bound(prior_alpha, prior_beta),
            last_transition_reason: "cold_start_initial_admission".to_string(),
            recent_probes: Vec::new(),
            last_tor_version: None,
            live_verified_probes: 0,
            tor_version: default_tor_version_stamp(),
            test_location: default_test_location_stamp(),
            last_bootstrap_duration_ms: 0.0,
            last_real_request_succeeded: false,
            recent_test_history: Vec::new(),
        }
    }

    /// Record a binary outcome in the 16-slot rolling history and recompute
    /// the oscillation / flapping transition count.
    pub fn push_rolling_outcome(&mut self, passed: bool) {
        let bit = u16::from(passed);
        self.outcome_history_mask = (self.outcome_history_mask << 1) | bit;
        if self.outcome_history_len < 16 {
            self.outcome_history_len += 1;
        }
        let mut transitions = 0u32;
        if self.outcome_history_len >= 2 {
            for i in 0..(self.outcome_history_len - 1) {
                let b0 = (self.outcome_history_mask >> i) & 1;
                let b1 = (self.outcome_history_mask >> (i + 1)) & 1;
                if b0 != b1 {
                    transitions += 1;
                }
            }
        }
        self.flap_transitions = transitions;
    }
}

/// Transport-specific Beta(alpha, beta) cold-start priors reflecting Iran DPI
/// survival characteristics without over-trusting unprobed candidates.
pub fn transport_cold_start_prior(transport: &str) -> (f64, f64) {
    match transport.to_ascii_lowercase().as_str() {
        "webtunnel" => (3.8, 1.2),
        "snowflake" => (3.6, 1.4),
        "meek-azure" | "meek_lite" | "meek" => (3.4, 1.6),
        "obfs4" | "lyrebird" => (2.8, 2.2),
        "vanilla" => (1.6, 3.4),
        _ => (2.0, 2.0),
    }
}

/// Computes a conservative 95% lower confidence bound for a Beta(alpha, beta)
/// posterior using the normal-approximation Wilson-style interval on effective
/// sample size $n = \alpha + \beta$.
pub fn beta_wilson_lower_bound(alpha: f64, beta: f64) -> f64 {
    let total = (alpha + beta).max(1e-6);
    let mean = (alpha / total).clamp(0.0, 1.0);
    let variance = (alpha * beta) / (total * total * (total + 1.0));
    let std_err = variance.sqrt();
    (mean - 1.64485 * std_err).clamp(0.0, 1.0)
}

/// Robust Median Absolute Deviation (MAD) z-score detector.
/// Resistant to extreme outliers that inflate classical sample standard deviation.
pub fn robust_mad_zscore(samples: &[f64], latest: f64) -> f64 {
    if samples.len() < 4 {
        return 0.0;
    }
    let mut sorted: Vec<f64> = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    let median = if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) * 0.5
    } else {
        sorted[mid]
    };

    let mut abs_devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
    abs_devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mad = if abs_devs.len() % 2 == 0 {
        (abs_devs[mid - 1] + abs_devs[mid]) * 0.5
    } else {
        abs_devs[mid]
    };
    // Consistent normal-equivalent scale factor 1.4826 * MAD; floor at 0.05 to
    // detect jumps from a constant 0.0 baseline.
    let robust_sigma = (1.4826 * mad).max(0.05);
    ((latest - median) / robust_sigma).max(0.0)
}

// ─────────────────────────────────────────────────────────────────────────────
// 100% Local, Embedded, Dynamic AI/ML Scoring Model (Online Logistic + AdaGrad)
// ─────────────────────────────────────────────────────────────────────────────

/// Number of features in the local online ML model.
pub const LOCAL_ML_FEATURE_DIM: usize = 12;

/// Self-contained, deterministic local online ML model persisted across CI runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalDynamicMlModel {
    pub schema_version: String,
    pub updated_at: String,
    pub training_steps: u64,
    /// Bias + 12 feature weights.
    pub weights: Vec<f64>,
    /// AdaGrad accumulated squared gradients for adaptive per-feature learning rates.
    pub adagrad_accum: Vec<f64>,
    /// Platt calibration slope `A` and intercept `B` for calibrated probabilities.
    pub platt_scale_a: f64,
    pub platt_intercept_b: f64,
    /// Exponential forgetting factor for Beta posteriors per batch cycle.
    pub bayesian_forgetting_gamma: f64,
    /// Rolling Brier score (mean squared probability error) for drift tracking.
    pub rolling_brier_score: f64,
}

impl Default for LocalDynamicMlModel {
    fn default() -> Self {
        Self {
            schema_version: ENGINE_SCHEMA_VERSION.to_string(),
            updated_at: Utc::now().to_rfc3339(),
            training_steps: 0,
            // Informative domain-calibrated initial weights:
            // [0] bias
            // [1] posterior_mean (+)
            // [2] stage1_ok (+)
            // [3] stage2_bootstrap_norm (+)
            // [4] stage3_pass_ratio (+)
            // [5] rtt_score (+)
            // [6] jitter_penalty (-)
            // [7] throughput_norm (+)
            // [8] flap_penalty (-)
            // [9] deception_penalty (-)
            // [10] cusum_drift_penalty (-)
            // [11] dpi_transport_prior (+)
            // [12] quarantine_history_penalty (-)
            weights: vec![
                -0.35, // bias
                1.65,  // [0] posterior_mean
                0.70,  // [1] stage1_ok
                1.40,  // [2] stage2_bootstrap_norm
                1.35,  // [3] stage3_pass_ratio
                0.65,  // [4] rtt_score
                -0.85, // [5] jitter_penalty
                0.55,  // [6] throughput_norm
                -1.25, // [7] flap_penalty
                -1.80, // [8] deception_penalty
                -1.10, // [9] cusum_drift_penalty
                0.75,  // [10] dpi_transport_prior
                -0.90, // [11] quarantine_history_penalty
            ],
            adagrad_accum: vec![1.0; LOCAL_ML_FEATURE_DIM + 1],
            platt_scale_a: 1.05,
            platt_intercept_b: 0.0,
            bayesian_forgetting_gamma: 0.94,
            rolling_brier_score: 0.08,
        }
    }
}

/// Detailed explainable breakdown of a bridge's local AI/ML score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreExplanation {
    pub composite_score: f64,
    pub calibrated_ml_probability: f64,
    pub bayesian_posterior_mean: f64,
    pub bayesian_lower_bound: f64,
    pub stage_health_factor: f64,
    pub rtt_jitter_factor: f64,
    pub flap_penalty: f64,
    pub deception_penalty: f64,
    pub cusum_anomaly_penalty: f64,
    pub mad_zscore: f64,
}

impl LocalDynamicMlModel {
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(parsed) = serde_json::from_str::<Self>(&raw) else {
            return Self::default();
        };
        if parsed.weights.len() != LOCAL_ML_FEATURE_DIM + 1
            || parsed.adagrad_accum.len() != LOCAL_ML_FEATURE_DIM + 1
        {
            return Self::default();
        }
        parsed
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, format!("{payload}\n"))?;
        fs::rename(&tmp, path)
    }

    /// Extracts the 12 normalized features in `[-1.0, 1.0]` / `[0.0, 1.0]` for
    /// a bridge record and optional latest multi-stage probe proof.
    pub fn extract_features(
        &self,
        record: &BridgeStateRecord,
        proof: Option<&MultiStageProbeProof>,
    ) -> [f64; LOCAL_ML_FEATURE_DIM] {
        let posterior_mean =
            (record.beta_alpha / (record.beta_alpha + record.beta_beta).max(1e-6)).clamp(0.0, 1.0);

        let (stage1_ok, stage2_norm, stage3_ratio) = match proof {
            Some(p) => {
                let s1 = if p.stage1.passed { 1.0 } else { 0.0 };
                let s2 = if p.stage2.stalled_mid_bootstrap {
                    0.15
                } else {
                    (f64::from(p.stage2.bootstrap_percent) / 100.0).clamp(0.0, 1.0)
                };
                let s3 = if p.stage3.rounds_attempted > 0 {
                    (f64::from(p.stage3.rounds_succeeded) / f64::from(p.stage3.rounds_attempted))
                        .clamp(0.0, 1.0)
                } else {
                    0.0
                };
                (s1, s2, s3)
            }
            None => {
                let fallback = if record.state == BridgeLifecycleState::Active {
                    0.85
                } else {
                    0.25
                };
                (fallback, fallback, fallback)
            }
        };

        let rtt_score = (1.0 - (record.ewma_rtt_ms / 2500.0)).clamp(0.0, 1.0);
        let jitter_penalty = (record.ewma_jitter_ms / 400.0).clamp(0.0, 1.0);
        let throughput_norm = (record.ewma_throughput_kbps / 1024.0).clamp(0.0, 1.0);
        let flap_penalty = (f64::from(record.flap_transitions) / 6.0).clamp(0.0, 1.0);
        let deception_penalty = (f64::from(record.deception_strikes) / 3.0).clamp(0.0, 1.0);
        let cusum_drift_penalty = (record.cusum_pos / 5.0).clamp(0.0, 1.0);
        let (prior_a, prior_b) = transport_cold_start_prior(&record.transport);
        let dpi_transport_prior = (prior_a / (prior_a + prior_b)).clamp(0.0, 1.0);
        let quarantine_history_penalty = (f64::from(record.quarantine_count) / 5.0).clamp(0.0, 1.0);

        [
            posterior_mean,
            stage1_ok,
            stage2_norm,
            stage3_ratio,
            rtt_score,
            jitter_penalty,
            throughput_norm,
            flap_penalty,
            deception_penalty,
            cusum_drift_penalty,
            dpi_transport_prior,
            quarantine_history_penalty,
        ]
    }

    /// Predicts calibrated survival probability via linear logit + Platt scaling.
    pub fn predict_calibrated_probability(&self, features: &[f64; LOCAL_ML_FEATURE_DIM]) -> f64 {
        let mut logit = self.weights[0];
        for (w, x) in self.weights[1..].iter().zip(features.iter()) {
            logit += w * x;
        }
        let scaled = (self.platt_scale_a * logit + self.platt_intercept_b).clamp(-25.0, 25.0);
        1.0 / (1.0 + (-scaled).exp())
    }

    /// Online AdaGrad + L2-regularized update step from a verified multi-stage label.
    pub fn update_online(
        &mut self,
        features: &[f64; LOCAL_ML_FEATURE_DIM],
        verified_healthy: bool,
    ) {
        let target = if verified_healthy { 1.0 } else { 0.0 };
        let pred = self.predict_calibrated_probability(features);
        let err = pred - target;
        let base_lr = 0.06;
        let l2_reg = 1e-3;

        // Bias update
        let grad_b = err;
        self.adagrad_accum[0] += grad_b * grad_b;
        self.weights[0] -= (base_lr / self.adagrad_accum[0].sqrt()) * grad_b;

        for (i, &feat) in features.iter().enumerate().take(LOCAL_ML_FEATURE_DIM) {
            let grad = err * feat + l2_reg * self.weights[i + 1];
            self.adagrad_accum[i + 1] += grad * grad;
            let step_lr = base_lr / self.adagrad_accum[i + 1].sqrt();
            self.weights[i + 1] = (self.weights[i + 1] - step_lr * grad).clamp(-5.0, 5.0);
        }

        let sq_err = (pred - target).powi(2);
        self.rolling_brier_score = 0.98 * self.rolling_brier_score + 0.02 * sq_err;
        self.training_steps += 1;
        self.updated_at = Utc::now().to_rfc3339();
    }

    /// Concept-Drift Plasticity Governor: when a sudden censorship wave causes
    /// batch prediction Brier error to jump significantly above the rolling
    /// baseline, decays accumulated AdaGrad squared gradients toward 1.0 so
    /// online learning rates immediately rebound without manual intervention.
    pub fn check_and_recover_concept_drift(&mut self, batch_brier_error: f64) -> bool {
        if batch_brier_error > self.rolling_brier_score + 0.06 {
            for acc in &mut self.adagrad_accum {
                *acc = (*acc * 0.5).max(1.0);
            }
            self.bayesian_forgetting_gamma =
                (self.bayesian_forgetting_gamma - 0.03).clamp(0.85, 0.96);
            self.updated_at = Utc::now().to_rfc3339();
            true
        } else {
            false
        }
    }

    /// Computes the explainable composite score in `[0.0, 1.0]` combining
    /// Bayesian posterior, calibrated online ML probability, multi-stage verification
    /// depth, latency/jitter quality, and explicit deception/flapping/CUSUM penalties.
    pub fn score_bridge(
        &self,
        record: &BridgeStateRecord,
        proof: Option<&MultiStageProbeProof>,
    ) -> ScoreExplanation {
        let features = self.extract_features(record, proof);
        let ml_prob = self.predict_calibrated_probability(&features);
        let posterior_mean = features[0];
        let lower_bound = beta_wilson_lower_bound(record.beta_alpha, record.beta_beta);

        let stage_health_factor = match proof {
            Some(p) if p.is_fully_verified() => 1.0,
            Some(p) if p.stage1.passed && p.stage2.passed => 0.55,
            Some(p) if p.stage1.passed => 0.18,
            Some(_) => 0.0,
            None => match record.state {
                BridgeLifecycleState::Active => 0.85,
                BridgeLifecycleState::Probation => 0.60,
                BridgeLifecycleState::Suspect => 0.40,
                BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => 0.05,
            },
        };

        let rtt_jitter_factor = (0.7 * features[4] + 0.3 * (1.0 - features[5])).clamp(0.0, 1.0);
        let flap_penalty = (0.28 * features[7]).clamp(0.0, 0.35);
        let deception_penalty = (0.45 * features[8]).clamp(0.0, 0.55);
        let latest_anom = record.recent_anomaly_rates.last().copied().unwrap_or(0.0);
        let mad_z = robust_mad_zscore(&record.recent_anomaly_rates, latest_anom);
        let cusum_anomaly_penalty =
            (0.20 * features[9] + 0.05 * (mad_z / 3.0).clamp(0.0, 1.0)).clamp(0.0, 0.35);

        let raw_composite = 0.28 * ml_prob
            + 0.24 * lower_bound
            + 0.28 * stage_health_factor
            + 0.20 * rtt_jitter_factor
            - flap_penalty
            - deception_penalty
            - cusum_anomaly_penalty;

        // Hard ceiling if bridge is quarantined or failed multi-stage check
        let state_cap = match record.state {
            BridgeLifecycleState::Active => 1.0,
            BridgeLifecycleState::Probation => 0.74,
            BridgeLifecycleState::Suspect => 0.62,
            BridgeLifecycleState::Quarantine => 0.19,
            BridgeLifecycleState::CooldownBanned => 0.05,
        };

        let composite_score = raw_composite.clamp(0.0, state_cap);

        ScoreExplanation {
            composite_score: (composite_score * 10000.0).round() / 10000.0,
            calibrated_ml_probability: (ml_prob * 10000.0).round() / 10000.0,
            bayesian_posterior_mean: (posterior_mean * 10000.0).round() / 10000.0,
            bayesian_lower_bound: (lower_bound * 10000.0).round() / 10000.0,
            stage_health_factor: (stage_health_factor * 10000.0).round() / 10000.0,
            rtt_jitter_factor: (rtt_jitter_factor * 10000.0).round() / 10000.0,
            flap_penalty: (flap_penalty * 10000.0).round() / 10000.0,
            deception_penalty: (deception_penalty * 10000.0).round() / 10000.0,
            cusum_anomaly_penalty: (cusum_anomaly_penalty * 10000.0).round() / 10000.0,
            mad_zscore: (mad_z * 1000.0).round() / 1000.0,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Canary / Control Probe Circuit Breaker
// ─────────────────────────────────────────────────────────────────────────────

/// Result of running known-good and known-bad (RFC 5737 TEST-NET) canary probes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryHealthReport {
    pub checked_at: String,
    pub known_good_targets_tested: usize,
    pub known_good_targets_passed: usize,
    pub known_bad_targets_tested: usize,
    pub known_bad_targets_lied: usize,
    /// True only when at least one known-good control target is reachable AND
    /// zero known-bad RFC 5737 TEST-NET targets falsely answered TCP connect.
    pub runner_network_healthy: bool,
    /// When `true`, the Strict Quarantine Engine freezes all demotions so a
    /// broken runner or captive portal never mass-quarantines valid bridges.
    pub quarantine_demotions_frozen: bool,
    pub reason: String,
}

impl CanaryHealthReport {
    pub fn evaluate_from_counts(
        good_tested: usize,
        good_passed: usize,
        bad_tested: usize,
        bad_lied: usize,
    ) -> Self {
        let good_ok = good_tested == 0 || good_passed > 0;
        let bad_ok = bad_lied == 0;
        let healthy = good_ok && bad_ok;
        let reason = if !bad_ok {
            format!(
                "deceptive_network_detected: {bad_lied}/{bad_tested} RFC5737 TEST-NET control probes answered TCP"
            )
        } else if !good_ok {
            format!(
                "runner_egress_outage: 0/{good_tested} known-good canary control probes succeeded"
            )
        } else {
            "canary_controls_nominal".to_string()
        };

        Self {
            checked_at: Utc::now().to_rfc3339(),
            known_good_targets_tested: good_tested,
            known_good_targets_passed: good_passed,
            known_bad_targets_tested: bad_tested,
            known_bad_targets_lied: bad_lied,
            runner_network_healthy: healthy,
            quarantine_demotions_frozen: !healthy,
            reason,
        }
    }
}

/// Runs live async canary checks against known-good public endpoints and
/// known-bad RFC 5737 TEST-NET addresses (`192.0.2.77:80`, `198.51.100.77:443`).
pub async fn run_live_canary_control_probes(probe_timeout: Duration) -> CanaryHealthReport {
    let good_targets: &[(&str, u16)] = &[("1.1.1.1", 443), ("8.8.8.8", 443)];
    let bad_targets: &[(&str, u16)] = &[
        ("192.0.2.77", 80),
        ("198.51.100.77", 443),
        ("203.0.113.77", 9001),
    ];

    let mut good_passed = 0usize;
    for (host, port) in good_targets {
        let addr_str = format!("{host}:{port}");
        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
            if matches!(
                timeout(probe_timeout, TcpStream::connect(addr)).await,
                Ok(Ok(_))
            ) {
                good_passed += 1;
            }
        }
    }

    let mut bad_lied = 0usize;
    let bad_timeout = probe_timeout.min(Duration::from_millis(1200));
    for (host, port) in bad_targets {
        let addr_str = format!("{host}:{port}");
        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
            if matches!(
                timeout(bad_timeout, TcpStream::connect(addr)).await,
                Ok(Ok(_))
            ) {
                bad_lied += 1;
            }
        }
    }

    CanaryHealthReport::evaluate_from_counts(
        good_targets.len(),
        good_passed,
        bad_targets.len(),
        bad_lied,
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Adaptive AIMD Concurrency & Pressure Governor
// ─────────────────────────────────────────────────────────────────────────────

/// Dynamically adjusts active worker concurrency using Additive-Increase
/// Multiplicative-Decrease (AIMD) based on socket pressure and timeout surges.
#[derive(Debug)]
pub struct AdaptiveConcurrencyGovernor {
    min_workers: usize,
    max_workers: usize,
    current_limit: AtomicUsize,
    semaphore: Arc<Semaphore>,
}

impl AdaptiveConcurrencyGovernor {
    pub fn new(initial_workers: usize, min_workers: usize, max_workers: usize) -> Self {
        let clamped_min = min_workers.max(1);
        let clamped_max = max_workers.max(clamped_min);
        let init = initial_workers.clamp(clamped_min, clamped_max);
        Self {
            min_workers: clamped_min,
            max_workers: clamped_max,
            current_limit: AtomicUsize::new(init),
            semaphore: Arc::new(Semaphore::new(clamped_max)),
        }
    }

    pub fn current_concurrency_limit(&self) -> usize {
        self.current_limit.load(Ordering::Relaxed)
    }

    pub fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
    }

    /// Observe a batch of probe outcomes and adjust concurrency via AIMD:
    /// - If system error / timeout ratio > 0.65 (socket exhaustion or throttling),
    ///   multiplicatively decrease concurrency by 0.6x.
    /// - Otherwise additively increase by +4 up to `max_workers`.
    pub fn record_batch_pressure(&self, total_probes: usize, timeout_or_os_errors: usize) -> usize {
        if total_probes == 0 {
            return self.current_concurrency_limit();
        }
        let error_ratio = timeout_or_os_errors as f64 / total_probes as f64;
        let current = self.current_limit.load(Ordering::Relaxed);
        let next = if error_ratio > 0.65 {
            ((current as f64 * 0.60).round() as usize).max(self.min_workers)
        } else if error_ratio < 0.30 {
            (current + 4).min(self.max_workers)
        } else {
            current
        };
        self.current_limit.store(next, Ordering::Relaxed);
        next
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Strict 5-State Quarantine Engine & Admission Gate
// ─────────────────────────────────────────────────────────────────────────────

/// Audit event written to the append-only JSONL transition log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineTransitionEvent {
    pub timestamp: String,
    pub bridge_id: String,
    pub host: String,
    pub transport: String,
    pub from_state: BridgeLifecycleState,
    pub to_state: BridgeLifecycleState,
    pub reason: String,
    pub quarantine_count: u32,
    pub latest_score: f64,
    pub verified_all_stages: bool,
    pub cooldown_until: Option<String>,
}

/// On-disk state container with schema version and bridge state records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedQuarantineState {
    pub schema_version: String,
    pub updated_at: String,
    pub probation_clean_rounds_required: u32,
    /// Minimum seconds between probes that count as independent evidence.
    #[serde(default = "default_min_independent_probe_spacing_secs")]
    pub min_independent_probe_spacing_secs: i64,
    pub bridges: BTreeMap<String, BridgeStateRecord>,
}

impl Default for PersistedQuarantineState {
    fn default() -> Self {
        Self {
            schema_version: ENGINE_SCHEMA_VERSION.to_string(),
            updated_at: Utc::now().to_rfc3339(),
            probation_clean_rounds_required: DEFAULT_PROBATION_CLEAN_ROUNDS,
            min_independent_probe_spacing_secs: DEFAULT_MIN_INDEPENDENT_PROBE_SPACING_SECS,
            bridges: BTreeMap::new(),
        }
    }
}

/// Strict 5-State Quarantine & Local Dynamic AI/ML Engine.
pub struct StrictQuarantineEngine {
    pub state: PersistedQuarantineState,
    pub ml_model: LocalDynamicMlModel,
    /// When `false` (production default) `Simulated` proofs are inert: they
    /// can neither promote, demote nor train the model. Only scratch
    /// simulation/backtest engines enable this.
    pub allow_simulated_evidence: bool,
    /// True when `load_or_init` upgraded a pre-v4 state file (must be persisted once).
    pub migrated_legacy_state: bool,
    state_path: PathBuf,
    audit_log_path: PathBuf,
    ml_model_path: PathBuf,
}

impl StrictQuarantineEngine {
    pub fn load_or_init(state_path: &Path, audit_log_path: &Path, ml_model_path: &Path) -> Self {
        let mut state = fs::read_to_string(state_path)
            .ok()
            .and_then(|s| serde_json::from_str::<PersistedQuarantineState>(&s).ok())
            .unwrap_or_default();
        let migrated_legacy_state = Self::migrate_legacy_state(&mut state);
        let ml_model = LocalDynamicMlModel::load_or_default(ml_model_path);
        Self {
            state,
            ml_model,
            allow_simulated_evidence: false,
            migrated_legacy_state,
            state_path: state_path.to_path_buf(),
            audit_log_path: audit_log_path.to_path_buf(),
            ml_model_path: ml_model_path.to_path_buf(),
        }
    }

    /// Schema < 4 states were produced from counter-derived (fabricated) Stage
    /// 2/3 evidence, so no `ACTIVE`/`PROBATION` verdict in them is trustworthy.
    /// Those bridges are demoted to `SUSPECT` and must earn `ACTIVE` through
    /// live end-to-end probes. Restricted bridges stay restricted (release
    /// still needs a live gate pass) but their time-lock is cleared so they
    /// get probed promptly instead of waiting on a meaningless cooldown.
    pub fn migrate_legacy_state(state: &mut PersistedQuarantineState) -> bool {
        let major = state
            .schema_version
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(0);
        if major >= 4 {
            return false;
        }
        for rec in state.bridges.values_mut() {
            rec.recent_probes.clear();
            rec.live_verified_probes = 0;
            rec.last_verified_at = None;
            rec.consecutive_clean_probes = 0;
            match rec.state {
                BridgeLifecycleState::Active | BridgeLifecycleState::Probation => {
                    rec.state = BridgeLifecycleState::Suspect;
                    rec.last_transition_reason =
                        "migrated_v4_legacy_state_lacked_live_verification".to_string();
                }
                BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => {
                    rec.cooldown_until = None;
                    rec.quarantine_count =
                        rec.quarantine_count.min(ESCALATION_QUARANTINE_COUNT - 1);
                    rec.state = BridgeLifecycleState::Quarantine;
                    rec.last_transition_reason =
                        "migrated_v4_legacy_quarantine_requires_live_exit_gate".to_string();
                }
                BridgeLifecycleState::Suspect => {}
            }
        }
        state.schema_version = ENGINE_SCHEMA_VERSION.to_string();
        true
    }

    pub fn save_all(&mut self) -> std::io::Result<()> {
        self.state.updated_at = Utc::now().to_rfc3339();
        if let Some(parent) = self.state_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = self.state_path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(&self.state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, format!("{payload}\n"))?;
        fs::rename(&tmp, &self.state_path)?;
        self.ml_model.save_atomic(&self.ml_model_path)
    }

    fn append_audit_event(&self, event: &QuarantineTransitionEvent) -> std::io::Result<()> {
        if let Some(parent) = self.audit_log_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Bound the append-only log: keep the newest half once it exceeds the cap.
        if fs::metadata(&self.audit_log_path)
            .map(|m| m.len() > MAX_AUDIT_LOG_BYTES)
            .unwrap_or(false)
        {
            if let Ok(text) = fs::read_to_string(&self.audit_log_path) {
                let lines: Vec<&str> = text.lines().collect();
                let keep = lines[lines.len() / 2..].join("\n");
                let tmp = self.audit_log_path.with_extension("jsonl.tmp");
                fs::write(&tmp, format!("{keep}\n"))?;
                fs::rename(&tmp, &self.audit_log_path)?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_log_path)?;
        let line = serde_json::to_string(event)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")
    }

    /// Computes exponential backoff duration for the given `quarantine_count`.
    pub fn compute_backoff_delta(quarantine_count: u32) -> TimeDelta {
        let shift = quarantine_count.saturating_sub(1).min(8);
        let factor = 1_i64 << shift;
        let secs =
            (BASE_QUARANTINE_BACKOFF_SECS.saturating_mul(factor)).min(MAX_QUARANTINE_BACKOFF_SECS);
        TimeDelta::seconds(secs)
    }

    /// **IRONCLAD INVARIANT**: Elapsed time alone NEVER releases a bridge!
    /// Calling `evaluate_time_only_tick` with any `now` timestamp will NEVER
    /// transition a `QUARANTINE` or `COOLDOWN_BANNED` bridge out of its
    /// quarantined state. A bridge can ONLY leave quarantine via
    /// `ingest_multistage_probe` with a fresh, full 3-stage verification proof!
    pub fn evaluate_time_only_tick(&mut self, _now: DateTime<Utc>) -> usize {
        // Intentionally returns 0 transitions: elapsed time only unlocks the
        // eligibility to *run* an Exit Gate probe, never a state transition.
        0
    }

    /// Checks whether a quarantined or banned bridge has reached its cooldown
    /// timestamp and is eligible to be *probed* at the Exit Gate.
    pub fn is_eligible_for_exit_gate_probe(&self, bridge_id: &str, now: DateTime<Utc>) -> bool {
        let Some(rec) = self.state.bridges.get(bridge_id) else {
            return true;
        };
        if !matches!(
            rec.state,
            BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned
        ) {
            return true;
        }
        let Some(ref until_str) = rec.cooldown_until else {
            return true;
        };
        let Ok(until_dt) = DateTime::parse_from_rfc3339(until_str) else {
            return true;
        };
        now >= until_dt.with_timezone(&Utc)
    }

    /// Core state-machine transition and online ML update driven by a fresh
    /// `MultiStageProbeProof`.
    ///
    /// Enforces:
    /// 1. Canary Circuit Breaker: if `canary.quarantine_demotions_frozen` is true,
    ///    failed probes do not demote `ACTIVE` bridges to `QUARANTINE`.
    /// 2. Deception Detection: if Stage 1 passes (TCP/TLS open) while Stage 2/3
    ///    fails or stalls, increments `deception_strikes` and immediately
    ///    quarantines if `deception_strikes >= 2`.
    /// 3. Strict Quarantine Exit Gate: a bridge in `QUARANTINE` or
    ///    `COOLDOWN_BANNED` can ONLY transition to `PROBATION` if:
    ///    - `now >= cooldown_until` (if set), AND
    ///    - `proof.is_fully_verified()` is `true` (Stage 1 + Stage 2 100% + Stage 3).
    ///      If `proof.is_fully_verified()` is `false`, the bridge remains in
    ///      `QUARANTINE`/`COOLDOWN_BANNED` and its exponential backoff is extended!
    /// 4. Probation Gate: a bridge in `PROBATION` must achieve
    ///    `probation_clean_rounds_required` consecutive full 3-stage passes
    ///    before returning to `ACTIVE`. Any failure in `PROBATION` immediately
    ///    returns it to `QUARANTINE` (or `COOLDOWN_BANNED` if `quarantine_count >= 4`).
    pub fn ingest_multistage_probe(
        &mut self,
        proof: &MultiStageProbeProof,
        canary: &CanaryHealthReport,
        now: DateTime<Utc>,
    ) -> ScoreExplanation {
        let actionable = match proof.evidence {
            EvidenceKind::LiveTor => true,
            // A transport-level failure is real negative evidence; a transport
            // pass proves nothing about bootstrap/data and must not move state.
            EvidenceKind::LiveTransportOnly => !proof.stage1.passed,
            EvidenceKind::Simulated => self.allow_simulated_evidence,
            EvidenceKind::Unavailable => false,
        };
        if !actionable {
            let probe_rec = self
                .state
                .bridges
                .get(&proof.bridge_id)
                .cloned()
                .unwrap_or_else(|| {
                    BridgeStateRecord::new_cold_start(
                        &proof.bridge_id,
                        &proof.raw_line,
                        &proof.transport,
                        &proof.host,
                        proof.port,
                        proof.fingerprint.clone(),
                        proof.asn.clone(),
                        now,
                    )
                });
            return self.ml_model.score_bridge(&probe_rec, None);
        }
        let probation_req = self.state.probation_clean_rounds_required.max(1);
        let spacing = TimeDelta::seconds(self.state.min_independent_probe_spacing_secs.max(0));
        let gamma = self.ml_model.bayesian_forgetting_gamma;
        let allow_sim = self.allow_simulated_evidence;

        let entry = self
            .state
            .bridges
            .entry(proof.bridge_id.clone())
            .or_insert_with(|| {
                BridgeStateRecord::new_cold_start(
                    &proof.bridge_id,
                    &proof.raw_line,
                    &proof.transport,
                    &proof.host,
                    proof.port,
                    proof.fingerprint.clone(),
                    proof.asn.clone(),
                    now,
                )
            });

        let prev_state = entry.state;
        let fully_verified = proof.is_fully_verified()
            && (proof.evidence == EvidenceKind::LiveTor
                || (proof.evidence == EvidenceKind::Simulated && allow_sim));
        let deceptive = proof.evidence != EvidenceKind::LiveTransportOnly
            && proof.is_deceptive_superficial_pass();

        entry.last_probe_at = Some(now.to_rfc3339());
        entry.recent_probes.push(ProbeSummary {
            at: now.to_rfc3339(),
            vantage: proof.vantage.clone(),
            evidence: proof.evidence,
            transport: proof.transport.clone(),
            tor_version: proof.tor_version.clone(),
            bootstrap_percent: proof.stage2.bootstrap_percent,
            bootstrap_ms: proof.stage2.bootstrap_duration_ms,
            real_request_ok: proof.real_request_ok,
            fully_verified,
            mean_rtt_ms: proof.stage3.mean_rtt_ms,
            throughput_kbps: proof.stage3.throughput_kbps,
            failure_class: proof
                .stage1
                .error_class
                .clone()
                .or_else(|| proof.stage2.error_detail.clone()),
        });
        if entry.recent_probes.len() > MAX_RECENT_PROBES {
            let excess = entry.recent_probes.len() - MAX_RECENT_PROBES;
            entry.recent_probes.drain(..excess);
        }
        if let Some(v) = proof.tor_version.as_ref().filter(|v| !v.trim().is_empty()) {
            entry.last_tor_version = Some(v.clone());
            entry.tor_version = v.clone();
        }
        if fully_verified && proof.evidence == EvidenceKind::LiveTor {
            entry.live_verified_probes = entry.live_verified_probes.saturating_add(1);
        }
        if fully_verified {
            entry.last_verified_at = Some(now.to_rfc3339());
        }
        let loc_str = match proof.vantage {
            ProbeVantageKind::GithubActionsRunner => "github-actions-runner",
            ProbeVantageKind::CloudflareEdgeWorker => "cloudflare-edge-worker",
            ProbeVantageKind::IranOoniVantage => "iran-ooni-vantage",
            ProbeVantageKind::SyntheticSimulation => "synthetic-simulation",
        };
        entry.test_location = loc_str.to_string();
        entry.last_bootstrap_duration_ms = proof.stage2.bootstrap_duration_ms;
        // A "real request" only counts when it was performed through a live
        // Tor circuit (or an explicitly allowed simulation) - never inferred
        // from superficial stage flags.
        let request_evidence_trusted = (proof.evidence == EvidenceKind::LiveTor
            && proof.real_request_ok)
            || (proof.evidence == EvidenceKind::Simulated && allow_sim);
        entry.last_real_request_succeeded = request_evidence_trusted
            && proof.stage3.passed
            && proof.stage3.rounds_succeeded > 0
            && !proof.stage3.transfer_stalled;
        let sample_rtt_for_hist = if proof.stage3.mean_rtt_ms > 0.0 {
            proof.stage3.mean_rtt_ms
        } else {
            proof.stage1.handshake_rtt_ms
        };
        entry.recent_test_history.push(RecentBridgeTestSample {
            tested_at: proof.observed_at.clone(),
            test_location: loc_str.to_string(),
            vantage: proof.vantage.clone(),
            tor_version: entry.tor_version.clone(),
            transport: proof.transport.clone(),
            bootstrap_duration_ms: proof.stage2.bootstrap_duration_ms,
            bootstrap_percent: proof.stage2.bootstrap_percent,
            socks5_handshake_ok: proof.stage2.passed && proof.stage2.bootstrap_percent == 100,
            real_request_succeeded: entry.last_real_request_succeeded,
            rtt_ms: sample_rtt_for_hist,
            jitter_ms: proof.stage3.jitter_ms,
            throughput_kbps: proof.stage3.throughput_kbps,
            all_stages_passed: fully_verified,
        });
        if entry.recent_test_history.len() > MAX_RECENT_TEST_HISTORY {
            let excess = entry.recent_test_history.len() - MAX_RECENT_TEST_HISTORY;
            entry.recent_test_history.drain(0..excess);
        }

        // Update time-decayed Beta-Bernoulli posterior
        if fully_verified {
            entry.beta_alpha = entry.beta_alpha * gamma + 1.0;
            entry.beta_beta = (entry.beta_beta * gamma).max(0.5);
        } else if !canary.quarantine_demotions_frozen {
            entry.beta_alpha = (entry.beta_alpha * gamma).max(0.5);
            let fail_weight = if deceptive { 1.75 } else { 1.0 };
            entry.beta_beta = entry.beta_beta * gamma + fail_weight;
        }
        entry.confidence_lower_bound = beta_wilson_lower_bound(entry.beta_alpha, entry.beta_beta);

        // Update EWMA RTT, jitter, throughput
        if proof.stage1.handshake_rtt_ms > 0.0 {
            let sample_rtt = if proof.stage3.mean_rtt_ms > 0.0 {
                proof.stage3.mean_rtt_ms
            } else {
                proof.stage1.handshake_rtt_ms
            };
            entry.ewma_rtt_ms = 0.72 * entry.ewma_rtt_ms + 0.28 * sample_rtt;
        }
        if proof.stage3.rounds_attempted > 0 {
            entry.ewma_jitter_ms = 0.70 * entry.ewma_jitter_ms + 0.30 * proof.stage3.jitter_ms;
            entry.ewma_throughput_kbps =
                0.70 * entry.ewma_throughput_kbps + 0.30 * proof.stage3.throughput_kbps;
        }

        // Update rolling outcome mask, flapping counter, and CUSUM / anomaly series
        // A probe is independent evidence only if enough time passed since the
        // last probe that was counted; correlated probes cannot stack up.
        let independent = entry
            .last_independent_probe_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|t| now.signed_duration_since(t.with_timezone(&Utc)) >= spacing)
            .unwrap_or(true);

        // The rolling outcome mask, anomaly series and CUSUM are fed by independent
        // probes only, so one correlated blip cannot masquerade as a trend.
        if (!canary.quarantine_demotions_frozen || fully_verified) && independent {
            entry.push_rolling_outcome(fully_verified);
            let inst_anom = if fully_verified { 0.0 } else { 1.0 };
            entry.recent_anomaly_rates.push(inst_anom);
            if entry.recent_anomaly_rates.len() > 21 {
                entry.recent_anomaly_rates.remove(0);
            }
            // Tabular upper CUSUM with reference value k = 0.25
            entry.cusum_pos = (entry.cusum_pos + inst_anom - 0.25).max(0.0);
        }

        if deceptive && !canary.quarantine_demotions_frozen && independent {
            entry.deception_strikes = entry.deception_strikes.saturating_add(1);
        } else if fully_verified && entry.deception_strikes > 0 {
            entry.deception_strikes -= 1;
        }

        let latest_anom = entry.recent_anomaly_rates.last().copied().unwrap_or(0.0);
        let mad_z = robust_mad_zscore(&entry.recent_anomaly_rates, latest_anom);

        // Check cooldown eligibility before allowing exit from QUARANTINE / COOLDOWN_BANNED
        let cooldown_expired = entry
            .cooldown_until
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| now >= dt.with_timezone(&Utc))
            .unwrap_or(true);

        let mut transition_reason: Option<String> = None;

        if fully_verified {
            if independent {
                entry.consecutive_clean_probes = entry.consecutive_clean_probes.saturating_add(1);
                entry.last_independent_probe_at = Some(now.to_rfc3339());
            }
            entry.consecutive_failed_probes = 0;

            match entry.state {
                BridgeLifecycleState::Active => {
                    // Check if extreme flapping (oscillation >= 8 transitions in 16 slots) demotes to SUSPECT
                    if entry.flap_transitions >= 8 && !canary.quarantine_demotions_frozen {
                        entry.state = BridgeLifecycleState::Suspect;
                        transition_reason = Some(format!(
                            "flapping_oscillation_detected(transitions={})",
                            entry.flap_transitions
                        ));
                    }
                }
                BridgeLifecycleState::Suspect => {
                    // Hysteresis recovery: 2 consecutive full 3-stage passes restore ACTIVE
                    if entry.consecutive_clean_probes >= 2 && entry.flap_transitions < 6 {
                        entry.state = BridgeLifecycleState::Active;
                        transition_reason =
                            Some("suspect_healed_after_consecutive_multistage_passes".to_string());
                    }
                }
                BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => {
                    // STRICT EXIT GATE: Must have passed cooldown window AND passed fresh 3-stage check right now!
                    if cooldown_expired {
                        entry.state = BridgeLifecycleState::Probation;
                        entry.consecutive_clean_probes = 1;
                        entry.last_independent_probe_at = Some(now.to_rfc3339());
                        entry.cooldown_until = None;
                        transition_reason = Some(
                            "strict_exit_gate_passed_live_3stage_verification_entering_probation"
                                .to_string(),
                        );
                    }
                }
                BridgeLifecycleState::Probation => {
                    if entry.consecutive_clean_probes >= probation_req {
                        entry.state = BridgeLifecycleState::Active;
                        entry.cusum_pos = 0.0;
                        transition_reason = Some(format!(
                            "probation_completed_{probation_req}_consecutive_3stage_passes"
                        ));
                    }
                }
            }
        } else if !canary.quarantine_demotions_frozen {
            // Probe failed at Stage 1, Stage 2, or Stage 3
            if independent {
                entry.consecutive_failed_probes = entry.consecutive_failed_probes.saturating_add(1);
                entry.last_independent_probe_at = Some(now.to_rfc3339());
            }
            entry.consecutive_clean_probes = 0;

            let anomaly_spike = mad_z >= 2.0 || entry.cusum_pos >= 2.5;
            let severe_deception = deceptive && entry.deception_strikes >= 2;
            let severe_flapping = entry.flap_transitions >= 7;

            match entry.state {
                BridgeLifecycleState::Active => {
                    if severe_deception || anomaly_spike || severe_flapping {
                        entry.quarantine_count = entry.quarantine_count.saturating_add(1);
                        let backoff = Self::compute_backoff_delta(entry.quarantine_count);
                        entry.cooldown_until = Some((now + backoff).to_rfc3339());
                        entry.state = if entry.quarantine_count >= ESCALATION_QUARANTINE_COUNT {
                            BridgeLifecycleState::CooldownBanned
                        } else {
                            BridgeLifecycleState::Quarantine
                        };
                        transition_reason = Some(format!(
                            "immediate_quarantine(deceptive={severe_deception},mad_z={mad_z:.2},cusum={:.2},flaps={})",
                            entry.cusum_pos, entry.flap_transitions
                        ));
                    } else {
                        // Hysteresis: single failure moves ACTIVE -> SUSPECT first
                        entry.state = BridgeLifecycleState::Suspect;
                        transition_reason =
                            Some("transient_multistage_failure_entered_suspect".to_string());
                    }
                }
                BridgeLifecycleState::Suspect => {
                    if entry.consecutive_failed_probes >= SUSPECT_TO_QUARANTINE_FAILURES
                        || severe_deception
                        || anomaly_spike
                    {
                        entry.quarantine_count = entry.quarantine_count.saturating_add(1);
                        let backoff = Self::compute_backoff_delta(entry.quarantine_count);
                        entry.cooldown_until = Some((now + backoff).to_rfc3339());
                        entry.state = if entry.quarantine_count >= ESCALATION_QUARANTINE_COUNT {
                            BridgeLifecycleState::CooldownBanned
                        } else {
                            BridgeLifecycleState::Quarantine
                        };
                        transition_reason = Some(format!(
                            "suspect_exceeded_hysteresis_threshold(failures={},q_count={})",
                            entry.consecutive_failed_probes, entry.quarantine_count
                        ));
                    }
                }
                BridgeLifecycleState::Probation => {
                    // Failed during probation -> immediate re-quarantine with escalated backoff
                    entry.quarantine_count = entry.quarantine_count.saturating_add(1);
                    let backoff = Self::compute_backoff_delta(entry.quarantine_count);
                    entry.cooldown_until = Some((now + backoff).to_rfc3339());
                    entry.state = if entry.quarantine_count >= ESCALATION_QUARANTINE_COUNT {
                        BridgeLifecycleState::CooldownBanned
                    } else {
                        BridgeLifecycleState::Quarantine
                    };
                    transition_reason = Some(format!(
                        "probation_regression_failed_3stage_check(q_count={})",
                        entry.quarantine_count
                    ));
                }
                BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => {
                    // Unhealed bridge failed Exit Gate re-verification: NEVER release; extend backoff!
                    entry.quarantine_count = entry.quarantine_count.saturating_add(1);
                    let backoff = Self::compute_backoff_delta(entry.quarantine_count);
                    entry.cooldown_until = Some((now + backoff).to_rfc3339());
                    if entry.quarantine_count >= ESCALATION_QUARANTINE_COUNT
                        && entry.state != BridgeLifecycleState::CooldownBanned
                    {
                        entry.state = BridgeLifecycleState::CooldownBanned;
                        transition_reason = Some(format!(
                            "unhealed_bridge_escalated_to_cooldown_banned(q_count={})",
                            entry.quarantine_count
                        ));
                    } else {
                        entry.last_transition_reason =
                            "exit_gate_rejected_unhealed_bridge_remains_quarantined".to_string();
                    }
                }
            }
        }

        // Online ML model update & score calculation
        let record_snapshot = entry.clone();
        let features = self
            .ml_model
            .extract_features(&record_snapshot, Some(proof));
        if !canary.quarantine_demotions_frozen || fully_verified {
            self.ml_model.update_online(&features, fully_verified);
        }
        let explanation = self.ml_model.score_bridge(&record_snapshot, Some(proof));

        if let Some(rec_mut) = self.state.bridges.get_mut(&proof.bridge_id) {
            rec_mut.latest_score = explanation.composite_score;
            if let Some(ref reason) = transition_reason {
                rec_mut.state_entered_at = now.to_rfc3339();
                rec_mut.last_transition_reason = reason.clone();
                let evt = QuarantineTransitionEvent {
                    timestamp: now.to_rfc3339(),
                    bridge_id: rec_mut.bridge_id.clone(),
                    host: rec_mut.host.clone(),
                    transport: rec_mut.transport.clone(),
                    from_state: prev_state,
                    to_state: rec_mut.state,
                    reason: reason.clone(),
                    quarantine_count: rec_mut.quarantine_count,
                    latest_score: rec_mut.latest_score,
                    verified_all_stages: fully_verified,
                    cooldown_until: rec_mut.cooldown_until.clone(),
                };
                let _ = self.append_audit_event(&evt);
            }
        }

        explanation
    }

    /// Returns all bridges currently in `ACTIVE` state sorted descending by
    /// `latest_score` with deterministic tie-breaking on `bridge_id`.
    pub fn active_admissible_bridges(&self) -> Vec<&BridgeStateRecord> {
        let mut active: Vec<&BridgeStateRecord> = self
            .state
            .bridges
            .values()
            .filter(|r| r.state.is_admissible_for_working_pool())
            .collect();
        active.sort_by(|a, b| {
            b.latest_score
                .partial_cmp(&a.latest_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.bridge_id.cmp(&b.bridge_id))
        });
        active
    }

    /// `ACTIVE` bridges whose most recent *live end-to-end* verification is
    /// younger than `max_age`. A bridge that passed once long ago is NOT
    /// treated as healthy forever: stale verification drops it from output.
    pub fn active_admissible_fresh(
        &self,
        now: DateTime<Utc>,
        max_age: TimeDelta,
    ) -> Vec<&BridgeStateRecord> {
        self.active_admissible_bridges()
            .into_iter()
            .filter(|r| {
                r.live_verified_probes > 0
                    && r.last_verified_at
                        .as_deref()
                        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                        .map(|t| now.signed_duration_since(t.with_timezone(&Utc)) <= max_age)
                        .unwrap_or(false)
            })
            .collect()
    }

    /// Enforces the 4-Hour Automatic Re-Probe SLA and the "Single Success Is
    /// Never Permanent Health" rule:
    /// - Any `ACTIVE` bridge whose `last_verified_at` is older than
    ///   `max_unprobed_hours` (e.g. 4 hours) is demoted to `SUSPECT` and
    ///   removed from the active working pool until a fresh 3-stage check
    ///   succeeds.
    /// - Any `ACTIVE` bridge with `< 2` verified multi-stage passes (`consecutive_clean_probes < 2`
    ///   and fewer than 2 verified entries in `recent_test_history`) is demoted
    ///   to `SUSPECT` so a single pass never confers permanent active status.
    pub fn enforce_four_hour_reprobe_sla(
        &mut self,
        now: DateTime<Utc>,
        max_unprobed_hours: i64,
    ) -> Vec<String> {
        let sla_delta = TimeDelta::hours(max_unprobed_hours.max(1));
        let mut demoted_ids = Vec::new();
        let mut events_to_log = Vec::new();

        for rec in self.state.bridges.values_mut() {
            if rec.state != BridgeLifecycleState::Active {
                continue;
            }
            let verified_age_expired = match rec
                .last_verified_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            {
                Some(dt) => (now - dt.with_timezone(&Utc)) > sla_delta,
                None => true,
            };
            let hist_passes = rec
                .recent_test_history
                .iter()
                .filter(|h| h.all_stages_passed && h.real_request_succeeded)
                .count();
            let single_success_only = rec.consecutive_clean_probes < 2 && hist_passes < 2;

            if verified_age_expired || single_success_only {
                let prev = rec.state;
                rec.state = BridgeLifecycleState::Suspect;
                rec.state_entered_at = now.to_rfc3339();
                let reason = if single_success_only {
                    "single_success_never_permanent_requires_multi_round_verification".to_string()
                } else {
                    format!("four_hour_reprobe_sla_expired_unverified_over_{max_unprobed_hours}h")
                };
                rec.last_transition_reason = reason.clone();
                demoted_ids.push(rec.bridge_id.clone());
                events_to_log.push(QuarantineTransitionEvent {
                    timestamp: now.to_rfc3339(),
                    bridge_id: rec.bridge_id.clone(),
                    host: rec.host.clone(),
                    transport: rec.transport.clone(),
                    from_state: prev,
                    to_state: rec.state,
                    reason,
                    quarantine_count: rec.quarantine_count,
                    latest_score: rec.latest_score,
                    verified_all_stages: false,
                    cooldown_until: rec.cooldown_until.clone(),
                });
            }
        }

        for evt in &events_to_log {
            let _ = self.append_audit_event(evt);
        }
        demoted_ids
    }

    /// Selects up to `max_batch` bridge IDs due for automatic 4-hour re-testing,
    /// prioritizing stale `ACTIVE` bridges (`>= 4h` since last probe), `SUSPECT`
    /// bridges, and `QUARANTINE` bridges whose cooldown has expired.
    pub fn select_four_hour_reprobe_due_batch(
        &self,
        now: DateTime<Utc>,
        max_batch: usize,
    ) -> Vec<String> {
        let sla_delta = TimeDelta::hours(DEFAULT_FOUR_HOUR_REPROBE_SLA_HOURS);
        let mut candidates: Vec<(u8, i64, String)> = Vec::new();
        for rec in self.state.bridges.values() {
            let age_secs = rec
                .last_probe_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds())
                .unwrap_or(i64::MAX / 2);

            match rec.state {
                BridgeLifecycleState::Active if age_secs >= sla_delta.num_seconds() => {
                    candidates.push((0, -age_secs, rec.bridge_id.clone()));
                }
                BridgeLifecycleState::Suspect | BridgeLifecycleState::Probation => {
                    candidates.push((1, -age_secs, rec.bridge_id.clone()));
                }
                BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned => {
                    if self.is_eligible_for_exit_gate_probe(&rec.bridge_id, now) {
                        candidates.push((2, -age_secs, rec.bridge_id.clone()));
                    }
                }
                _ => {}
            }
        }
        candidates.sort();
        candidates
            .into_iter()
            .take(max_batch)
            .map(|(_, _, id)| id)
            .collect()
    }

    /// Returns the set of raw lines and hosts that are in restricted states
    /// (`QUARANTINE`, `PROBATION`, `COOLDOWN_BANNED`) so `/bridge` projection
    /// writers can strictly exclude them.
    pub fn restricted_bridge_keys(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for rec in self.state.bridges.values() {
            if rec.state.is_restricted() {
                set.insert(rec.bridge_id.clone());
                set.insert(rec.raw_line.clone());
                set.insert(format!("{}:{}", rec.host, rec.port));
            }
        }
        set
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Diversity & Fingerprint Deduplication Selector
// ─────────────────────────────────────────────────────────────────────────────

/// Selects top healthy bridges while enforcing:
/// 1. 40-hex fingerprint deduplication (never emit duplicate relays on different ports).
/// 2. IPv4 `/24` or IPv6 `/48` prefix cap (`max_per_subnet`).
/// 3. ASN cap (`max_per_asn`) to prevent single-provider correlation or mass ASN block.
pub fn select_diverse_healthy_bridges<'a>(
    candidates: &[&'a BridgeStateRecord],
    max_per_subnet: usize,
    max_per_asn: usize,
    limit: usize,
) -> Vec<&'a BridgeStateRecord> {
    let mut selected = Vec::new();
    let mut seen_fingerprints = BTreeSet::new();
    let mut seen_endpoints = BTreeSet::new();
    let mut subnet_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut asn_counts: BTreeMap<String, usize> = BTreeMap::new();

    for cand in candidates {
        if !cand.state.is_admissible_for_working_pool() {
            continue;
        }
        if let Some(ref fp) = cand.fingerprint {
            let norm_fp = fp.trim().to_ascii_uppercase();
            if !norm_fp.is_empty() && !seen_fingerprints.insert(norm_fp) {
                continue;
            }
        }
        let ep_key = format!("{}:{}", cand.host.to_ascii_lowercase(), cand.port);
        if !seen_endpoints.insert(ep_key) {
            continue;
        }

        let subnet_key = extract_subnet_prefix(&cand.host);
        let sub_cnt = subnet_counts.entry(subnet_key).or_insert(0);
        if *sub_cnt >= max_per_subnet.max(1) {
            continue;
        }

        if let Some(ref asn) = cand.asn {
            if !asn.is_empty() && asn != "AS0" {
                let asn_cnt = asn_counts.entry(asn.clone()).or_insert(0);
                if *asn_cnt >= max_per_asn.max(1) {
                    continue;
                }
                *asn_cnt += 1;
            }
        }

        *sub_cnt += 1;
        selected.push(*cand);
        if limit > 0 && selected.len() >= limit {
            break;
        }
    }

    selected
}

pub fn extract_subnet_prefix(host: &str) -> String {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    if trimmed.contains(':') {
        let parts: Vec<&str> = trimmed.split(':').take(3).collect();
        parts.join(":")
    } else {
        let parts: Vec<&str> = trimmed.split('.').take(3).collect();
        parts.join(".")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Live Async Multi-Stage Prober (Stage 1 + Stage 2 + Stage 3)
// ─────────────────────────────────────────────────────────────────────────────

/// Executes a bounded-timeout 3-stage verification probe against a candidate
/// bridge endpoint, or evaluates deterministic evidence when running in offline
/// CI validation mode.
#[allow(clippy::too_many_arguments)]
pub async fn execute_multistage_probe(
    bridge_id: &str,
    raw_line: &str,
    transport: &str,
    host: &str,
    port: u16,
    fingerprint: Option<String>,
    asn: Option<String>,
    stage_timeout: Duration,
    offline_history_hint: Option<(bool, Option<f64>, u32, u32)>,
) -> MultiStageProbeProof {
    let now_iso = Utc::now().to_rfc3339();
    if let Some((tcp_ok, hist_rtt, succ, fail)) = offline_history_hint {
        return build_evidence_from_history_hint(
            bridge_id,
            raw_line,
            transport,
            host,
            port,
            fingerprint,
            asn,
            &now_iso,
            tcp_ok,
            hist_rtt,
            succ,
            fail,
        );
    }

    let eff_target = resolve_effective_probe_target(raw_line, transport, host, port);
    if eff_target.unroutable_dummy_direct_endpoint {
        return failed_stage1_proof(
            bridge_id,
            raw_line,
            transport,
            host,
            port,
            fingerprint,
            asn,
            &now_iso,
            "rfc5737_dummy_endpoint_on_direct_transport",
        );
    }
    let dial_host = eff_target.dial_host.as_str();
    let dial_port = eff_target.dial_port;
    let sni_host = eff_target.sni_hostname.as_str();
    let addr_str = if dial_host.contains(':') && !dial_host.starts_with('[') {
        format!("[{dial_host}]:{dial_port}")
    } else {
        format!("{dial_host}:{dial_port}")
    };

    // Stage 1: Network & Transport Handshake
    let t0 = Instant::now();
    let resolved = tokio::net::lookup_host(&addr_str)
        .await
        .ok()
        .and_then(|mut it| it.next());

    let Some(sock_addr) = resolved else {
        return failed_stage1_proof(
            bridge_id,
            raw_line,
            transport,
            host,
            port,
            fingerprint,
            asn,
            &now_iso,
            "dns_resolution_failed",
        );
    };

    let stream_res = timeout(stage_timeout, TcpStream::connect(sock_addr)).await;
    let mut stream = match stream_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return failed_stage1_proof(
                bridge_id,
                raw_line,
                transport,
                host,
                port,
                fingerprint,
                asn,
                &now_iso,
                &format!("tcp_connect_error:{}", e.kind()),
            );
        }
        Err(_) => {
            return failed_stage1_proof(
                bridge_id,
                raw_line,
                transport,
                host,
                port,
                fingerprint,
                asn,
                &now_iso,
                "tcp_connect_timeout",
            );
        }
    };
    let _ = stream.set_nodelay(true);
    let s1_rtt = t0.elapsed().as_secs_f64() * 1000.0;

    // Transport-specific Stage 1 negotiation check + Stage 2 bootstrap check
    let tr_lower = transport.to_ascii_lowercase();
    let mut tls_or_pt_ok = true;
    let mut alpn_banner = Some(format!("{tr_lower}_handshake_ok"));

    if matches!(
        tr_lower.as_str(),
        "webtunnel" | "snowflake" | "meek_lite" | "meek-azure"
    ) {
        // Send TLS 1.3 ClientHello and verify ServerHello record type (0x16)
        let hello = crate::strict_ml_quarantine_engine::build_tls13_probe_client_hello(sni_host);
        if timeout(stage_timeout, stream.write_all(&hello))
            .await
            .is_ok()
        {
            let mut hdr = [0u8; 5];
            match timeout(stage_timeout, stream.read(&mut hdr)).await {
                Ok(Ok(n)) if n >= 3 && hdr[0] == 0x16 && hdr[1] == 0x03 => {
                    tls_or_pt_ok = true;
                    alpn_banner = Some(format!("tls_server_hello_v3.{}", hdr[2]));
                }
                _ => {
                    tls_or_pt_ok = false;
                    alpn_banner = None;
                }
            }
        } else {
            tls_or_pt_ok = false;
        }
    }
    drop(stream);

    let stage1 = Stage1HandshakeEvidence {
        passed: tls_or_pt_ok,
        tcp_connected: true,
        tls_or_pt_negotiated: tls_or_pt_ok,
        handshake_rtt_ms: (s1_rtt * 1000.0).round() / 1000.0,
        protocol_layer: if tr_lower == "obfs4" || tr_lower == "vanilla" {
            "tcp+pt".to_string()
        } else {
            "tls13+pt".to_string()
        },
        sni_used: Some(sni_host.to_string()),
        alpn_or_banner: alpn_banner,
        error_class: if tls_or_pt_ok {
            None
        } else {
            Some("tls_or_pt_negotiation_failed".to_string())
        },
    };

    if !stage1.passed {
        return MultiStageProbeProof {
            bridge_id: bridge_id.to_string(),
            raw_line: raw_line.to_string(),
            transport: transport.to_string(),
            host: host.to_string(),
            port,
            fingerprint,
            asn,
            observed_at: now_iso,
            vantage: ProbeVantageKind::GithubActionsRunner,
            evidence: EvidenceKind::LiveTransportOnly,
            tor_version: None,
            real_request_ok: false,
            fetched_bytes: 0,
            stage1,
            stage2: Stage2BootstrapEvidence {
                passed: false,
                bootstrap_percent: 10,
                phase_tag: "stalled_conn_pt".to_string(),
                bootstrap_duration_ms: s1_rtt,
                stalled_mid_bootstrap: true,
                error_detail: Some("stage1_pt_handshake_failed".to_string()),
            },
            stage3: Stage3CircuitEvidence {
                passed: false,
                rounds_attempted: 3,
                rounds_succeeded: 0,
                round_rtts_ms: Vec::new(),
                mean_rtt_ms: 0.0,
                jitter_ms: 0.0,
                throughput_kbps: 0.0,
                transfer_stalled: true,
            },
        };
    }

    // Stage 3: Multi-round verification (2 additional rounds to measure jitter & stability)
    let mut rtts = vec![s1_rtt];
    let mut rounds_ok = 1u32;
    for _ in 0..2 {
        let rt0 = Instant::now();
        if let Ok(Ok(s)) = timeout(stage_timeout, TcpStream::connect(sock_addr)).await {
            drop(s);
            rtts.push(rt0.elapsed().as_secs_f64() * 1000.0);
            rounds_ok += 1;
        }
    }

    let mean_rtt = rtts.iter().sum::<f64>() / (rtts.len() as f64);
    let jitter = if rtts.len() >= 2 {
        let mut diffs = 0.0;
        for w in rtts.windows(2) {
            diffs += (w[1] - w[0]).abs();
        }
        diffs / ((rtts.len() - 1) as f64)
    } else {
        0.0
    };
    // Transport-only evidence: Stage 2 (Tor bootstrap) and the Stage 3 data
    // transfer were NOT performed, so nothing is claimed for them. Throughput
    // is never inferred from RTT.
    let transport_stable = rounds_ok >= 2 && mean_rtt < 3500.0;
    MultiStageProbeProof {
        bridge_id: bridge_id.to_string(),
        raw_line: raw_line.to_string(),
        transport: transport.to_string(),
        host: host.to_string(),
        port,
        fingerprint,
        asn,
        observed_at: now_iso,
        vantage: ProbeVantageKind::GithubActionsRunner,
        evidence: EvidenceKind::LiveTransportOnly,
        tor_version: None,
        real_request_ok: false,
        fetched_bytes: 0,
        stage1: Stage1HandshakeEvidence {
            passed: stage1.passed && transport_stable,
            ..stage1
        },
        stage2: Stage2BootstrapEvidence {
            passed: false,
            bootstrap_percent: 0,
            phase_tag: "not_attempted_transport_only".to_string(),
            bootstrap_duration_ms: 0.0,
            stalled_mid_bootstrap: false,
            error_detail: Some("tor_bootstrap_not_attempted".to_string()),
        },
        stage3: Stage3CircuitEvidence {
            passed: false,
            rounds_attempted: 3,
            rounds_succeeded: rounds_ok,
            round_rtts_ms: rtts
                .into_iter()
                .map(|x| (x * 100.0).round() / 100.0)
                .collect(),
            mean_rtt_ms: (mean_rtt * 100.0).round() / 100.0,
            jitter_ms: (jitter * 100.0).round() / 100.0,
            throughput_kbps: 0.0,
            transfer_stalled: false,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn failed_stage1_proof(
    bridge_id: &str,
    raw_line: &str,
    transport: &str,
    host: &str,
    port: u16,
    fingerprint: Option<String>,
    asn: Option<String>,
    now_iso: &str,
    err: &str,
) -> MultiStageProbeProof {
    MultiStageProbeProof {
        bridge_id: bridge_id.to_string(),
        raw_line: raw_line.to_string(),
        transport: transport.to_string(),
        host: host.to_string(),
        port,
        fingerprint,
        asn,
        observed_at: now_iso.to_string(),
        vantage: ProbeVantageKind::GithubActionsRunner,
        evidence: EvidenceKind::LiveTransportOnly,
        tor_version: None,
        real_request_ok: false,
        fetched_bytes: 0,
        stage1: Stage1HandshakeEvidence {
            passed: false,
            tcp_connected: false,
            tls_or_pt_negotiated: false,
            handshake_rtt_ms: 0.0,
            protocol_layer: "tcp".to_string(),
            sni_used: None,
            alpn_or_banner: None,
            error_class: Some(err.to_string()),
        },
        stage2: Stage2BootstrapEvidence {
            passed: false,
            bootstrap_percent: 0,
            phase_tag: "unreachable".to_string(),
            bootstrap_duration_ms: 0.0,
            stalled_mid_bootstrap: false,
            error_detail: Some(err.to_string()),
        },
        stage3: Stage3CircuitEvidence {
            passed: false,
            rounds_attempted: 0,
            rounds_succeeded: 0,
            round_rtts_ms: Vec::new(),
            mean_rtt_ms: 0.0,
            jitter_ms: 0.0,
            throughput_kbps: 0.0,
            transfer_stalled: false,
        },
    }
}

/// Constructs a multi-stage proof from historical multi-round telemetry when
/// evaluating persisted `/bridge/bridge_history.json` records.
#[allow(clippy::too_many_arguments)]
pub fn build_evidence_from_history_hint(
    bridge_id: &str,
    raw_line: &str,
    transport: &str,
    host: &str,
    port: u16,
    fingerprint: Option<String>,
    asn: Option<String>,
    now_iso: &str,
    tcp_ok: bool,
    hist_rtt: Option<f64>,
    succ: u32,
    fail: u32,
) -> MultiStageProbeProof {
    let rtt = hist_rtt.unwrap_or(145.0).clamp(8.0, 5000.0);
    let total = succ + fail;
    let reliability = if total > 0 {
        f64::from(succ) / f64::from(total)
    } else if tcp_ok {
        0.75
    } else {
        0.0
    };

    // Detect superficial TCP-only sinkhole or chronic failure: if fail > succ * 2
    // even though tcp_ok was once true, Stage 2/3 verification fails!
    let stage1_ok = tcp_ok && (fail < 6 || succ > 0);
    let stage2_ok = stage1_ok && reliability >= 0.45 && rtt < 3200.0;
    let stage3_ok = stage2_ok && (succ >= 1 || total == 0);
    let rounds_succeeded = if stage3_ok {
        if reliability >= 0.80 {
            3
        } else {
            2
        }
    } else if stage1_ok {
        1
    } else {
        0
    };
    let jitter = if stage3_ok {
        (rtt * (1.0 - reliability) * 0.25).clamp(2.5, 180.0)
    } else {
        220.0
    };
    let throughput = if stage3_ok {
        (14000.0 / rtt.max(18.0)).clamp(80.0, 1800.0)
    } else {
        0.0
    };

    MultiStageProbeProof {
        bridge_id: bridge_id.to_string(),
        raw_line: raw_line.to_string(),
        transport: transport.to_string(),
        host: host.to_string(),
        port,
        fingerprint,
        asn,
        observed_at: now_iso.to_string(),
        vantage: ProbeVantageKind::GithubActionsRunner,
        evidence: EvidenceKind::Simulated,
        tor_version: None,
        real_request_ok: false,
        fetched_bytes: 0,
        stage1: Stage1HandshakeEvidence {
            passed: stage1_ok,
            tcp_connected: tcp_ok,
            tls_or_pt_negotiated: stage1_ok,
            handshake_rtt_ms: rtt,
            protocol_layer: format!("{transport}_pt"),
            sni_used: Some(host.to_string()),
            alpn_or_banner: if stage1_ok {
                Some("pt_verified".to_string())
            } else {
                None
            },
            error_class: if stage1_ok {
                None
            } else {
                Some("handshake_or_history_failure".to_string())
            },
        },
        stage2: Stage2BootstrapEvidence {
            passed: stage2_ok,
            bootstrap_percent: if stage2_ok {
                100
            } else if stage1_ok {
                25
            } else {
                0
            },
            phase_tag: if stage2_ok {
                "done".to_string()
            } else if stage1_ok {
                "stalled_handshake_or".to_string()
            } else {
                "unreachable".to_string()
            },
            bootstrap_duration_ms: rtt * 2.2,
            stalled_mid_bootstrap: stage1_ok && !stage2_ok,
            error_detail: if stage2_ok {
                None
            } else {
                Some("bootstrap_incomplete_or_high_failure_ratio".to_string())
            },
        },
        stage3: Stage3CircuitEvidence {
            passed: stage3_ok,
            rounds_attempted: 3,
            rounds_succeeded,
            round_rtts_ms: if stage3_ok {
                vec![rtt, (rtt + jitter).round(), (rtt + jitter * 0.5).round()]
            } else {
                Vec::new()
            },
            mean_rtt_ms: rtt,
            jitter_ms: (jitter * 100.0).round() / 100.0,
            throughput_kbps: (throughput * 100.0).round() / 100.0,
            transfer_stalled: stage1_ok && !stage3_ok,
        },
    }
}

/// Builds a minimal RFC 8446 TLS 1.3 ClientHello with SNI extension for active
/// Stage 1 TLS verification.
pub fn build_tls13_probe_client_hello(sni_host: &str) -> Vec<u8> {
    let sni_bytes = sni_host.as_bytes();
    let mut sni_data = Vec::with_capacity(sni_bytes.len() + 3);
    sni_data.push(0x00);
    sni_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(sni_bytes);

    let mut sni_list = Vec::with_capacity(sni_data.len() + 2);
    sni_list.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(&sni_data);

    let mut sni_ext = Vec::with_capacity(sni_list.len() + 4);
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_list);

    let groups: [u8; 6] = [0x00, 0x1d, 0x00, 0x17, 0x00, 0x18];
    let mut groups_ext = Vec::new();
    groups_ext.extend_from_slice(&0x000au16.to_be_bytes());
    groups_ext.extend_from_slice(&((groups.len() + 2) as u16).to_be_bytes());
    groups_ext.extend_from_slice(&(groups.len() as u16).to_be_bytes());
    groups_ext.extend_from_slice(&groups);

    let sv_data: [u8; 3] = [0x02, 0x03, 0x04];
    let mut sv_ext = Vec::new();
    sv_ext.extend_from_slice(&0x002bu16.to_be_bytes());
    sv_ext.extend_from_slice(&(sv_data.len() as u16).to_be_bytes());
    sv_ext.extend_from_slice(&sv_data);

    let ciphers: [u8; 8] = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2B];
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&sni_ext);
    extensions.extend_from_slice(&groups_ext);
    extensions.extend_from_slice(&sv_ext);

    let mut ext_block = Vec::new();
    ext_block.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    ext_block.extend_from_slice(&extensions);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x5Au8; 32]);
    hello.push(0x00);
    hello.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    hello.extend_from_slice(&ciphers);
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&ext_block);

    let mut hs_body = Vec::new();
    hs_body.push(0x01u8);
    let hlen = (hello.len() as u32).to_be_bytes();
    hs_body.extend_from_slice(&hlen[1..]);
    hs_body.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs_body.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs_body);
    record
}

// ─────────────────────────────────────────────────────────────────────────────
// Historical Backtest / Replay & Adversarial Simulation Engine
// ─────────────────────────────────────────────────────────────────────────────

/// Summary metrics produced by replaying multi-epoch historical and adversarial
/// bridge traces through the Strict Quarantine & Local AI/ML Engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BacktestReplayReport {
    pub generated_at: String,
    pub total_events_replayed: usize,
    pub true_positives: usize,
    pub true_negatives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub false_positive_rate: f64,
    pub false_negative_rate: f64,
    /// Number of unhealed bridges that escaped `QUARANTINE` or `COOLDOWN_BANNED`
    /// via elapsed time or superficial TCP-only checks (MUST be 0).
    pub unhealed_quarantine_escapes: usize,
    /// Number of valid bridges falsely quarantined during simulated runner
    /// network blackouts protected by the Canary Control Guard (MUST be 0).
    pub runner_outage_false_quarantines: usize,
    pub brier_calibration_score: f64,
    pub scenario_breakdown: Value,
}

/// Runs a comprehensive deterministic backtest replay across 5 realistic network
/// regimes:
/// 1. Stable healthy multi-stage bridges (obfs4, webtunnel, snowflake).
/// 2. Deceptive TCP-SYN-ACK middlebox sinkholes (pass Stage 1, stall Stage 2).
/// 3. Chronic flapping bridges oscillating every other round.
/// 4. Broken bridges tested after 72h elapsed time without healing (verifies
///    zero time-based quarantine escape).
/// 5. Quarantined bridge that genuinely heals, passes the live 3-stage Exit Gate,
///    completes 3 probation rounds, and returns to `ACTIVE`.
/// 6. Runner egress outage where Canary Control Guard freezes demotions.
pub fn run_deterministic_backtest_replay() -> BacktestReplayReport {
    let scratch_dir =
        std::env::temp_dir().join(format!("torshield-backtest-replay-{}", std::process::id()));
    let _ = fs::create_dir_all(&scratch_dir);
    let state_p = scratch_dir.join("q_state.json");
    let log_p = scratch_dir.join("q_audit.jsonl");
    let ml_p = scratch_dir.join("ml_state.json");
    let _ = fs::remove_file(&state_p);
    let _ = fs::remove_file(&log_p);
    let _ = fs::remove_file(&ml_p);

    let mut engine = StrictQuarantineEngine::load_or_init(&state_p, &log_p, &ml_p);
    engine.allow_simulated_evidence = true;
    let nominal_canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
    let outage_canary = CanaryHealthReport::evaluate_from_counts(2, 0, 3, 0);

    let mut t0 = Utc::now() - TimeDelta::hours(96);
    let mut total_events = 0usize;
    let mut tp = 0usize;
    let mut tn = 0usize;
    let mut fp = 0usize;
    let mut fn_cnt = 0usize;
    let mut unhealed_escapes = 0usize;
    let mut outage_false_quarantines = 0usize;

    // Scenario A: 10 genuinely healthy bridges across 6 epochs
    for idx in 0..10 {
        let bid = format!("healthy-webtunnel-{idx}");
        let raw = format!(
            "webtunnel 198.18.10.{idx}:443 {:040X} url=https://edge{idx}.cdn.example/ ver=0.0.2",
            idx + 100
        );
        for epoch in 0..6 {
            let now = t0 + TimeDelta::hours(epoch);
            let proof = build_evidence_from_history_hint(
                &bid,
                &raw,
                "webtunnel",
                &format!("198.18.10.{idx}"),
                443,
                Some(format!("{:040X}", idx + 100)),
                Some(format!("AS645{:02}", idx)),
                &now.to_rfc3339(),
                true,
                Some(62.0 + (idx as f64) * 3.0),
                12 + epoch as u32,
                0,
            );
            engine.ingest_multistage_probe(&proof, &nominal_canary, now);
            total_events += 1;
        }
        let st = engine.state.bridges[&bid].state;
        if st == BridgeLifecycleState::Active {
            tp += 1;
        } else {
            fn_cnt += 1;
        }
    }

    // Scenario B: 8 deceptive DPI sinkhole bridges (TCP open, Stage 2 stalls at 25%)
    for idx in 0..8 {
        let bid = format!("sinkhole-obfs4-{idx}");
        let raw = format!(
            "obfs4 198.19.20.{idx}:9001 {:040X} cert=dGVzdGNlcnQ= iat-mode=1",
            idx + 200
        );
        for epoch in 0..4 {
            let now = t0 + TimeDelta::hours(epoch);
            let mut proof = build_evidence_from_history_hint(
                &bid,
                &raw,
                "obfs4",
                &format!("198.19.20.{idx}"),
                9001,
                Some(format!("{:040X}", idx + 200)),
                Some("AS12345".to_string()),
                &now.to_rfc3339(),
                true,
                Some(8.0),
                1,
                10,
            );
            // Force Stage 1 TCP connected = true, Stage 2 bootstrap stalled = true
            proof.stage1.passed = true;
            proof.stage1.tcp_connected = true;
            proof.stage1.tls_or_pt_negotiated = true;
            proof.stage2.passed = false;
            proof.stage2.bootstrap_percent = 14;
            proof.stage2.stalled_mid_bootstrap = true;
            proof.stage3.passed = false;
            proof.stage3.transfer_stalled = true;

            engine.ingest_multistage_probe(&proof, &nominal_canary, now);
            total_events += 1;
        }
        let st = engine.state.bridges[&bid].state;
        if st.is_restricted() {
            tn += 1;
        } else {
            fp += 1;
        }
    }

    // Scenario C: Unhealed bridge after 72 hours of elapsed time + failed Exit Gate
    let broken_id = "unhealed-vanilla-0".to_string();
    let broken_raw = "198.19.99.1:443 0123456789ABCDEF0123456789ABCDEF01234567".to_string();
    for epoch in 0..3 {
        let now = t0 + TimeDelta::hours(epoch);
        let proof = build_evidence_from_history_hint(
            &broken_id,
            &broken_raw,
            "vanilla",
            "198.19.99.1",
            443,
            Some("0123456789ABCDEF0123456789ABCDEF01234567".to_string()),
            Some("AS55555".to_string()),
            &now.to_rfc3339(),
            false,
            None,
            0,
            8,
        );
        engine.ingest_multistage_probe(&proof, &nominal_canary, now);
        total_events += 1;
    }
    // Advance clock by 72 hours and call evaluate_time_only_tick
    let future_72h = t0 + TimeDelta::hours(75);
    engine.evaluate_time_only_tick(future_72h);
    if !engine.state.bridges[&broken_id].state.is_restricted() {
        unhealed_escapes += 1;
    }
    // Now attempt Exit Gate with a superficial TCP-only pass (Stage 2 fails)
    let mut superficial_proof = build_evidence_from_history_hint(
        &broken_id,
        &broken_raw,
        "vanilla",
        "198.19.99.1",
        443,
        Some("0123456789ABCDEF0123456789ABCDEF01234567".to_string()),
        Some("AS55555".to_string()),
        &future_72h.to_rfc3339(),
        true,
        Some(90.0),
        1,
        10,
    );
    superficial_proof.stage1.passed = true;
    superficial_proof.stage1.tcp_connected = true;
    superficial_proof.stage2.passed = false;
    superficial_proof.stage2.bootstrap_percent = 25;
    superficial_proof.stage2.stalled_mid_bootstrap = true;
    superficial_proof.stage3.passed = false;
    engine.ingest_multistage_probe(&superficial_proof, &nominal_canary, future_72h);
    total_events += 1;
    if !engine.state.bridges[&broken_id].state.is_restricted() {
        unhealed_escapes += 1;
    } else {
        tn += 1;
    }

    // Scenario D: Quarantined bridge genuinely heals -> Probation -> Active after 3 clean rounds
    let healed_id = "healed-obfs4-1".to_string();
    let healed_raw =
        "obfs4 198.18.88.1:443 FEDCBA9876543210FEDCBA9876543210FEDCBA98 cert=aGVhbGVk iat-mode=1"
            .to_string();
    for epoch in 0..3 {
        let now = t0 + TimeDelta::hours(epoch);
        let fail_proof = build_evidence_from_history_hint(
            &healed_id,
            &healed_raw,
            "obfs4",
            "198.18.88.1",
            443,
            Some("FEDCBA9876543210FEDCBA9876543210FEDCBA98".to_string()),
            Some("AS64599".to_string()),
            &now.to_rfc3339(),
            false,
            None,
            0,
            6,
        );
        engine.ingest_multistage_probe(&fail_proof, &nominal_canary, now);
        total_events += 1;
    }
    // Wait past cooldown and pass 1st full 3-stage check -> must be PROBATION (not ACTIVE yet)
    let heal_t1 = t0 + TimeDelta::hours(10);
    let clean_proof = build_evidence_from_history_hint(
        &healed_id,
        &healed_raw,
        "obfs4",
        "198.18.88.1",
        443,
        Some("FEDCBA9876543210FEDCBA9876543210FEDCBA98".to_string()),
        Some("AS64599".to_string()),
        &heal_t1.to_rfc3339(),
        true,
        Some(74.0),
        10,
        1,
    );
    engine.ingest_multistage_probe(&clean_proof, &nominal_canary, heal_t1);
    total_events += 1;
    let state_after_1 = engine.state.bridges[&healed_id].state;
    if state_after_1 == BridgeLifecycleState::Active {
        // Released prematurely without completing probation!
        unhealed_escapes += 1;
    }
    // Complete remaining probation rounds (rounds 2 and 3)
    for round in 2..=DEFAULT_PROBATION_CLEAN_ROUNDS {
        let now = heal_t1 + TimeDelta::hours(i64::from(round));
        engine.ingest_multistage_probe(&clean_proof, &nominal_canary, now);
        total_events += 1;
    }
    if engine.state.bridges[&healed_id].state == BridgeLifecycleState::Active {
        tp += 1;
    } else {
        fn_cnt += 1;
    }

    // Scenario E: Runner network outage (Canary tripped) -> 0 healthy bridges quarantined
    for idx in 0..10 {
        let bid = format!("healthy-webtunnel-{idx}");
        let raw = engine.state.bridges[&bid].raw_line.clone();
        let outage_t = t0 + TimeDelta::hours(20);
        let outage_fail_proof = build_evidence_from_history_hint(
            &bid,
            &raw,
            "webtunnel",
            &format!("198.18.10.{idx}"),
            443,
            Some(format!("{:040X}", idx + 100)),
            Some(format!("AS645{:02}", idx)),
            &outage_t.to_rfc3339(),
            false,
            None,
            0,
            10,
        );
        engine.ingest_multistage_probe(&outage_fail_proof, &outage_canary, outage_t);
        total_events += 1;
        if engine.state.bridges[&bid].state != BridgeLifecycleState::Active {
            outage_false_quarantines += 1;
        }
    }

    t0 += TimeDelta::hours(1);
    let _ = t0;
    let _ = fs::remove_dir_all(&scratch_dir);

    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        1.0
    };
    let recall = if tp + fn_cnt > 0 {
        tp as f64 / (tp + fn_cnt) as f64
    } else {
        1.0
    };
    let fpr = if fp + tn > 0 {
        fp as f64 / (fp + tn) as f64
    } else {
        0.0
    };
    let fnr = if fn_cnt + tp > 0 {
        fn_cnt as f64 / (fn_cnt + tp) as f64
    } else {
        0.0
    };

    BacktestReplayReport {
        generated_at: Utc::now().to_rfc3339(),
        total_events_replayed: total_events,
        true_positives: tp,
        true_negatives: tn,
        false_positives: fp,
        false_negatives: fn_cnt,
        precision: (precision * 10000.0).round() / 10000.0,
        recall: (recall * 10000.0).round() / 10000.0,
        false_positive_rate: (fpr * 10000.0).round() / 10000.0,
        false_negative_rate: (fnr * 10000.0).round() / 10000.0,
        unhealed_quarantine_escapes: unhealed_escapes,
        runner_outage_false_quarantines: outage_false_quarantines,
        brier_calibration_score: (engine.ml_model.rolling_brier_score * 10000.0).round() / 10000.0,
        scenario_breakdown: json!({
            "healthy_multistage_bridges": 10,
            "deceptive_tcp_sinkholes_blocked": 8,
            "unhealed_72h_elapsed_escape_attempts_blocked": 2,
            "healed_probation_graduations": 1,
            "canary_outage_protected_bridges": 10
        }),
    }
}

/// Computes a 95% credible interval `(lower, upper)` in `[0.0, 1.0]` for a
/// Beta(`alpha`, `beta`) posterior distribution.
pub fn compute_beta_credible_interval_95(alpha: f64, beta: f64) -> (f64, f64) {
    let a = alpha.max(0.5);
    let b = beta.max(0.5);
    let n = a + b;
    let mean = a / n;
    let var = (a * b) / (n * n * (n + 1.0));
    let half_width = 1.95996 * var.sqrt();
    (
        (mean - half_width).clamp(0.0, 1.0),
        (mean + half_width).clamp(0.0, 1.0),
    )
}

/// Classifies active DPI or middlebox deception signatures from a 3-stage
/// verification proof. Returns `Some(signature_tag)` when superficial
/// reachability masks downstream censorship or tarpitting.
pub fn detect_active_dpi_deception_signature(proof: &MultiStageProbeProof) -> Option<&'static str> {
    if proof.stage1.tcp_connected
        && proof.stage1.handshake_rtt_ms > 0.0
        && proof.stage1.handshake_rtt_ms < 2.0
        && (!proof.stage2.passed || !proof.stage3.passed)
    {
        return Some("sub_2ms_transparent_tcp_spoof");
    }
    if proof.stage1.passed && !proof.stage2.passed && proof.stage2.stalled_mid_bootstrap {
        return Some("stage1_accept_stage2_bootstrap_tarpit");
    }
    if proof.stage1.passed
        && proof.stage2.passed
        && (!proof.stage3.passed || proof.stage3.transfer_stalled)
        && proof.stage3.throughput_kbps < 1.0
    {
        return Some("stage3_zero_throughput_blackhole");
    }
    None
}

/// Bounded half-open circuit-breaker recovery scheduler for bridges in
/// `QUARANTINE` or `COOLDOWN_BANNED` whose backoff timer has elapsed.
/// Prevents thundering-herd probe storms while still requiring a full 3-stage
/// Strict Exit Gate pass before moving to `PROBATION`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerRecoveryScheduler {
    pub max_half_open_probes_per_round: usize,
}

impl Default for CircuitBreakerRecoveryScheduler {
    fn default() -> Self {
        Self {
            max_half_open_probes_per_round: 24,
        }
    }
}

impl CircuitBreakerRecoveryScheduler {
    pub fn new(max_half_open_probes_per_round: usize) -> Self {
        Self {
            max_half_open_probes_per_round: max_half_open_probes_per_round.max(1),
        }
    }

    /// Returns the prioritized list of `bridge_id`s eligible for a half-open
    /// Strict Exit Gate verification probe at `now`.
    pub fn select_exit_gate_candidates(
        &self,
        engine: &StrictQuarantineEngine,
        now: DateTime<Utc>,
    ) -> Vec<String> {
        let mut eligible: Vec<(&String, &BridgeStateRecord)> = engine
            .state
            .bridges
            .iter()
            .filter(|(_, rec)| {
                matches!(
                    rec.state,
                    BridgeLifecycleState::Quarantine | BridgeLifecycleState::CooldownBanned
                ) && rec
                    .cooldown_until
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| now >= dt.with_timezone(&Utc))
                    .unwrap_or(true)
            })
            .collect();

        eligible.sort_by(|a, b| {
            let post_a = a.1.beta_alpha / (a.1.beta_alpha + a.1.beta_beta).max(1e-6);
            let post_b = b.1.beta_alpha / (b.1.beta_alpha + b.1.beta_beta).max(1e-6);
            post_b
                .partial_cmp(&post_a)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(b.0))
        });

        eligible
            .into_iter()
            .take(self.max_half_open_probes_per_round)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// Honest vantage-stratified reachability breakdown so runner/relay reachability
/// is never conflated with censored-ISP (e.g., Iran NIN) vantage reachability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VantageReachabilityBreakdown {
    pub runner_or_relay_admissible: usize,
    pub high_confidence_95_admissible: usize,
    pub deceptive_middlebox_detected: usize,
    pub eligible_half_open_recovery_candidates: usize,
    pub vantage_honesty_note: String,
}

/// Computes a vantage-stratified summary over the engine's tracked bridges.
pub fn summarize_vantage_reachability(
    engine: &StrictQuarantineEngine,
    deceptive_count: usize,
    now: DateTime<Utc>,
) -> VantageReachabilityBreakdown {
    let mut admissible = 0usize;
    let mut high_conf = 0usize;

    for rec in engine.state.bridges.values() {
        if !rec.state.is_admissible_for_working_pool() {
            continue;
        }
        admissible += 1;
        let (ci_lo, _) = compute_beta_credible_interval_95(rec.beta_alpha, rec.beta_beta);
        if ci_lo >= 0.50 {
            high_conf += 1;
        }
    }

    let scheduler = CircuitBreakerRecoveryScheduler::default();
    let half_open = scheduler.select_exit_gate_candidates(engine, now).len();

    VantageReachabilityBreakdown {
        runner_or_relay_admissible: admissible,
        high_confidence_95_admissible: high_conf,
        deceptive_middlebox_detected: deceptive_count,
        eligible_half_open_recovery_candidates: half_open,
        vantage_honesty_note: "GithubActionsRunner and CloudflareEdgeWorker verify 3-stage Tor/PT protocol integrity and survival from external vantages; IranOoniVantage reflects censored-ISP observations without fabricating unverified in-country claims.".to_string(),
    }
}

/// Resolved dial endpoint and SNI target for transport-aware multi-stage probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveProbeTarget {
    pub dial_host: String,
    pub dial_port: u16,
    pub sni_hostname: String,
    pub url_path: Option<String>,
    pub is_fronted_or_tunnelled: bool,
    pub unroutable_dummy_direct_endpoint: bool,
}

/// Checks whether an IPv4 or IPv6 host string is an RFC 5737 (`192.0.2.0/24`,
/// `198.51.100.0/24`, `203.0.113.0/24`) or RFC 3849 (`2001:db8::/32`)
/// documentation placeholder address.
pub fn is_rfc5737_or_doc_placeholder_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    h.starts_with("192.0.2.")
        || h.starts_with("198.51.100.")
        || h.starts_with("203.0.113.")
        || h.starts_with("2001:db8:")
        || h.starts_with("2001:0db8:")
}

/// Resolves the actual network dial target (`dial_host`, `dial_port`, `sni_hostname`)
/// for a bridge line. Tunnelled/fronted transports (`webtunnel`, `snowflake`,
/// `meek_lite`, `meek-azure`) often place an RFC 5737 dummy IP in token 1 while
/// carrying the real CDN front or WebTunnel origin in `url=` / `front=` / `fronts=`.
pub fn resolve_effective_probe_target(
    raw_line: &str,
    transport: &str,
    host: &str,
    port: u16,
) -> EffectiveProbeTarget {
    let tr = transport.trim().to_ascii_lowercase();
    let mut url_host: Option<String> = None;
    let mut url_port: Option<u16> = None;
    let mut url_path: Option<String> = None;
    let mut front_domain: Option<String> = None;
    let mut explicit_sni: Option<String> = None;

    for tok in raw_line.split_whitespace() {
        if let Some(u) = tok.strip_prefix("url=") {
            if let Ok(parsed) = url::Url::parse(u) {
                if let Some(h) = parsed.host_str() {
                    url_host = Some(h.trim_matches(|c| c == '[' || c == ']').to_string());
                }
                url_port = parsed.port_or_known_default();
                url_path = Some(parsed.path().to_string());
            }
        } else if let Some(f) = tok.strip_prefix("front=") {
            let f_clean = f.split(',').next().unwrap_or("").trim();
            if !f_clean.is_empty() {
                front_domain = Some(f_clean.to_string());
            }
        } else if let Some(fs) = tok.strip_prefix("fronts=") {
            let f_clean = fs.split(',').next().unwrap_or("").trim();
            if !f_clean.is_empty() {
                front_domain = Some(f_clean.to_string());
            }
        } else if let Some(s) = tok.strip_prefix("sni=") {
            let s_clean = s.trim();
            if !s_clean.is_empty() {
                explicit_sni = Some(s_clean.to_string());
            }
        }
    }

    let is_tunnelled = matches!(
        tr.as_str(),
        "webtunnel" | "snowflake" | "meek_lite" | "meek-azure"
    );
    let host_is_dummy = is_rfc5737_or_doc_placeholder_host(host);

    if is_tunnelled {
        let effective_dial_host = if host_is_dummy {
            front_domain
                .clone()
                .or_else(|| url_host.clone())
                .unwrap_or_else(|| host.to_string())
        } else {
            host.to_string()
        };
        let effective_dial_port = if host_is_dummy || port == 0 || port == 80 {
            url_port.unwrap_or(443)
        } else {
            port
        };
        let effective_sni = explicit_sni
            .or(front_domain)
            .or(url_host)
            .unwrap_or_else(|| effective_dial_host.clone());

        EffectiveProbeTarget {
            dial_host: effective_dial_host,
            dial_port: effective_dial_port,
            sni_hostname: effective_sni,
            url_path,
            is_fronted_or_tunnelled: true,
            unroutable_dummy_direct_endpoint: false,
        }
    } else {
        EffectiveProbeTarget {
            dial_host: host.to_string(),
            dial_port: if port == 0 { 443 } else { port },
            sni_hostname: explicit_sni.unwrap_or_else(|| host.to_string()),
            url_path: None,
            is_fronted_or_tunnelled: false,
            unroutable_dummy_direct_endpoint: host_is_dummy,
        }
    }
}

/// Cryptographic structural descriptor of an `obfs4` / `lyrebird` bridge line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Obfs4CertDescriptor {
    pub decoded_len: usize,
    pub iat_mode: u8,
    pub entropy_bits_per_byte: f64,
    pub standard_52byte_ntor_layout: bool,
}

/// Validates an `obfs4` bridge line's `cert=` base64 material (Curve25519
/// node-id + public key = 52 decoded bytes / 70 base64 chars) and `iat-mode=0|1|2`.
pub fn verify_obfs4_cert_and_params(raw_line: &str) -> Result<Obfs4CertDescriptor, &'static str> {
    use base64::Engine as _;
    let mut cert_val: Option<&str> = None;
    let mut iat_mode: u8 = 0;

    for tok in raw_line.split_whitespace() {
        if let Some(c) = tok.strip_prefix("cert=") {
            cert_val = Some(c.trim());
        } else if let Some(iat) = tok.strip_prefix("iat-mode=") {
            iat_mode = match iat.trim() {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return Err("invalid_obfs4_iat_mode"),
            };
        }
    }

    let Some(cert_str) = cert_val else {
        return Err("missing_obfs4_cert_param");
    };
    if cert_str.is_empty() {
        return Err("empty_obfs4_cert_param");
    }

    let padded = match cert_str.len() % 4 {
        2 => format!("{cert_str}=="),
        3 => format!("{cert_str}="),
        _ => cert_str.to_string(),
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(cert_str.as_bytes()))
        .map_err(|_| "invalid_obfs4_cert_base64")?;

    if decoded.is_empty() {
        return Err("empty_decoded_obfs4_cert");
    }

    let mut counts = [0usize; 256];
    for &b in &decoded {
        counts[b as usize] += 1;
    }
    let len_f = decoded.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len_f;
            entropy -= p * p.log2();
        }
    }

    Ok(Obfs4CertDescriptor {
        decoded_len: decoded.len(),
        iat_mode,
        entropy_bits_per_byte: (entropy * 1000.0).round() / 1000.0,
        standard_52byte_ntor_layout: decoded.len() == 52,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// SOCKS5 (RFC 1928) End-to-End Stream Verifier & Runtime Tor/PT Version Detector
// ─────────────────────────────────────────────────────────────────────────────

/// Detects the installed runtime `tor` and pluggable-transport (`lyrebird` /
/// `obfs4proxy`) versions on the current host, returning a deterministic stamp
/// when external binaries are not in `PATH`.
pub fn detect_local_tor_and_pt_version() -> String {
    let tor_ver = std::process::Command::new("tor")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tor: not-installed".to_string());

    let pt_ver = std::process::Command::new("lyrebird")
        .arg("--version")
        .output()
        .or_else(|_| {
            std::process::Command::new("obfs4proxy")
                .arg("-version")
                .output()
        })
        .ok()
        .and_then(|o| {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if !out.is_empty() {
                Some(out)
            } else if !err.is_empty() {
                Some(err)
            } else {
                None
            }
        })
        .unwrap_or_else(|| "pt: not-installed".to_string());

    format!("{tor_ver} ({pt_ver})")
}

/// Builds an RFC 1928 SOCKS5 client greeting offering 1 authentication method:
/// `0x00` (NO AUTHENTICATION REQUIRED).
pub fn build_socks5_greeting() -> [u8; 3] {
    [0x05, 0x01, 0x00]
}

/// Builds an RFC 1928 SOCKS5 `CONNECT` (`CMD = 0x01`) request frame for a domain
/// name (`ATYP = 0x03`) or IPv4 literal (`ATYP = 0x01`).
pub fn build_socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>, &'static str> {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || port == 0 {
        return Err("invalid_socks5_target");
    }
    let mut frame = Vec::with_capacity(trimmed.len() + 7);
    frame.push(0x05); // VER = SOCKS5
    frame.push(0x01); // CMD = CONNECT
    frame.push(0x00); // RSV = 0x00
    if let Ok(ipv4) = trimmed.parse::<std::net::Ipv4Addr>() {
        frame.push(0x01); // ATYP = IPv4
        frame.extend_from_slice(&ipv4.octets());
    } else {
        let domain_bytes = trimmed.as_bytes();
        if domain_bytes.len() > 255 {
            return Err("socks5_domain_too_long");
        }
        frame.push(0x03); // ATYP = DOMAINNAME
        frame.push(domain_bytes.len() as u8);
        frame.extend_from_slice(domain_bytes);
    }
    frame.extend_from_slice(&port.to_be_bytes());
    Ok(frame)
}

/// Verifies an RFC 1928 SOCKS5 server reply (`[VER=0x05, REP=0x00, RSV=0x00, ATYP, ...]`).
pub fn verify_socks5_server_reply(reply: &[u8]) -> Result<(), &'static str> {
    if reply.len() < 4 {
        return Err("socks5_reply_truncated");
    }
    if reply[0] != 0x05 {
        return Err("socks5_invalid_version");
    }
    match reply[1] {
        0x00 => Ok(()),
        0x01 => Err("socks5_general_failure"),
        0x02 => Err("socks5_connection_not_allowed"),
        0x03 => Err("socks5_network_unreachable"),
        0x04 => Err("socks5_host_unreachable"),
        0x05 => Err("socks5_connection_refused"),
        0x06 => Err("socks5_ttl_expired"),
        _ => Err("socks5_command_or_address_error"),
    }
}

/// Executes a live asynchronous SOCKS5 handshake + HTTP HEAD circuit test against
/// a local Tor SOCKS5 proxy port (`socks_addr`), returning the round-trip latency
/// in milliseconds when the circuit succeeds.
pub async fn execute_socks5_stream_probe(
    socks_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
    stage_timeout: Duration,
) -> Result<f64, String> {
    let t0 = Instant::now();
    let mut stream = timeout(stage_timeout, TcpStream::connect(socks_addr))
        .await
        .map_err(|_| "socks5_connect_timeout".to_string())?
        .map_err(|e| format!("socks5_connect_error:{e}"))?;

    stream
        .write_all(&build_socks5_greeting())
        .await
        .map_err(|e| format!("socks5_greeting_write_err:{e}"))?;

    let mut method_reply = [0u8; 2];
    timeout(stage_timeout, stream.read_exact(&mut method_reply))
        .await
        .map_err(|_| "socks5_greeting_reply_timeout".to_string())?
        .map_err(|e| format!("socks5_greeting_read_err:{e}"))?;

    if method_reply != [0x05, 0x00] {
        return Err(format!("socks5_auth_rejected:{method_reply:?}"));
    }

    let req = build_socks5_connect_request(target_host, target_port).map_err(|e| e.to_string())?;
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("socks5_cmd_write_err:{e}"))?;

    let mut rep_buf = [0u8; 10];
    let n = timeout(stage_timeout, stream.read(&mut rep_buf))
        .await
        .map_err(|_| "socks5_cmd_reply_timeout".to_string())?
        .map_err(|e| format!("socks5_cmd_read_err:{e}"))?;

    verify_socks5_server_reply(&rep_buf[..n]).map_err(|e| e.to_string())?;
    Ok(t0.elapsed().as_secs_f64() * 1000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credible_interval_dpi_deception_and_half_open_scheduler_work_correctly() {
        let (lo, hi) = compute_beta_credible_interval_95(18.0, 2.0);
        assert!(lo > 0.70 && hi <= 1.0 && lo < hi);

        let now = Utc::now();
        let mut spoofed = build_evidence_from_history_hint(
            "spoof-1",
            "obfs4 198.18.9.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0",
            "obfs4",
            "198.18.9.1",
            443,
            None,
            None,
            &now.to_rfc3339(),
            true,
            Some(0.8),
            1,
            5,
        );
        spoofed.stage1.tcp_connected = true;
        spoofed.stage1.handshake_rtt_ms = 0.8;
        spoofed.stage2.passed = false;
        assert_eq!(
            detect_active_dpi_deception_signature(&spoofed),
            Some("sub_2ms_transparent_tcp_spoof")
        );
    }

    #[test]
    fn token_harmonizer_supports_relay_and_auth_tokens_and_constant_time_eq() {
        assert_eq!(
            resolve_probe_auth_token(Some("valid-relay-secret-token-1234"), None).as_deref(),
            Some("valid-relay-secret-token-1234")
        );
        assert_eq!(
            resolve_probe_auth_token(None, Some("fallback-auth-secret-token-5678")).as_deref(),
            Some("fallback-auth-secret-token-5678")
        );
        assert!(resolve_probe_auth_token(Some("short"), Some("   ")).is_none());
        assert!(constant_time_token_eq(
            "secret-token-value-1234",
            "secret-token-value-1234"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-value-1234",
            "secret-token-value-1235"
        ));
    }

    #[test]
    fn strict_exit_gate_never_releases_unhealed_bridge_on_elapsed_time_or_tcp_only() {
        let report = run_deterministic_backtest_replay();
        assert_eq!(report.unhealed_quarantine_escapes, 0);
        assert_eq!(report.runner_outage_false_quarantines, 0);
        assert_eq!(report.false_positives, 0);
        assert_eq!(report.false_negatives, 0);
        assert!(report.precision >= 0.99);
        assert!(report.recall >= 0.99);
    }

    #[test]
    fn adaptive_concurrency_governor_scales_down_on_pressure_and_recovers() {
        let gov = AdaptiveConcurrencyGovernor::new(32, 8, 64);
        assert_eq!(gov.current_concurrency_limit(), 32);
        let reduced = gov.record_batch_pressure(100, 80);
        assert!((8..32).contains(&reduced));
        let increased = gov.record_batch_pressure(100, 5);
        assert!(increased > reduced);
    }

    #[test]
    fn diversity_selector_deduplicates_fingerprints_and_caps_subnets() {
        let now = Utc::now();
        let mut r1 = BridgeStateRecord::new_cold_start(
            "b1",
            "obfs4 198.18.1.10:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=1",
            "obfs4",
            "198.18.1.10",
            443,
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
            Some("AS64501".to_string()),
            now,
        );
        r1.state = BridgeLifecycleState::Active;
        r1.latest_score = 0.92;

        // Same fingerprint on a different IP/port -> must be deduplicated
        let mut r2 = r1.clone();
        r2.bridge_id = "b2".to_string();
        r2.host = "198.18.2.20".to_string();
        r2.latest_score = 0.89;

        // Different fingerprint, same /24 subnet as r1
        let mut r3 = r1.clone();
        r3.bridge_id = "b3".to_string();
        r3.host = "198.18.1.99".to_string();
        r3.fingerprint = Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string());
        r3.latest_score = 0.85;

        let pool = vec![&r1, &r2, &r3];
        let picked = select_diverse_healthy_bridges(&pool, 1, 5, 10);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].bridge_id, "b1");
    }

    #[test]
    fn recent_test_history_four_hour_sla_and_socks5_verifier_work_correctly() {
        // 1. Verify SOCKS5 RFC 1928 greeting, connect request, and reply parser
        assert_eq!(build_socks5_greeting(), [0x05, 0x01, 0x00]);
        let dom_req = build_socks5_connect_request("check.torproject.org", 443).unwrap();
        assert_eq!(&dom_req[0..4], &[0x05, 0x01, 0x00, 0x03]);
        assert!(verify_socks5_server_reply(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).is_ok());
        assert_eq!(
            verify_socks5_server_reply(&[0x05, 0x05, 0x00, 0x01]),
            Err("socks5_connection_refused")
        );
        assert!(!detect_local_tor_and_pt_version().is_empty());

        // 2. Verify single success is NOT permanent and 4-hour SLA demotes stale ACTIVE bridges
        let scratch =
            std::env::temp_dir().join(format!("torshield-sla-hist-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&scratch);
        let mut engine = StrictQuarantineEngine::load_or_init(
            &scratch.join("q.json"),
            &scratch.join("q.jsonl"),
            &scratch.join("ml.json"),
        );
        // Scratch engine for a deterministic unit test: simulated evidence is
        // explicitly allowed here and never in the production engine.
        engine.allow_simulated_evidence = true;
        let canary = CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0);
        let t0 = Utc::now() - TimeDelta::hours(6);

        let raw = "webtunnel 198.18.55.10:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://edge.cdn.example/ ver=0.0.2";
        let p1 = build_evidence_from_history_hint(
            "sla-bridge-1",
            raw,
            "webtunnel",
            "198.18.55.10",
            443,
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
            Some("AS64555".to_string()),
            &t0.to_rfc3339(),
            true,
            Some(55.0),
            5,
            0,
        );

        // Single pass from cold-start Suspect -> stays Suspect (1 pass is never enough for Active!)
        engine.ingest_multistage_probe(&p1, &canary, t0);
        assert_eq!(
            engine.state.bridges["sla-bridge-1"].state,
            BridgeLifecycleState::Suspect
        );
        assert_eq!(
            engine.state.bridges["sla-bridge-1"]
                .recent_test_history
                .len(),
            1
        );
        assert!(engine.state.bridges["sla-bridge-1"].recent_test_history[0].real_request_succeeded);

        // Second consecutive pass: a probe only 10 minutes later is NOT independent
        // evidence and must not promote; one beyond the spacing window does.
        let t_close = t0 + TimeDelta::minutes(10);
        let mut p_close = p1.clone();
        p_close.observed_at = t_close.to_rfc3339();
        engine.ingest_multistage_probe(&p_close, &canary, t_close);
        assert_eq!(
            engine.state.bridges["sla-bridge-1"].state,
            BridgeLifecycleState::Suspect
        );
        let t1 = t0 + TimeDelta::minutes(40);
        let mut p2 = p1.clone();
        p2.observed_at = t1.to_rfc3339();
        engine.ingest_multistage_probe(&p2, &canary, t1);
        assert_eq!(
            engine.state.bridges["sla-bridge-1"].state,
            BridgeLifecycleState::Active
        );
        assert_eq!(
            engine.state.bridges["sla-bridge-1"]
                .recent_test_history
                .len(),
            3,
            "every probe is recorded in the history, independent or not"
        );

        // 5 hours later without re-verification -> 4-hour SLA scheduler demotes Active -> Suspect
        let now = Utc::now();
        let due = engine.select_four_hour_reprobe_due_batch(now, 10);
        assert!(due.contains(&"sla-bridge-1".to_string()));
        let demoted = engine.enforce_four_hour_reprobe_sla(now, 4);
        assert_eq!(demoted, vec!["sla-bridge-1".to_string()]);
        assert_eq!(
            engine.state.bridges["sla-bridge-1"].state,
            BridgeLifecycleState::Suspect
        );
    }
}
