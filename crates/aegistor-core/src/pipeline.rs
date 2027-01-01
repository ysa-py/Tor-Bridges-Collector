//! Honest 4-stage verification pipeline.
//!
//! Stage 1 structural/crypto syntax, Stage 2 TCP reachability+jitter,
//! Stage 3 transport TLS/SNI/PT handshake, Stage 4 real Tor bootstrap with
//! SOCKS5 end-to-end data transfer. `VERIFIED` requires Stage-4 evidence
//! with bytes actually transferred. Runner/CI evidence is labelled with its
//! own vantage and never presented as on-device Iran-ISP verification.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    S1Syntax,
    S2Tcp,
    S3Handshake,
    S4DataTransfer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vantage {
    /// GitHub Actions / CI runner outside the censored network.
    CiRunner,
    /// The user's own device on their ISP (e.g. MCI, Irancell, Shatel).
    OnDevice,
    /// Imported/shared bundle; provenance only, no local evidence.
    Imported,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub stage: Stage,
    pub vantage: Vantage,
    pub success: bool,
    pub rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub packet_loss_pct: Option<f64>,
    /// Bytes transferred through a real circuit (Stage 4 only).
    pub bytes_transferred: u64,
    pub circuit_built: bool,
    pub failure: Option<FailureMode>,
    pub observed_at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    SniBlock,
    RstInjection,
    UdpThrottling,
    DnsPoisoning,
    /// Sustained throughput collapse without RST evidence (throttling),
    /// deliberately not labelled RST injection.
    Throttling,
    ClockSkew,
    DeadRelay,
    TlsTampering,
    Timeout,
    Unknown,
}

impl FailureMode {
    pub fn countermeasure(self) -> &'static str {
        match self {
            Self::SniBlock => {
                "switch transport (webtunnel/snowflake) or enable ClientHello fragmentation"
            }
            Self::RstInjection => {
                "migrate to next ranked bridge; prefer obfs4/webtunnel over vanilla"
            }
            Self::UdpThrottling => "prefer TCP-based transports; snowflake may degrade",
            Self::DnsPoisoning => "use built-in DoH/DoT resolver with pinned fallback IPs",
            Self::Throttling => {
                "prefer another transport/bridge; retest at a different hour before quarantining"
            }
            Self::ClockSkew => "sync device clock; Tor consensus checks fail when skewed",
            Self::DeadRelay => "quarantine bridge and fail over",
            Self::TlsTampering => "do not trust this path; switch transport and report",
            Self::Timeout => "retry with bounded deadline, then fail over",
            Self::Unknown => "collect diagnostics bundle and retest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Real Stage-4 data transfer observed. The only VERIFIED state.
    Verified,
    /// Stage 3 handshake ok; reachable/fronted, NOT verified.
    ReachableFronted,
    /// Stage 2 TCP ok only.
    TcpReachable,
    /// Stage 1 syntax ok only.
    SyntaxValid,
    Failed,
    Unverified,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::ReachableFronted => "REACHABLE (not verified)",
            Self::TcpReachable => "TCP REACHABLE (not verified)",
            Self::SyntaxValid => "SYNTAX VALID (not verified)",
            Self::Failed => "FAILED",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

impl Evidence {
    /// Structural consistency. Inconsistent records (NaN/negative metrics,
    /// success with a failure mode, circuit/bytes claimed below Stage 4,
    /// metrics claimed for a syntax check) are evidence of nothing and are
    /// ignored by every verdict function — never a fake pass.
    pub fn validate(&self) -> Result<(), &'static str> {
        // Far-future timestamps (year > 2100) are corrupt/forged: one
        // would poison latest-success/failure ordering forever.
        if !(0..=4_102_444_800).contains(&self.observed_at_unix) {
            return Err("observed_at_unix is negative or far-future");
        }
        for (v, max) in [
            (self.rtt_ms, 600_000.0),
            (self.jitter_ms, 600_000.0),
            (self.packet_loss_pct, 100.0),
        ] {
            if let Some(x) = v {
                if !x.is_finite() || !(0.0..=max).contains(&x) {
                    return Err("metric is non-finite or out of range");
                }
            }
        }
        if self.success && self.failure.is_some() {
            return Err("success record carries a failure mode");
        }
        if (self.bytes_transferred > 0 || self.circuit_built)
            && !(self.stage == Stage::S4DataTransfer && self.success)
        {
            return Err("circuit/bytes claimed outside a successful Stage 4");
        }
        if self.stage == Stage::S1Syntax
            && (self.rtt_ms.is_some() || self.jitter_ms.is_some() || self.packet_loss_pct.is_some())
        {
            return Err("network metrics claimed for a syntax check");
        }
        Ok(())
    }
    pub fn is_consistent(&self) -> bool {
        self.validate().is_ok()
    }
    fn effective_stage(&self) -> Option<Stage> {
        if !self.success || !self.is_consistent() {
            return None;
        }
        let real_s4 =
            self.stage == Stage::S4DataTransfer && self.circuit_built && self.bytes_transferred > 0;
        Some(if self.stage == Stage::S4DataTransfer && !real_s4 {
            // Bootstrap claim without data is at most handshake-level.
            Stage::S3Handshake
        } else {
            self.stage
        })
    }
}

/// Derive the verdict from the strongest *successful, consistent* evidence.
/// A Stage-4 record without circuit+bytes does not verify anything.
pub fn verdict(evidence: &[Evidence]) -> Verdict {
    let mut best: Option<Stage> = None;
    let mut any_failure = false;
    for e in evidence {
        // Imported evidence is provenance only: a bundle claiming Stage-4
        // success must never verify a bridge here, and an imported
        // failure must not fail one either.
        if e.vantage == Vantage::Imported {
            continue;
        }
        if let Some(effective) = e.effective_stage() {
            if best.is_none_or(|b| effective > b) {
                best = Some(effective);
            }
        } else if !e.success && e.is_consistent() {
            any_failure = true;
        }
    }
    match best {
        Some(Stage::S4DataTransfer) => Verdict::Verified,
        Some(Stage::S3Handshake) => Verdict::ReachableFronted,
        Some(Stage::S2Tcp) => Verdict::TcpReachable,
        Some(Stage::S1Syntax) => Verdict::SyntaxValid,
        None if any_failure => Verdict::Failed,
        None => Verdict::Unverified,
    }
}

/// Verdict from evidence of one vantage only. CI-runner Stage-4 success is
/// `VERIFIED` *from CI*; it says nothing about the user's Iran ISP, and
/// this function is how callers keep the two apart.
pub fn verdict_for_vantage(evidence: &[Evidence], vantage: Vantage) -> Verdict {
    let filtered: Vec<Evidence> = evidence
        .iter()
        .filter(|e| e.vantage == vantage)
        .cloned()
        .collect();
    verdict(&filtered)
}

/// True only with real Stage-4 data transfer observed on this device.
pub fn verified_on_device(evidence: &[Evidence]) -> bool {
    verdict_for_vantage(evidence, Vantage::OnDevice) == Verdict::Verified
}

/// Current-state verdict for one vantage: a consistent failure at or
/// after every success means the bridge is failing *now* (same-second
/// ordering is unknowable, so it resolves conservatively), however good
/// its history was.
pub fn verdict_current_for_vantage(evidence: &[Evidence], vantage: Vantage) -> Verdict {
    let pool: Vec<&Evidence> = evidence.iter().filter(|e| e.vantage == vantage).collect();
    let latest_success = pool
        .iter()
        .filter(|e| e.effective_stage().is_some())
        .map(|e| e.observed_at_unix)
        .max();
    let latest_failure = pool
        .iter()
        .filter(|e| !e.success && e.is_consistent())
        .map(|e| e.observed_at_unix)
        .max();
    match (latest_success, latest_failure) {
        (Some(s), Some(f)) if f >= s => Verdict::Failed,
        _ => verdict_for_vantage(evidence, vantage),
    }
}

/// Current-state verdict. On-device evidence, when present, decides:
/// a newer CI-runner success must not mask a failure on the user's Iran
/// ISP, and vice versa a CI failure does not override on-device success.
/// Imported evidence never decides anything.
pub fn verdict_current(evidence: &[Evidence]) -> Verdict {
    let has_consistent = |v: Vantage| evidence.iter().any(|e| e.vantage == v && e.is_consistent());
    if has_consistent(Vantage::OnDevice) {
        verdict_current_for_vantage(evidence, Vantage::OnDevice)
    } else if has_consistent(Vantage::CiRunner) {
        verdict_current_for_vantage(evidence, Vantage::CiRunner)
    } else {
        Verdict::Unverified
    }
}

/// Bounded per-stage deadlines; total budget is the sum and never grows
/// with candidate count (no run-deadline degradation).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct StageDeadlines {
    pub s1_ms: u64,
    pub s2_ms: u64,
    pub s3_ms: u64,
    pub s4_ms: u64,
}

impl Default for StageDeadlines {
    fn default() -> Self {
        Self {
            s1_ms: 50,
            s2_ms: 3_000,
            s3_ms: 8_000,
            s4_ms: 45_000,
        }
    }
}

impl StageDeadlines {
    /// Hard caps: a corrupt/hostile config cannot create an unbounded run.
    pub fn bounded(&self) -> StageDeadlines {
        StageDeadlines {
            s1_ms: self.s1_ms.min(5_000),
            s2_ms: self.s2_ms.min(30_000),
            s3_ms: self.s3_ms.min(60_000),
            s4_ms: self.s4_ms.min(180_000),
        }
    }
    pub fn total_ms(&self) -> u64 {
        let d = self.bounded();
        d.s1_ms
            .saturating_add(d.s2_ms)
            .saturating_add(d.s3_ms)
            .saturating_add(d.s4_ms)
    }
    /// Deadline for one candidate given remaining run budget. The returned
    /// stages are clamped to fit inside `remaining_run_ms` (later stages
    /// may be 0 = no budget left; report those stages as not-tested, never
    /// as failed). `None` means even Stage 1+2 do not fit.
    pub fn for_candidate(&self, remaining_run_ms: u64) -> Option<StageDeadlines> {
        let d = self.bounded();
        if remaining_run_ms == 0
            || d.s1_ms.saturating_add(d.s2_ms) == 0
            || remaining_run_ms < d.s1_ms.saturating_add(d.s2_ms)
        {
            return None;
        }
        let mut left = remaining_run_ms;
        let mut take = |want: u64| {
            let got = want.min(left);
            left -= got;
            got
        };
        Some(StageDeadlines {
            s1_ms: take(d.s1_ms),
            s2_ms: take(d.s2_ms),
            s3_ms: take(d.s3_ms),
            s4_ms: take(d.s4_ms),
        })
    }
}

/// Cooperative cancellation flag shared with probe workers. Checked
/// between stages; a cancelled candidate is not-tested, not failed.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// May a stage with this deadline still start, given elapsed run time?
    pub fn stage_may_start(&self, deadline_ms: u64, elapsed_ms: u64) -> bool {
        !self.is_cancelled() && deadline_ms > 0 && elapsed_ms < deadline_ms
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    fn ev(stage: Stage, success: bool, bytes: u64, circuit: bool) -> Evidence {
        Evidence {
            stage,
            vantage: Vantage::OnDevice,
            success,
            rtt_ms: Some(100.0),
            jitter_ms: None,
            packet_loss_pct: None,
            bytes_transferred: bytes,
            circuit_built: circuit,
            failure: None,
            observed_at_unix: 0,
        }
    }
    #[test]
    fn only_real_s4_verifies() {
        assert_eq!(
            verdict(&[ev(Stage::S3Handshake, true, 0, false)]),
            Verdict::ReachableFronted
        );
        assert_eq!(
            verdict(&[ev(Stage::S4DataTransfer, true, 0, true)]),
            Verdict::ReachableFronted
        );
        assert_eq!(
            verdict(&[ev(Stage::S4DataTransfer, true, 1024, false)]),
            Verdict::ReachableFronted
        );
        assert_eq!(
            verdict(&[ev(Stage::S4DataTransfer, true, 1024, true)]),
            Verdict::Verified
        );
        assert_eq!(verdict(&[]), Verdict::Unverified);
        assert_eq!(
            verdict(&[ev(Stage::S2Tcp, false, 0, false)]),
            Verdict::Failed
        );
    }
    #[test]
    fn deadline_budget_exhaustion_is_not_failure() {
        let d = StageDeadlines::default();
        assert!(d.for_candidate(1_000).is_none());
        assert!(d.for_candidate(d.total_ms()).is_some());
    }
}

/// Stage-2 probe statistics from raw samples (`None` = lost/timed out).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProbeStats {
    pub sent: usize,
    pub received: usize,
    pub mean_rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub packet_loss_pct: f64,
}

pub fn probe_stats(samples_ms: &[Option<f64>]) -> ProbeStats {
    // Non-finite, negative or absurd samples are lost probes, not data:
    // they must not poison the mean/jitter into NaN.
    let got: Vec<f64> = samples_ms
        .iter()
        .flatten()
        .copied()
        .filter(|x| x.is_finite() && (0.0..=600_000.0).contains(x))
        .collect();
    let sent = samples_ms.len();
    let loss = if sent == 0 {
        100.0
    } else {
        100.0 * (sent - got.len()) as f64 / sent as f64
    };
    // Incremental mean: no sum overflow on long sample lists.
    let mean = if got.is_empty() {
        None
    } else {
        let mut m = 0.0;
        for (i, x) in got.iter().enumerate() {
            m += (x - m) / (i + 1) as f64;
        }
        Some(m)
    };
    // Incremental mean of successive diffs: a plain sum overflows to
    // infinity on very long sample lists.
    let jitter = if got.len() >= 2 {
        let mut m = 0.0;
        let mut n = 0usize;
        for w in got.windows(2) {
            if let [a, b] = w {
                n += 1;
                m += ((b - a).abs() - m) / n as f64;
            }
        }
        (n > 0).then_some(m)
    } else {
        None
    };
    ProbeStats {
        sent,
        received: got.len(),
        mean_rtt_ms: mean,
        jitter_ms: jitter,
        packet_loss_pct: loss,
    }
}

/// Signals observed during a Stage-3 transport/TLS handshake.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct HandshakeSignals {
    pub tcp_ok: bool,
    pub rst_after_client_hello: bool,
    pub rst_before_client_hello: bool,
    pub cert_mismatch: bool,
    pub throughput_collapsed: bool,
    pub udp_no_response: bool,
    pub dns_answers_reserved: bool,
    pub clock_skew_secs: i64,
}

/// Classify a Stage-3 failure into a DPI failure mode. `None` = no failure
/// signal present. Order matters: clock skew and cert tampering outrank
/// transport guesses because they invalidate every other reading.
pub fn classify_handshake(s: &HandshakeSignals) -> Option<FailureMode> {
    if s.clock_skew_secs.unsigned_abs() > 300 {
        return Some(FailureMode::ClockSkew);
    }
    if s.cert_mismatch {
        return Some(FailureMode::TlsTampering);
    }
    if s.dns_answers_reserved {
        return Some(FailureMode::DnsPoisoning);
    }
    if s.rst_after_client_hello {
        return Some(FailureMode::SniBlock);
    }
    if s.rst_before_client_hello {
        return Some(FailureMode::RstInjection);
    }
    if s.udp_no_response {
        return Some(FailureMode::UdpThrottling);
    }
    if s.throughput_collapsed {
        return Some(FailureMode::Throttling);
    }
    if !s.tcp_ok {
        return Some(FailureMode::DeadRelay);
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_ext {
    use super::*;
    fn ev(stage: Stage, success: bool, bytes: u64, circuit: bool) -> Evidence {
        Evidence {
            stage,
            vantage: Vantage::OnDevice,
            success,
            rtt_ms: Some(100.0),
            jitter_ms: None,
            packet_loss_pct: None,
            bytes_transferred: bytes,
            circuit_built: circuit,
            failure: None,
            observed_at_unix: 0,
        }
    }
    #[test]
    fn probe_stats_loss_and_jitter() {
        let st = probe_stats(&[Some(100.0), None, Some(140.0), Some(120.0)]);
        assert_eq!(st.received, 3);
        assert!((st.packet_loss_pct - 25.0).abs() < 1e-9);
        assert!((st.mean_rtt_ms.unwrap() - 120.0).abs() < 1e-9);
        assert!(st.jitter_ms.unwrap() > 0.0);
        assert_eq!(probe_stats(&[]).packet_loss_pct, 100.0);
    }
    #[test]
    fn handshake_classification_priority() {
        let s = HandshakeSignals {
            tcp_ok: true,
            rst_after_client_hello: true,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), Some(FailureMode::SniBlock));
        let s = HandshakeSignals {
            tcp_ok: true,
            cert_mismatch: true,
            rst_after_client_hello: true,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), Some(FailureMode::TlsTampering));
        let s = HandshakeSignals {
            tcp_ok: true,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), None);
    }

    #[test]
    fn inconsistent_evidence_never_verifies() {
        let mut e = ev(Stage::S4DataTransfer, true, 1024, true);
        e.rtt_ms = Some(f64::NAN);
        assert_eq!(verdict(&[e.clone()]), Verdict::Unverified);
        e.rtt_ms = Some(-5.0);
        assert_eq!(verdict(&[e.clone()]), Verdict::Unverified);
        e.rtt_ms = Some(100.0);
        e.failure = Some(FailureMode::Timeout);
        assert_eq!(verdict(&[e.clone()]), Verdict::Unverified);
        // Bytes claimed at Stage 2 are not data-transfer evidence.
        let e2 = ev(Stage::S2Tcp, true, 9999, true);
        assert_eq!(verdict(&[e2]), Verdict::Unverified);
        // Metrics claimed for syntax are inconsistent.
        let mut e3 = ev(Stage::S1Syntax, true, 0, false);
        e3.rtt_ms = Some(10.0);
        assert_eq!(verdict(&[e3]), Verdict::Unverified);
    }
    #[test]
    fn ci_evidence_is_not_on_device_verification() {
        let mut e = ev(Stage::S4DataTransfer, true, 1024, true);
        e.vantage = Vantage::CiRunner;
        assert_eq!(verdict(&[e.clone()]), Verdict::Verified);
        assert!(!verified_on_device(&[e.clone()]));
        assert_eq!(
            verdict_for_vantage(&[e], Vantage::OnDevice),
            Verdict::Unverified
        );
    }
    #[test]
    fn newer_failure_overrides_stale_success_currently() {
        let mut ok = ev(Stage::S4DataTransfer, true, 1024, true);
        ok.observed_at_unix = 100;
        let mut bad = ev(Stage::S2Tcp, false, 0, false);
        bad.observed_at_unix = 200;
        assert_eq!(verdict(&[ok.clone(), bad.clone()]), Verdict::Verified);
        assert_eq!(verdict_current(&[ok, bad]), Verdict::Failed);
    }
    #[test]
    fn deadlines_bounded_clamped_and_cancellable() {
        let huge = StageDeadlines {
            s1_ms: u64::MAX,
            s2_ms: u64::MAX,
            s3_ms: u64::MAX,
            s4_ms: u64::MAX,
        };
        assert!(huge.total_ms() <= 275_000);
        let d = StageDeadlines::default();
        let clamped = d.for_candidate(4_000).unwrap();
        assert!(clamped.total_ms() <= 4_000);
        assert_eq!(clamped.s4_ms, 0); // no budget: not-tested, not failed
        let flag = CancelFlag::new();
        assert!(flag.stage_may_start(1_000, 10));
        flag.cancel();
        assert!(!flag.stage_may_start(1_000, 10));
        assert!(!CancelFlag::new().stage_may_start(0, 0));
    }
    #[test]
    fn probe_stats_reject_poisoned_samples() {
        let st = probe_stats(&[Some(f64::NAN), Some(-1.0), Some(f64::INFINITY), Some(100.0)]);
        assert_eq!(st.received, 1);
        assert_eq!(st.mean_rtt_ms, Some(100.0));
        assert_eq!(st.packet_loss_pct, 75.0);
        assert!(st.jitter_ms.is_none());
    }
    #[test]
    fn classification_extremes_do_not_panic() {
        let s = HandshakeSignals {
            tcp_ok: true,
            clock_skew_secs: i64::MIN,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), Some(FailureMode::ClockSkew));
        let s = HandshakeSignals {
            tcp_ok: true,
            throughput_collapsed: true,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), Some(FailureMode::Throttling));
        let s = HandshakeSignals {
            tcp_ok: true,
            dns_answers_reserved: true,
            rst_after_client_hello: true,
            ..Default::default()
        };
        assert_eq!(classify_handshake(&s), Some(FailureMode::DnsPoisoning));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    fn ev(vantage: Vantage, success: bool, at: i64) -> Evidence {
        Evidence {
            stage: Stage::S4DataTransfer,
            vantage,
            success,
            rtt_ms: Some(100.0),
            jitter_ms: None,
            packet_loss_pct: None,
            bytes_transferred: if success { 1024 } else { 0 },
            circuit_built: success,
            failure: if success {
                None
            } else {
                Some(FailureMode::Timeout)
            },
            observed_at_unix: at,
        }
    }
    #[test]
    fn imported_evidence_never_verifies_or_fails() {
        let imp = ev(Vantage::Imported, true, 100);
        assert_eq!(verdict(std::slice::from_ref(&imp)), Verdict::Unverified);
        assert_eq!(verdict_current(&[imp]), Verdict::Unverified);
        assert!(!verified_on_device(&[ev(Vantage::Imported, true, 100)]));
        assert_eq!(
            verdict(&[ev(Vantage::Imported, false, 100)]),
            Verdict::Unverified
        );
    }
    #[test]
    fn ci_success_does_not_mask_on_device_failure_currently() {
        let device_fail = ev(Vantage::OnDevice, false, 100);
        let ci_ok = ev(Vantage::CiRunner, true, 200);
        assert_eq!(
            verdict_current(&[device_fail.clone(), ci_ok.clone()]),
            Verdict::Failed
        );
        // And a CI failure does not override on-device success.
        let device_ok = ev(Vantage::OnDevice, true, 100);
        let ci_fail = ev(Vantage::CiRunner, false, 200);
        assert_eq!(verdict_current(&[device_ok, ci_fail]), Verdict::Verified);
        let _ = (device_fail, ci_ok);
    }
    #[test]
    fn same_second_failure_and_far_future_evidence() {
        let ok = ev(Vantage::OnDevice, true, 100);
        let bad = ev(Vantage::OnDevice, false, 100);
        assert_eq!(verdict_current(&[ok, bad]), Verdict::Failed);
        let future = ev(Vantage::OnDevice, true, i64::MAX);
        assert_eq!(verdict(&[future]), Verdict::Unverified);
        let zero = StageDeadlines {
            s1_ms: 0,
            s2_ms: 0,
            s3_ms: 0,
            s4_ms: 0,
        };
        assert!(zero.for_candidate(0).is_none());
        assert!(zero.for_candidate(1_000).is_none());
    }
}
