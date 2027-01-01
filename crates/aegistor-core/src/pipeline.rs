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

/// Derive the verdict from the strongest *successful* evidence. A Stage-4
/// record without circuit+bytes does not verify anything.
pub fn verdict(evidence: &[Evidence]) -> Verdict {
    let mut best: Option<Stage> = None;
    let mut any_failure = false;
    for e in evidence {
        if e.success {
            let real_s4 =
                e.stage == Stage::S4DataTransfer && e.circuit_built && e.bytes_transferred > 0;
            let effective = if e.stage == Stage::S4DataTransfer && !real_s4 {
                // Bootstrap claim without data is at most handshake-level.
                Stage::S3Handshake
            } else {
                e.stage
            };
            if best.is_none_or(|b| effective > b) {
                best = Some(effective);
            }
        } else {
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
    pub fn total_ms(&self) -> u64 {
        self.s1_ms + self.s2_ms + self.s3_ms + self.s4_ms
    }
    /// Deadline for one candidate given remaining run budget; `None` means
    /// the run budget is exhausted and the candidate must be reported as
    /// not-tested, never as failed.
    pub fn for_candidate(&self, remaining_run_ms: u64) -> Option<StageDeadlines> {
        (remaining_run_ms >= self.s1_ms + self.s2_ms).then_some(*self)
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
    let got: Vec<f64> = samples_ms.iter().flatten().copied().collect();
    let sent = samples_ms.len();
    let loss = if sent == 0 {
        100.0
    } else {
        100.0 * (sent - got.len()) as f64 / sent as f64
    };
    let mean = (!got.is_empty()).then(|| got.iter().sum::<f64>() / got.len() as f64);
    let jitter = if got.len() >= 2 {
        let diffs: f64 = got.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some(diffs / (got.len() - 1) as f64)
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
    if s.clock_skew_secs.abs() > 300 {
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
        return Some(FailureMode::RstInjection);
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
}
