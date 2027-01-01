//! 100% offline on-device AI: LinUCB contextual bandit, exponentially
//! decayed Thompson sampling with EWMA, CUSUM change-point detection,
//! 24-hour stability forecasting and a DPI failure-mode classifier.
//! Deterministic (seeded PRNG), no cloud, state is a few KB per bridge.

use crate::pipeline::FailureMode;
use serde::{Deserialize, Serialize};

/// Deterministic xorshift64* PRNG (reproducible decisions, no OS entropy
/// dependency on mobile).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Beta sample via gamma (Marsaglia–Tsang), adequate for bandit use.
    pub fn beta(&mut self, a: f64, b: f64) -> f64 {
        let x = self.gamma(a);
        let y = self.gamma(b);
        if x + y <= 0.0 {
            0.5
        } else {
            x / (x + y)
        }
    }
    fn gamma(&mut self, shape: f64) -> f64 {
        if shape < 1.0 {
            let u = self.next_f64().max(1e-12);
            return self.gamma(shape + 1.0) * u.powf(1.0 / shape);
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let mut x = self.normal();
            let mut v = 1.0 + c * x;
            if v <= 0.0 {
                continue;
            }
            v = v * v * v;
            let u = self.next_f64().max(1e-12);
            x *= x;
            if u < 1.0 - 0.0331 * x * x || u.ln() < 0.5 * x + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
    }
    fn normal(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ewma {
    pub value: f64,
    pub alpha: f64,
    pub samples: u64,
}
impl Ewma {
    pub fn new(alpha: f64) -> Self {
        Self {
            value: 0.0,
            alpha: alpha.clamp(0.01, 1.0),
            samples: 0,
        }
    }
    pub fn update(&mut self, x: f64) -> f64 {
        if self.samples == 0 {
            self.value = x;
        } else {
            self.value += self.alpha * (x - self.value);
        }
        self.samples += 1;
        self.value
    }
}

/// Per-bridge learned state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeStats {
    pub successes: f64,
    pub failures: f64,
    pub rtt_ewma_ms: Ewma,
    pub jitter_ewma_ms: Ewma,
    pub loss_ewma_pct: Ewma,
    pub reset_rate_ewma: Ewma,
    /// Success EWMA per hour-of-day (24 buckets) for censorship patterns.
    pub hourly_success: [f64; 24],
    pub hourly_samples: [u64; 24],
    pub last_seen_unix: i64,
}

impl Default for BridgeStats {
    fn default() -> Self {
        Self {
            successes: 1.0,
            failures: 1.0,
            rtt_ewma_ms: Ewma::new(0.2),
            jitter_ewma_ms: Ewma::new(0.2),
            loss_ewma_pct: Ewma::new(0.2),
            reset_rate_ewma: Ewma::new(0.2),
            hourly_success: [0.5; 24],
            hourly_samples: [0; 24],
            last_seen_unix: 0,
        }
    }
}

impl BridgeStats {
    /// Record an outcome; old evidence decays so ISP crackdowns are learned.
    pub fn record(
        &mut self,
        success: bool,
        rtt_ms: Option<f64>,
        reset: bool,
        hour: usize,
        now_unix: i64,
    ) {
        const DECAY: f64 = 0.98;
        self.successes *= DECAY;
        self.failures *= DECAY;
        if success {
            self.successes += 1.0;
        } else {
            self.failures += 1.0;
        }
        if let Some(r) = rtt_ms {
            self.rtt_ewma_ms.update(r);
        }
        self.reset_rate_ewma.update(if reset { 1.0 } else { 0.0 });
        let h = hour % 24;
        let x = if success { 1.0 } else { 0.0 };
        if self.hourly_samples[h] == 0 {
            self.hourly_success[h] = x;
        } else {
            self.hourly_success[h] += 0.2 * (x - self.hourly_success[h]);
        }
        self.hourly_samples[h] += 1;
        self.last_seen_unix = now_unix;
    }
    pub fn success_rate(&self) -> f64 {
        self.successes / (self.successes + self.failures).max(1e-9)
    }
    /// Wilson lower bound — honest confidence with little data.
    pub fn wilson_lower(&self) -> f64 {
        let n = self.successes + self.failures;
        if n <= 0.0 {
            return 0.0;
        }
        let p = self.successes / n;
        let z = 1.96;
        let denom = 1.0 + z * z / n;
        let centre = p + z * z / (2.0 * n);
        let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
        ((centre - margin) / denom).clamp(0.0, 1.0)
    }
    pub fn thompson_sample(&self, rng: &mut Rng) -> f64 {
        rng.beta(self.successes.max(0.1), self.failures.max(0.1))
    }
    /// 24h forecast: predicted success probability per hour with confidence.
    pub fn forecast_24h(&self) -> Vec<HourForecast> {
        (0..24)
            .map(|h| {
                let base = if self.hourly_samples[h] > 0 {
                    self.hourly_success[h]
                } else {
                    self.success_rate()
                };
                let blended = 0.6 * base + 0.4 * self.wilson_lower();
                let conf = (self.hourly_samples[h] as f64 / 20.0).min(1.0) * 70.0
                    + (self.successes + self.failures).min(50.0) / 50.0 * 30.0;
                HourForecast {
                    hour: h as u8,
                    success_probability_pct: (blended * 100.0).clamp(0.0, 100.0),
                    confidence_pct: conf.clamp(0.0, 100.0),
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourForecast {
    pub hour: u8,
    pub success_probability_pct: f64,
    pub confidence_pct: f64,
}

/// LinUCB contextual bandit over a fixed feature dimension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinUcb {
    pub dim: usize,
    /// A^{-1} maintained with Sherman–Morrison updates.
    pub a_inv: Vec<Vec<f64>>,
    pub b: Vec<f64>,
    pub alpha: f64,
}

impl LinUcb {
    pub fn new(dim: usize, alpha: f64) -> Self {
        let mut a_inv = vec![vec![0.0; dim]; dim];
        for (i, row) in a_inv.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        Self {
            dim,
            a_inv,
            b: vec![0.0; dim],
            alpha,
        }
    }
    fn theta(&self) -> Vec<f64> {
        self.a_inv
            .iter()
            .map(|row| row.iter().zip(&self.b).map(|(a, b)| a * b).sum())
            .collect()
    }
    /// UCB score for a context vector (padded/truncated to `dim`).
    pub fn score(&self, x: &[f64]) -> f64 {
        let theta = self.theta();
        let mean: f64 = theta.iter().zip(x).map(|(t, v)| t * v).sum();
        let mut var = 0.0;
        for i in 0..self.dim.min(x.len()) {
            for j in 0..self.dim.min(x.len()) {
                var += x[i] * self.a_inv[i][j] * x[j];
            }
        }
        mean + self.alpha * var.max(0.0).sqrt()
    }
    pub fn update(&mut self, x: &[f64], reward: f64) {
        let n = self.dim.min(x.len());
        // A^{-1} -= (A^{-1} x x^T A^{-1}) / (1 + x^T A^{-1} x)
        let ax: Vec<f64> = (0..n)
            .map(|i| (0..n).map(|j| self.a_inv[i][j] * x[j]).sum())
            .collect();
        let denom = 1.0 + (0..n).map(|i| x[i] * ax[i]).sum::<f64>();
        for i in 0..n {
            for j in 0..n {
                self.a_inv[i][j] -= ax[i] * ax[j] / denom;
            }
            self.b[i] += reward * x[i];
        }
    }
}

/// Context features for one bridge in one ISP/hour context, all in [0,1].
pub fn context_features(stats: &BridgeStats, hour: usize, transport_prior: f64) -> Vec<f64> {
    vec![
        1.0,
        stats.success_rate(),
        stats.wilson_lower(),
        (1.0 - (stats.rtt_ewma_ms.value / 2000.0)).clamp(0.0, 1.0),
        (1.0 - stats.reset_rate_ewma.value).clamp(0.0, 1.0),
        stats.hourly_success[hour % 24],
        transport_prior.clamp(0.0, 1.0),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Explanation {
    pub confidence_pct: f64,
    pub predicted_rtt_ms: f64,
    pub reset_risk_pct: f64,
    pub recent_success_pct: f64,
    pub reason: String,
}

pub fn explain(stats: &BridgeStats, score: f64) -> Explanation {
    let confidence = (stats.wilson_lower() * 100.0).clamp(0.0, 100.0);
    Explanation {
        confidence_pct: confidence,
        predicted_rtt_ms: stats.rtt_ewma_ms.value,
        reset_risk_pct: (stats.reset_rate_ewma.value * 100.0).clamp(0.0, 100.0),
        recent_success_pct: (stats.success_rate() * 100.0).clamp(0.0, 100.0),
        reason: format!(
            "score {score:.3}; recent success {:.0}%, Wilson confidence {:.0}%, predicted RTT {:.0} ms, reset risk {:.0}%",
            stats.success_rate() * 100.0,
            confidence,
            stats.rtt_ewma_ms.value,
            stats.reset_rate_ewma.value * 100.0
        ),
    }
}

/// CUSUM change-point detector for sudden ISP crackdowns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cusum {
    pub baseline_success: f64,
    pub slack: f64,
    pub threshold: f64,
    pub s_down: f64,
    pub alarms: u64,
}
impl Cusum {
    pub fn new(baseline_success: f64) -> Self {
        Self {
            baseline_success,
            slack: 0.05,
            threshold: 2.0,
            s_down: 0.0,
            alarms: 0,
        }
    }
    /// Feed one outcome; returns true when a crackdown alarm fires.
    pub fn observe(&mut self, success: bool) -> bool {
        let x = if success { 1.0 } else { 0.0 };
        self.s_down = (self.s_down + (self.baseline_success - self.slack - x)).max(0.0);
        if self.s_down >= self.threshold {
            self.s_down = 0.0;
            self.alarms += 1;
            true
        } else {
            false
        }
    }
}

/// Classify a failure from observable signals.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FailureSignals {
    pub tcp_rst_during_tls: bool,
    pub tls_alert_after_sni: bool,
    pub cert_mismatch: bool,
    pub dns_answers_poisoned: bool,
    pub udp_loss_pct: f64,
    pub clock_skew_secs: i64,
    pub tcp_timeout: bool,
    pub relay_refused: bool,
}

pub fn classify_failure(s: &FailureSignals) -> FailureMode {
    if s.clock_skew_secs.abs() > 300 {
        return FailureMode::ClockSkew;
    }
    if s.cert_mismatch {
        return FailureMode::TlsTampering;
    }
    if s.dns_answers_poisoned {
        return FailureMode::DnsPoisoning;
    }
    if s.tls_alert_after_sni {
        return FailureMode::SniBlock;
    }
    if s.tcp_rst_during_tls {
        return FailureMode::RstInjection;
    }
    if s.udp_loss_pct > 40.0 {
        return FailureMode::UdpThrottling;
    }
    if s.relay_refused {
        return FailureMode::DeadRelay;
    }
    if s.tcp_timeout {
        return FailureMode::Timeout;
    }
    FailureMode::Unknown
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    #[test]
    fn bandit_learns_good_arm() {
        let mut stats = BridgeStats::default();
        for _ in 0..30 {
            stats.record(true, Some(120.0), false, 20, 0);
        }
        assert!(stats.success_rate() > 0.9);
        assert!(stats.wilson_lower() > 0.7);
        let mut rng = Rng::new(42);
        assert!(stats.thompson_sample(&mut rng) > 0.5);
        assert_eq!(stats.forecast_24h().len(), 24);
    }
    #[test]
    fn linucb_prefers_rewarded_context() {
        let mut m = LinUcb::new(3, 0.5);
        for _ in 0..20 {
            m.update(&[1.0, 1.0, 0.0], 1.0);
            m.update(&[1.0, 0.0, 1.0], 0.0);
        }
        assert!(m.score(&[1.0, 1.0, 0.0]) > m.score(&[1.0, 0.0, 1.0]));
    }
    #[test]
    fn cusum_alarms_on_crackdown_not_on_noise() {
        let mut c = Cusum::new(0.9);
        assert!(!c.observe(false));
        let mut alarmed = false;
        for _ in 0..6 {
            alarmed |= c.observe(false);
        }
        assert!(alarmed);
    }
    #[test]
    fn classifier_priorities() {
        let s = FailureSignals {
            tcp_rst_during_tls: true,
            ..Default::default()
        };
        assert_eq!(classify_failure(&s), FailureMode::RstInjection);
        let s = FailureSignals {
            clock_skew_secs: 3600,
            tcp_rst_during_tls: true,
            ..Default::default()
        };
        assert_eq!(classify_failure(&s), FailureMode::ClockSkew);
    }
}
