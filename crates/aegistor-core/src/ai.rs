//! 100% offline on-device AI: LinUCB contextual bandit, exponentially
//! decayed Thompson sampling with EWMA, CUSUM change-point detection,
//! 24-hour stability forecasting and a DPI failure-mode classifier.
//! Deterministic (seeded PRNG), no cloud, state is a few KB per bridge.

use crate::pipeline::FailureMode;
use serde::{Deserialize, Serialize};

/// Finite-or-fallback: the AI state can arrive via serde from disk, so
/// every public entry point sanitises instead of trusting stored floats.
/// NaN/Inf must never propagate into a score, forecast or explanation.
fn finite_or(x: f64, fallback: f64) -> f64 {
    if x.is_finite() {
        x
    } else {
        fallback
    }
}
fn clamp_prob(x: f64) -> f64 {
    finite_or(x, 0.5).clamp(0.0, 1.0)
}
fn sane_count(x: f64) -> f64 {
    // Decayed pseudo-counts; cap keeps Wilson/Thompson arithmetic finite.
    finite_or(x, 1.0).clamp(0.0, 10_000.0)
}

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
        if self.0 == 0 {
            // Deserialised zero state would stick at 0 forever.
            self.0 = 0x9E37_79B9_7F4A_7C15;
        }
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
        // Sanitise: gamma(NaN/<=0/huge) would hang or overflow the stack.
        let a = finite_or(a, 1.0).clamp(0.1, 10_000.0);
        let b = finite_or(b, 1.0).clamp(0.1, 10_000.0);
        let x = self.gamma(a);
        let y = self.gamma(b);
        let total = x + y;
        if total > 0.0 && total.is_finite() {
            clamp_prob(x / total)
        } else {
            0.5
        }
    }
    fn gamma(&mut self, shape: f64) -> f64 {
        let shape = finite_or(shape, 1.0).clamp(0.1, 10_000.0);
        if shape < 1.0 {
            let u = self.next_f64().max(1e-12);
            return self.gamma(shape + 1.0) * u.powf(1.0 / shape);
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        // Bounded rejection loop: never spin forever on a bad state.
        for _ in 0..1_000 {
            let mut x = self.normal();
            let mut v = 1.0 + c * x;
            if v <= 0.0 {
                continue;
            }
            v = v * v * v;
            let u = self.next_f64().max(1e-12);
            x *= x;
            if u < 1.0 - 0.0331 * x * x || u.ln() < 0.5 * x + d * (1.0 - v + v.ln()) {
                return finite_or(d * v, shape).max(0.0);
            }
        }
        shape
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
            alpha: finite_or(alpha, 0.2).clamp(0.01, 1.0),
            samples: 0,
        }
    }
    /// Stored value, sanitised (a deserialised NaN reads as 0, not poison).
    pub fn sanitized_value(&self) -> f64 {
        finite_or(self.value, 0.0).clamp(-1e6, 1e6)
    }
    /// Repair stored state in place. A deserialised NaN serialises back
    /// as JSON `null` and then fails to load at all, so stored floats
    /// must be made finite/bounded even when no new sample arrives.
    pub fn sanitize(&mut self) {
        self.alpha = finite_or(self.alpha, 0.2).clamp(0.01, 1.0);
        self.value = self.sanitized_value();
    }
    pub fn update(&mut self, x: f64) -> f64 {
        self.sanitize();
        if !x.is_finite() {
            // A non-finite sample is no sample; it must not poison the
            // EWMA, but the stored state is still repaired above.
            return self.value;
        }
        let x = x.clamp(-1e6, 1e6);
        if self.samples == 0 {
            self.value = x;
        } else {
            self.value = finite_or(self.value + self.alpha * (x - self.value), x).clamp(-1e6, 1e6);
        }
        self.samples = self.samples.saturating_add(1);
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
    /// Repair all stored floats/timestamps in place (see `Ewma::sanitize`):
    /// after this, serde round-trips deterministically and no NaN/Inf or
    /// far-future timestamp survives in persisted state.
    pub fn sanitize(&mut self) {
        self.successes = sane_count(self.successes);
        self.failures = sane_count(self.failures);
        self.rtt_ewma_ms.sanitize();
        self.jitter_ewma_ms.sanitize();
        self.loss_ewma_pct.sanitize();
        self.reset_rate_ewma.sanitize();
        for slot in &mut self.hourly_success {
            *slot = clamp_prob(*slot);
        }
        self.last_seen_unix = self.last_seen_unix.clamp(0, 4_102_444_800);
    }
    /// Record an outcome; old evidence decays so ISP crackdowns are learned.
    pub fn record(
        &mut self,
        success: bool,
        rtt_ms: Option<f64>,
        reset: bool,
        hour: usize,
        now_unix: i64,
    ) {
        self.record_with_metrics(success, rtt_ms, None, None, reset, hour, now_unix);
    }
    /// Full record including jitter/loss EWMA (Stage-2 probe statistics).
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_metrics(
        &mut self,
        success: bool,
        rtt_ms: Option<f64>,
        jitter_ms: Option<f64>,
        loss_pct: Option<f64>,
        reset: bool,
        hour: usize,
        now_unix: i64,
    ) {
        const DECAY: f64 = 0.98;
        self.sanitize();
        self.successes = sane_count(self.successes) * DECAY;
        self.failures = sane_count(self.failures) * DECAY;
        if success {
            self.successes += 1.0;
        } else {
            self.failures += 1.0;
        }
        if let Some(r) = rtt_ms.filter(|r| r.is_finite() && (0.0..=600_000.0).contains(r)) {
            self.rtt_ewma_ms.update(r);
        }
        if let Some(j) = jitter_ms.filter(|j| j.is_finite() && (0.0..=600_000.0).contains(j)) {
            self.jitter_ewma_ms.update(j);
        }
        if let Some(l) = loss_pct.filter(|l| l.is_finite() && (0.0..=100.0).contains(l)) {
            self.loss_ewma_pct.update(l);
        }
        self.reset_rate_ewma.update(if reset { 1.0 } else { 0.0 });
        let h = hour % 24;
        let x = if success { 1.0 } else { 0.0 };
        let samples = self.hourly_samples.get(h).copied().unwrap_or(0);
        if let Some(slot) = self.hourly_success.get_mut(h) {
            let current = clamp_prob(*slot);
            *slot = if samples == 0 {
                x
            } else {
                clamp_prob(current + 0.2 * (x - current))
            };
        }
        if let Some(count) = self.hourly_samples.get_mut(h) {
            *count = count.saturating_add(1);
        }
        // Time never moves backwards in learned state, and a corrupt
        // far-future clock cannot pin it there forever.
        self.last_seen_unix = self.last_seen_unix.max(now_unix.clamp(0, 4_102_444_800));
    }
    pub fn success_rate(&self) -> f64 {
        let (s, f) = (sane_count(self.successes), sane_count(self.failures));
        if s + f <= 0.0 {
            0.5
        } else {
            clamp_prob(s / (s + f))
        }
    }
    /// Wilson lower bound — honest confidence with little data.
    pub fn wilson_lower(&self) -> f64 {
        let (s, f) = (sane_count(self.successes), sane_count(self.failures));
        let n = s + f;
        if n <= 0.0 {
            return 0.0;
        }
        let p = clamp_prob(s / n);
        let z = 1.96;
        let denom = 1.0 + z * z / n;
        let centre = p + z * z / (2.0 * n);
        let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
        clamp_prob((centre - margin) / denom)
    }
    pub fn thompson_sample(&self, rng: &mut Rng) -> f64 {
        let (s, f) = (sane_count(self.successes), sane_count(self.failures));
        if s <= 0.0 && f <= 0.0 {
            // No evidence at all is a uniform prior, not Beta(0.1, 0.1)
            // extreme samples near 0/1.
            return rng.beta(1.0, 1.0);
        }
        rng.beta(s, f)
    }
    /// 24h forecast: predicted success probability per hour with confidence.
    pub fn forecast_24h(&self) -> Vec<HourForecast> {
        (0..24)
            .map(|h| {
                let samples = self.hourly_samples.get(h).copied().unwrap_or(0);
                let base = if samples > 0 {
                    clamp_prob(self.hourly_success.get(h).copied().unwrap_or(0.5))
                } else {
                    self.success_rate()
                };
                let blended = 0.6 * base + 0.4 * self.wilson_lower();
                let conf = (samples as f64 / 20.0).min(1.0) * 70.0
                    + (sane_count(self.successes) + sane_count(self.failures)).min(50.0) / 50.0
                        * 30.0;
                HourForecast {
                    hour: h as u8,
                    success_probability_pct: finite_or(blended * 100.0, 50.0).clamp(0.0, 100.0),
                    confidence_pct: finite_or(conf, 0.0).clamp(0.0, 100.0),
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

/// Hard cap on LinUCB dimension: state is O(dim^2) and must stay a few KB
/// on-device however the model was constructed or deserialised.
pub const MAX_LINUCB_DIM: usize = 64;

impl LinUcb {
    pub fn new(dim: usize, alpha: f64) -> Self {
        let dim = dim.clamp(1, MAX_LINUCB_DIM);
        let mut a_inv = vec![vec![0.0; dim]; dim];
        for (i, row) in a_inv.iter_mut().enumerate() {
            if let Some(cell) = row.get_mut(i) {
                *cell = 1.0;
            }
        }
        Self {
            dim,
            a_inv,
            b: vec![0.0; dim],
            alpha: finite_or(alpha, 0.5).clamp(0.0, 10.0),
        }
    }
    fn dim(&self) -> usize {
        self.dim.clamp(1, MAX_LINUCB_DIM)
    }
    fn a(&self, i: usize, j: usize) -> f64 {
        // Ragged/corrupt deserialised matrices read as identity, never panic.
        let stored = self.a_inv.get(i).and_then(|row| row.get(j)).copied();
        match stored {
            Some(v) if v.is_finite() => v.clamp(-1e6, 1e6),
            _ if i == j => 1.0,
            _ => 0.0,
        }
    }
    fn theta(&self) -> Vec<f64> {
        (0..self.dim())
            .map(|i| {
                (0..self.dim())
                    .map(|j| {
                        self.a(i, j)
                            * finite_or(self.b.get(j).copied().unwrap_or(0.0), 0.0).clamp(-1e6, 1e6)
                    })
                    .sum()
            })
            .collect()
    }
    fn sane_x(&self, x: &[f64]) -> Vec<f64> {
        (0..self.dim())
            .map(|i| finite_or(x.get(i).copied().unwrap_or(0.0), 0.0).clamp(-10.0, 10.0))
            .collect()
    }
    /// UCB score for a context vector (padded/truncated to `dim`).
    /// Always finite, whatever the stored state or input contains.
    pub fn score(&self, x: &[f64]) -> f64 {
        let x = self.sane_x(x);
        let theta = self.theta();
        let mean: f64 = theta.iter().zip(&x).map(|(t, v)| t * v).sum();
        let mut var = 0.0;
        for (i, xi) in x.iter().enumerate() {
            for (j, xj) in x.iter().enumerate() {
                var += xi * self.a(i, j) * xj;
            }
        }
        let alpha = finite_or(self.alpha, 0.5).clamp(0.0, 10.0);
        finite_or(mean + alpha * finite_or(var, 0.0).max(0.0).sqrt(), 0.0).clamp(-1e6, 1e6)
    }
    pub fn update(&mut self, x: &[f64], reward: f64) {
        let dim = self.dim();
        self.dim = dim;
        self.alpha = finite_or(self.alpha, 0.5).clamp(0.0, 10.0);
        // Repair shape in place so stored state is always well-formed.
        self.a_inv.truncate(dim);
        while self.a_inv.len() < dim {
            self.a_inv.push(vec![0.0; dim]);
        }
        for (i, row) in self.a_inv.iter_mut().enumerate() {
            row.truncate(dim);
            while row.len() < dim {
                row.push(0.0);
            }
            for (j, cell) in row.iter_mut().enumerate() {
                *cell = if cell.is_finite() {
                    cell.clamp(-1e6, 1e6)
                } else if i == j {
                    1.0
                } else {
                    0.0
                };
            }
        }
        self.b.truncate(dim);
        while self.b.len() < dim {
            self.b.push(0.0);
        }
        for cell in self.b.iter_mut() {
            *cell = finite_or(*cell, 0.0).clamp(-1e6, 1e6);
        }
        let x = self.sane_x(x);
        let reward = finite_or(reward, 0.0).clamp(-10.0, 10.0);
        // A^{-1} -= (A^{-1} x x^T A^{-1}) / (1 + x^T A^{-1} x)
        let compute_ax = |m: &Self| -> Vec<f64> {
            (0..dim)
                .map(|i| x.iter().enumerate().map(|(j, xj)| m.a(i, j) * xj).sum())
                .collect()
        };
        let mut ax = compute_ax(self);
        let mut denom = 1.0 + x.iter().zip(&ax).map(|(xi, axi)| xi * axi).sum::<f64>();
        if !denom.is_finite() || denom <= 1e-12 {
            // Corrupt non-PSD A^-1: reset to identity instead of skipping
            // the A update forever while `b` keeps growing.
            for (i, row) in self.a_inv.iter_mut().enumerate() {
                for (j, cell) in row.iter_mut().enumerate() {
                    *cell = if i == j { 1.0 } else { 0.0 };
                }
            }
            ax = compute_ax(self);
            denom = 1.0 + x.iter().zip(&ax).map(|(xi, axi)| xi * axi).sum::<f64>();
        }
        if denom.is_finite() && denom > 1e-12 {
            for (i, row) in self.a_inv.iter_mut().enumerate() {
                for (j, cell) in row.iter_mut().enumerate() {
                    let delta = match (ax.get(i), ax.get(j)) {
                        (Some(a), Some(b)) => a * b / denom,
                        _ => 0.0,
                    };
                    *cell = finite_or(*cell - delta, *cell).clamp(-1e6, 1e6);
                }
            }
        }
        for (cell, xi) in self.b.iter_mut().zip(&x) {
            *cell = finite_or(*cell + reward * xi, *cell).clamp(-1e6, 1e6);
        }
    }
}

/// Context features for one bridge in one ISP/hour context, all in [0,1].
pub fn context_features(stats: &BridgeStats, hour: usize, transport_prior: f64) -> Vec<f64> {
    vec![
        1.0,
        stats.success_rate(),
        stats.wilson_lower(),
        (1.0 - (stats.rtt_ewma_ms.sanitized_value().max(0.0) / 2000.0)).clamp(0.0, 1.0),
        (1.0 - clamp_prob(stats.reset_rate_ewma.sanitized_value())).clamp(0.0, 1.0),
        // No samples in this hour: the stored slot is a prior, not a
        // measurement; use the overall rate like `forecast_24h` does.
        if stats.hourly_samples.get(hour % 24).copied().unwrap_or(0) > 0 {
            clamp_prob(stats.hourly_success.get(hour % 24).copied().unwrap_or(0.5))
        } else {
            stats.success_rate()
        },
        clamp_prob(transport_prior),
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
    let rtt = stats.rtt_ewma_ms.sanitized_value().clamp(0.0, 600_000.0);
    let reset_risk = clamp_prob(stats.reset_rate_ewma.sanitized_value()) * 100.0;
    let recent = stats.success_rate() * 100.0;
    Explanation {
        confidence_pct: confidence,
        predicted_rtt_ms: rtt,
        reset_risk_pct: reset_risk,
        recent_success_pct: recent,
        reason: format!(
            "score {:.3}; recent success {:.0}%, Wilson confidence {:.0}%, predicted RTT {:.0} ms, reset risk {:.0}%",
            finite_or(score, 0.0).clamp(-1e6, 1e6),
            recent,
            confidence,
            rtt,
            reset_risk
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
            baseline_success: clamp_prob(baseline_success),
            slack: 0.05,
            threshold: 2.0,
            s_down: 0.0,
            alarms: 0,
        }
    }
    /// Feed one outcome; returns true when a crackdown alarm fires.
    pub fn observe(&mut self, success: bool) -> bool {
        // Sanitise stored parameters: threshold<=0 would alarm on success,
        // NaN baseline would never alarm.
        self.baseline_success = clamp_prob(self.baseline_success);
        self.slack = finite_or(self.slack, 0.05).clamp(0.0, 0.5);
        self.threshold = finite_or(self.threshold, 2.0).clamp(0.1, 100.0);
        // Cap stored s_down at the threshold: a corrupt huge value
        // would otherwise alarm even on success.
        self.s_down = finite_or(self.s_down, 0.0).clamp(0.0, self.threshold);
        let x = if success { 1.0 } else { 0.0 };
        self.s_down = (self.s_down + (self.baseline_success - self.slack - x)).max(0.0);
        if self.s_down >= self.threshold {
            self.s_down = 0.0;
            self.alarms = self.alarms.saturating_add(1);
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
    if s.clock_skew_secs.unsigned_abs() > 300 {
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
    if s.udp_loss_pct.is_finite() && s.udp_loss_pct.clamp(0.0, 100.0) > 40.0 {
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

    #[test]
    fn poisoned_state_never_produces_nan() {
        let mut stats = BridgeStats {
            successes: f64::NAN,
            failures: f64::INFINITY,
            hourly_success: [f64::NAN; 24],
            ..Default::default()
        };
        stats.rtt_ewma_ms.value = f64::NAN;
        stats.reset_rate_ewma.value = 7.0;
        assert!(stats.success_rate().is_finite());
        assert!(stats.wilson_lower().is_finite());
        for f in stats.forecast_24h() {
            assert!(f.success_probability_pct.is_finite());
            assert!((0.0..=100.0).contains(&f.success_probability_pct));
            assert!((0.0..=100.0).contains(&f.confidence_pct));
        }
        let feats = context_features(&stats, 25, f64::NAN);
        assert!(feats
            .iter()
            .all(|x| x.is_finite() && (0.0..=1.0).contains(x)));
        let ex = explain(&stats, f64::NAN);
        assert!(ex.predicted_rtt_ms.is_finite() && ex.reset_risk_pct <= 100.0);
        // Recording garbage RTT does not poison; time does not go backwards.
        stats.record(true, Some(f64::INFINITY), false, 3, 100);
        stats.record(false, Some(-1.0), true, 3, 50);
        assert_eq!(stats.last_seen_unix, 100);
        assert!(stats.rtt_ewma_ms.sanitized_value().is_finite());
    }
    #[test]
    fn rng_and_beta_survive_garbage() {
        let mut rng = Rng::new(0);
        let a = rng.next_u64();
        assert_ne!(a, rng.next_u64());
        for (x, y) in [
            (f64::NAN, 1.0),
            (0.0, 0.0),
            (-5.0, f64::INFINITY),
            (1e308, 1e308),
        ] {
            let v = rng.beta(x, y);
            assert!(
                v.is_finite() && (0.0..=1.0).contains(&v),
                "beta({x},{y})={v}"
            );
        }
        // Deterministic: same seed, same stream.
        let (mut r1, mut r2) = (Rng::new(7), Rng::new(7));
        for _ in 0..100 {
            assert_eq!(r1.next_u64(), r2.next_u64());
        }
    }
    #[test]
    fn linucb_ragged_state_and_garbage_input() {
        let mut m: LinUcb =
            serde_json::from_str(r#"{"dim":3,"a_inv":[[1.0]],"b":[0.5],"alpha":null}"#)
                .unwrap_or_else(|_| LinUcb {
                    dim: 3,
                    a_inv: vec![vec![1.0]],
                    b: vec![0.5],
                    alpha: f64::NAN,
                });
        assert!(m.score(&[f64::NAN, f64::INFINITY, 1.0]).is_finite());
        m.update(&[f64::NAN, 1.0], f64::INFINITY);
        assert_eq!(m.a_inv.len(), 3);
        assert!(m.a_inv.iter().all(|r| r.len() == 3));
        assert!(m.score(&[1.0, 1.0, 1.0]).is_finite());
        // Dimension is capped: state stays bounded.
        let big = LinUcb::new(1_000_000, f64::NAN);
        assert_eq!(big.dim, MAX_LINUCB_DIM);
        assert!(big.score(&[1.0; 8]).is_finite());
    }
    #[test]
    fn cusum_and_classifier_garbage() {
        let mut c = Cusum {
            baseline_success: f64::NAN,
            slack: -1.0,
            threshold: 0.0,
            s_down: f64::NAN,
            alarms: u64::MAX,
        };
        assert!(!c.observe(true)); // success must not alarm
        let s = FailureSignals {
            clock_skew_secs: i64::MIN,
            udp_loss_pct: f64::NAN,
            ..Default::default()
        };
        assert_eq!(classify_failure(&s), FailureMode::ClockSkew);
        let s = FailureSignals {
            udp_loss_pct: 250.0,
            ..Default::default()
        };
        assert_eq!(classify_failure(&s), FailureMode::UdpThrottling);
    }
    #[test]
    fn property_scores_stay_finite_and_serde_deterministic() {
        let mut rng = Rng::new(1234);
        let mut stats = BridgeStats::default();
        let mut model = LinUcb::new(7, 0.5);
        for i in 0..500u64 {
            let success = rng.next_f64() > 0.3;
            stats.record(
                success,
                Some(rng.next_f64() * 900.0),
                rng.next_f64() > 0.9,
                (i % 24) as usize,
                i as i64,
            );
            let feats = context_features(&stats, (i % 24) as usize, 0.5);
            let score = model.score(&feats);
            assert!(score.is_finite());
            model.update(&feats, if success { 1.0 } else { 0.0 });
            assert!((0.0..=1.0).contains(&stats.success_rate()));
        }
        // Deterministic serde: serialise -> parse -> serialise is stable,
        // and per-bridge state stays far below the 5 MB budget.
        let json = serde_json::to_string(&stats).unwrap();
        assert!(json.len() < 5_000);
        let back: BridgeStats = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
        let json = serde_json::to_string(&model).unwrap();
        let back: LinUcb = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
    }
    #[test]
    fn ewma_ignores_non_finite_samples() {
        let mut e = Ewma::new(f64::NAN);
        e.update(100.0);
        e.update(f64::NAN);
        e.update(f64::INFINITY);
        assert_eq!(e.sanitized_value(), 100.0);
        assert_eq!(e.samples, 1);
    }

    #[test]
    fn record_with_metrics_updates_jitter_and_loss() {
        let mut stats = BridgeStats::default();
        stats.record_with_metrics(true, Some(100.0), Some(5.0), Some(2.0), false, 1, 10);
        assert_eq!(stats.jitter_ewma_ms.sanitized_value(), 5.0);
        assert_eq!(stats.loss_ewma_pct.sanitized_value(), 2.0);
        stats.record_with_metrics(true, None, Some(f64::NAN), Some(500.0), false, 1, 11);
        assert_eq!(stats.jitter_ewma_ms.sanitized_value(), 5.0);
        assert_eq!(stats.loss_ewma_pct.sanitized_value(), 2.0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    #[test]
    fn sanitize_repairs_persisted_nan_state_for_serde() {
        let mut stats = BridgeStats {
            successes: f64::NAN,
            failures: f64::INFINITY,
            hourly_success: [f64::NAN; 24],
            last_seen_unix: i64::MAX,
            ..Default::default()
        };
        stats.rtt_ewma_ms.value = f64::NAN;
        stats.jitter_ewma_ms.alpha = f64::NAN;
        // Recording without jitter/loss samples must still repair them:
        // NaN would serialise as null and fail to load back.
        stats.record(true, Some(100.0), false, 3, 100);
        let json = serde_json::to_string(&stats).unwrap();
        assert!(!json.contains("null"), "{json}");
        let back: BridgeStats = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
        assert!(stats.last_seen_unix <= 4_102_444_800);
        let mut e = Ewma {
            value: f64::NAN,
            alpha: f64::INFINITY,
            samples: 5,
        };
        e.update(f64::NAN);
        assert_eq!(e.value, 0.0);
        assert!(e.alpha.is_finite());
        assert_eq!(e.samples, 5);
    }
    #[test]
    fn thompson_no_evidence_is_uniform_not_extreme() {
        let stats = BridgeStats {
            successes: 0.0,
            failures: 0.0,
            ..Default::default()
        };
        let mut rng = Rng::new(99);
        let samples: Vec<f64> = (0..200).map(|_| stats.thompson_sample(&mut rng)).collect();
        let mean = samples.iter().sum::<f64>() / samples.len() as f64;
        assert!((0.35..0.65).contains(&mean), "mean {mean}");
        assert!(samples.iter().all(|x| (0.0..=1.0).contains(x)));
    }
    #[test]
    fn cusum_huge_stored_s_down_does_not_alarm_on_success() {
        let mut c = Cusum {
            baseline_success: 0.9,
            slack: 0.05,
            threshold: 2.0,
            s_down: 1e308,
            alarms: 0,
        };
        assert!(!c.observe(true));
        assert!(c.s_down.is_finite() && c.s_down <= 2.0);
    }
    #[test]
    fn linucb_non_psd_state_is_reset_not_stuck() {
        let mut m = LinUcb {
            dim: 2,
            a_inv: vec![vec![-5.0, 0.0], vec![0.0, -5.0]],
            b: vec![0.0, 0.0],
            alpha: 0.5,
        };
        m.update(&[1.0, 0.0], 1.0);
        assert!(m.a_inv[0][0] > 0.0 && m.a_inv[0][0] < 1.0, "{:?}", m.a_inv);
        assert!(m.score(&[1.0, 0.0]).is_finite());
        // Context feature for an unsampled hour uses overall rate.
        let mut stats = BridgeStats::default();
        stats.hourly_success[5] = 0.0;
        let feats = context_features(&stats, 5, 0.5);
        assert!((feats[5] - stats.success_rate()).abs() < 1e-12);
    }
}
