//! Anti-DPI primitives: transport waterfall, TLS ClientHello fragmentation
//! planning, encrypted-DNS bootstrap config, Happy Eyeballs ordering and
//! zero-drop failover decisions. Pure logic; socket work lives in the app.

use crate::bridge::Transport;
use serde::{Deserialize, Serialize};

/// Default adaptive waterfall for extreme DPI (configurable in Settings).
pub fn default_waterfall() -> Vec<Transport> {
    vec![
        Transport::WebTunnel,
        Transport::Snowflake,
        Transport::Obfs4,
        Transport::Conjure,
        Transport::MeekLite,
        Transport::Vanilla,
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentationProfile {
    pub enabled: bool,
    /// Split the first TLS record after this many bytes (inside SNI ideally).
    pub split_size: usize,
    pub inter_fragment_delay_ms: u64,
    pub tls_profile: TlsProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfile {
    BrowserLike,
    Firefox,
    Chrome,
    Randomized,
}

impl Default for FragmentationProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            split_size: 32,
            inter_fragment_delay_ms: 5,
            tls_profile: TlsProfile::BrowserLike,
        }
    }
}

impl FragmentationProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.split_size == 0 || self.split_size > 16_384 {
            return Err("split_size must be in 1..=16384".to_string());
        }
        if self.inter_fragment_delay_ms > 1_000 {
            return Err("inter_fragment_delay_ms must be <= 1000".to_string());
        }
        Ok(())
    }
}

/// Plan fragment sizes for a ClientHello of `len` bytes. Never produces an
/// empty fragment and never splits past the record.
pub fn fragmentation_plan(len: usize, profile: &FragmentationProfile) -> Vec<usize> {
    if !profile.enabled || len == 0 {
        return vec![len];
    }
    let split = profile.split_size.clamp(1, len.saturating_sub(1).max(1));
    if split >= len {
        return vec![len];
    }
    vec![split, len - split]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohConfig {
    pub endpoints: Vec<String>,
    pub pinned_ips: Vec<String>,
    pub detect_poisoning: bool,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            endpoints: vec![
                "https://cloudflare-dns.com/dns-query".to_string(),
                "https://dns.google/dns-query".to_string(),
            ],
            pinned_ips: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            detect_poisoning: true,
        }
    }
}

impl DohConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.endpoints.is_empty() || self.endpoints.len() > 8 {
            return Err("1..=8 DoH endpoints are required".to_string());
        }
        for e in &self.endpoints {
            if !crate::bridge::valid_https_url(e) {
                return Err(format!("DoH endpoint must be a public https URL: {e}"));
            }
        }
        if self.pinned_ips.len() > 8 {
            return Err("at most 8 pinned fallback IPs".to_string());
        }
        for ip in &self.pinned_ips {
            match ip.parse::<std::net::IpAddr>() {
                Ok(parsed) if !crate::bridge::is_reserved(parsed) => {}
                _ => return Err(format!("pinned fallback is not a public IP: {ip}")),
            }
        }
        Ok(())
    }
    /// Poisoning heuristic: any reserved/private/documentation answer for a
    /// public name is suspicious, even mixed with public answers.
    pub fn answers_look_poisoned(&self, answers: &[std::net::IpAddr]) -> bool {
        self.detect_poisoning && answers.iter().any(|ip| crate::bridge::is_reserved(*ip))
    }
}

/// Happy Eyeballs: interleave IPv6/IPv4 candidates, fastest family first
/// based on measured RTT, with a bounded head-start.
pub fn happy_eyeballs_order(
    v6: &[String],
    v4: &[String],
    v6_rtt_ms: Option<f64>,
    v4_rtt_ms: Option<f64>,
) -> Vec<String> {
    let sane = |r: Option<f64>| r.filter(|x| x.is_finite() && *x >= 0.0);
    let (v6_rtt_ms, v4_rtt_ms) = (sane(v6_rtt_ms), sane(v4_rtt_ms));
    let v6_first = match (v6_rtt_ms, v4_rtt_ms) {
        (Some(a), Some(b)) => a <= b + 50.0,
        (Some(_), None) => true,
        _ => !v6.is_empty(),
    };
    let (first, second) = if v6_first { (v6, v4) } else { (v4, v6) };
    let mut out: Vec<String> = Vec::with_capacity(v6.len().saturating_add(v4.len()));
    for i in 0..first.len().max(second.len()) {
        for cand in [first.get(i), second.get(i)].into_iter().flatten() {
            if !out.contains(cand) {
                out.push(cand.clone());
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSignals {
    pub rst_count_window: u32,
    pub rtt_ms: f64,
    pub baseline_rtt_ms: f64,
    pub throughput_kbps: f64,
    pub baseline_throughput_kbps: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverDecision {
    Stay,
    MigrateNow,
    MigratePreemptive,
}

/// Zero-drop failover: RST storms / throughput collapse migrate now;
/// RTT spikes migrate pre-emptively before disconnect.
pub fn failover_decision(s: &HealthSignals, sensitivity: f64) -> FailoverDecision {
    // Higher sensitivity = migrate sooner (lower thresholds). Non-finite
    // sensitivity falls back to 1.0; non-finite/negative health signals are
    // unknown health, never proof of a healthy path.
    let sens = if sensitivity.is_finite() {
        sensitivity.clamp(0.5, 2.0)
    } else {
        1.0
    };
    let rst_threshold = (5.0 / sens).ceil() as u32;
    if s.rst_count_window >= rst_threshold.max(1) {
        return FailoverDecision::MigrateNow;
    }
    let signals_sane = [
        s.rtt_ms,
        s.baseline_rtt_ms,
        s.throughput_kbps,
        s.baseline_throughput_kbps,
    ]
    .iter()
    .all(|x| x.is_finite() && *x >= 0.0);
    if !signals_sane {
        return FailoverDecision::MigratePreemptive;
    }
    if s.baseline_throughput_kbps > 0.0 && s.throughput_kbps < 0.15 * s.baseline_throughput_kbps {
        return FailoverDecision::MigrateNow;
    }
    if s.baseline_rtt_ms > 0.0 && s.rtt_ms > 3.0 * s.baseline_rtt_ms / sens {
        return FailoverDecision::MigratePreemptive;
    }
    FailoverDecision::Stay
}

/// Adaptive probe interval under battery/metered constraints.
pub fn probe_interval_secs(base: u64, battery_saver: bool, metered: bool) -> u64 {
    let mut v = base.max(60);
    if battery_saver {
        v = v.saturating_mul(4);
    }
    if metered {
        v = v.saturating_mul(2);
    }
    v.min(86_400)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    #[test]
    fn fragmentation_never_empty() {
        let p = FragmentationProfile {
            enabled: true,
            split_size: 32,
            ..Default::default()
        };
        assert_eq!(fragmentation_plan(200, &p), vec![32, 168]);
        assert_eq!(fragmentation_plan(10, &p), vec![9, 1]);
        assert_eq!(fragmentation_plan(0, &p), vec![0]);
    }
    #[test]
    fn failover_rules() {
        let base = HealthSignals {
            rst_count_window: 0,
            rtt_ms: 100.0,
            baseline_rtt_ms: 100.0,
            throughput_kbps: 500.0,
            baseline_throughput_kbps: 500.0,
        };
        assert_eq!(failover_decision(&base, 1.0), FailoverDecision::Stay);
        assert_eq!(
            failover_decision(
                &HealthSignals {
                    rst_count_window: 9,
                    ..base.clone()
                },
                1.0
            ),
            FailoverDecision::MigrateNow
        );
        assert_eq!(
            failover_decision(
                &HealthSignals {
                    rtt_ms: 900.0,
                    ..base
                },
                1.0
            ),
            FailoverDecision::MigratePreemptive
        );
    }
    #[test]
    fn happy_eyeballs_interleaves() {
        let out = happy_eyeballs_order(
            &["v6a".into()],
            &["v4a".into(), "v4b".into()],
            Some(50.0),
            Some(60.0),
        );
        assert_eq!(out, vec!["v6a", "v4a", "v4b"]);
    }
    #[test]
    fn doh_validation() {
        assert!(DohConfig::default().validate().is_ok());
        let bad = DohConfig {
            endpoints: vec!["http://x".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}

/// Reorder the waterfall by locally measured transport success rates
/// (0..=1). Unknown transports keep their default relative order after
/// measured ones; a transport measured at 0% sinks last but is never
/// removed, so recovery stays possible.
pub fn adaptive_waterfall(success_rate: &[(Transport, f64)]) -> Vec<Transport> {
    let mut out = default_waterfall();
    out.sort_by(|a, b| {
        // Non-finite rates are unknown, not 0% and not 100%.
        let rate = |t: &Transport| {
            success_rate
                .iter()
                .find(|(x, _)| x == t)
                .map(|(_, r)| *r)
                .filter(|r| r.is_finite())
                .map(|r| r.clamp(0.0, 1.0))
        };
        let ra = rate(a);
        let rb = rate(b);
        match (ra, rb) {
            (Some(x), Some(y)) => y.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
    });
    out
}

/// Deterministic keep-alive jitter in [0, base/2] from a caller seed, so
/// timing does not fingerprint a fixed interval. Pure; caller supplies
/// entropy from the OS RNG in production.
pub fn keepalive_jitter_ms(base_ms: u64, seed: u64) -> u64 {
    if base_ms == 0 {
        return 0;
    }
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x % (base_ms / 2 + 1)
}

/// Kill-switch / split-tunnel policy. Enforcement is OS-specific
/// (Android VpnService, desktop firewall/TUN) and labelled UNVERIFIED
/// until it runs on a device; this type is the shared decision logic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficPolicy {
    pub kill_switch: bool,
    /// App/package ids allowed to bypass the tunnel (split tunneling).
    pub bypass_apps: Vec<String>,
    /// Route prefixes allowed to bypass (e.g. LAN).
    pub bypass_routes: Vec<String>,
}

impl Default for TrafficPolicy {
    fn default() -> Self {
        Self {
            kill_switch: true,
            bypass_apps: Vec::new(),
            bypass_routes: vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDecision {
    ViaTunnel,
    Bypass,
    BlockedByKillSwitch,
}

fn cidr_contains(cidr: &str, ip: std::net::IpAddr) -> bool {
    let Some((net, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (net.parse::<std::net::IpAddr>(), ip) {
        (Ok(std::net::IpAddr::V4(n)), std::net::IpAddr::V4(a)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(n) & mask == u32::from(a) & mask
        }
        (Ok(std::net::IpAddr::V6(n)), std::net::IpAddr::V6(a)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

impl TrafficPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.bypass_apps.len() > 256 || self.bypass_routes.len() > 256 {
            return Err("bypass lists are capped at 256 entries".to_string());
        }
        if self.bypass_apps.iter().any(|a| a.trim().is_empty()) {
            return Err("bypass app id must not be empty".to_string());
        }
        for route in &self.bypass_routes {
            // A route is valid iff it contains its own network address.
            let valid = route
                .split_once('/')
                .and_then(|(net, _)| net.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| cidr_contains(route, ip));
            if !valid {
                return Err(format!("invalid bypass route CIDR: {route}"));
            }
        }
        Ok(())
    }
    /// Route-aware decision: bypass CIDRs (e.g. LAN) bypass even with the
    /// tunnel down; everything else follows the kill-switch rule.
    pub fn decide_route(
        &self,
        app: Option<&str>,
        dest: std::net::IpAddr,
        tunnel_up: bool,
    ) -> TrafficDecision {
        if self.bypass_routes.iter().any(|r| cidr_contains(r, dest)) {
            return TrafficDecision::Bypass;
        }
        self.decide(app, tunnel_up)
    }
    pub fn decide(&self, app: Option<&str>, tunnel_up: bool) -> TrafficDecision {
        if let Some(a) = app {
            if self.bypass_apps.iter().any(|x| x == a) {
                return TrafficDecision::Bypass;
            }
        }
        if tunnel_up {
            TrafficDecision::ViaTunnel
        } else if self.kill_switch {
            TrafficDecision::BlockedByKillSwitch
        } else {
            TrafficDecision::Bypass
        }
    }
}

/// Network-transition handover decision (Wi-Fi <-> cellular, sleep/wake,
/// captive portal). Never hangs: every path either keeps the circuit,
/// re-bootstraps with a bounded deadline, or waits for portal sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoverDecision {
    KeepCircuit,
    RebootstrapBounded,
    WaitForCaptivePortal,
}

pub fn handover_decision(
    network_changed: bool,
    captive_portal: bool,
    circuit_alive: bool,
    slept_long: bool,
) -> HandoverDecision {
    if captive_portal {
        return HandoverDecision::WaitForCaptivePortal;
    }
    if circuit_alive && !network_changed && !slept_long {
        HandoverDecision::KeepCircuit
    } else {
        HandoverDecision::RebootstrapBounded
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_ext {
    use super::*;
    #[test]
    fn adaptive_waterfall_orders_by_measured_rate() {
        let w = adaptive_waterfall(&[(Transport::Obfs4, 0.9), (Transport::WebTunnel, 0.1)]);
        assert_eq!(w[0], Transport::Obfs4);
        assert_eq!(w[1], Transport::WebTunnel);
        assert_eq!(w.len(), 6);
    }
    #[test]
    fn kill_switch_blocks_when_tunnel_down() {
        let p = TrafficPolicy::default();
        assert_eq!(p.decide(None, false), TrafficDecision::BlockedByKillSwitch);
        assert_eq!(p.decide(None, true), TrafficDecision::ViaTunnel);
        let p2 = TrafficPolicy {
            bypass_apps: vec!["bank.app".into()],
            ..Default::default()
        };
        assert_eq!(p2.decide(Some("bank.app"), false), TrafficDecision::Bypass);
    }
    #[test]
    fn handover_paths() {
        assert_eq!(
            handover_decision(false, false, true, false),
            HandoverDecision::KeepCircuit
        );
        assert_eq!(
            handover_decision(true, false, true, false),
            HandoverDecision::RebootstrapBounded
        );
        assert_eq!(
            handover_decision(true, true, false, false),
            HandoverDecision::WaitForCaptivePortal
        );
        assert!(keepalive_jitter_ms(30_000, 42) <= 15_000);
    }

    #[test]
    fn failover_sensitivity_direction_and_nan() {
        let base = HealthSignals {
            rst_count_window: 3,
            rtt_ms: 100.0,
            baseline_rtt_ms: 100.0,
            throughput_kbps: 500.0,
            baseline_throughput_kbps: 500.0,
        };
        // Higher sensitivity migrates sooner, not later.
        assert_eq!(failover_decision(&base, 2.0), FailoverDecision::MigrateNow);
        assert_eq!(failover_decision(&base, 0.5), FailoverDecision::Stay);
        // NaN sensitivity must not make the RST threshold 0.
        let calm = HealthSignals {
            rst_count_window: 0,
            ..base.clone()
        };
        assert_eq!(failover_decision(&calm, f64::NAN), FailoverDecision::Stay);
        // NaN health is unknown, not healthy.
        let nan = HealthSignals {
            rtt_ms: f64::NAN,
            ..calm
        };
        assert_eq!(
            failover_decision(&nan, 1.0),
            FailoverDecision::MigratePreemptive
        );
        assert_eq!(probe_interval_secs(u64::MAX, true, true), 86_400);
    }
    #[test]
    fn waterfall_nan_rate_is_unknown_not_zero() {
        let w = adaptive_waterfall(&[(Transport::Obfs4, f64::NAN), (Transport::Vanilla, 0.5)]);
        assert_eq!(w.first(), Some(&Transport::Vanilla));
        assert_eq!(w.len(), 6);
        let w = adaptive_waterfall(&[(Transport::Vanilla, 2.0), (Transport::Obfs4, 0.9)]);
        assert_eq!(w.first(), Some(&Transport::Vanilla)); // clamped to 1.0
    }
    #[test]
    fn doh_and_poisoning_hardened() {
        let cfg = DohConfig::default();
        assert!(cfg
            .answers_look_poisoned(&["8.8.8.8".parse().unwrap(), "192.168.1.1".parse().unwrap()]));
        assert!(cfg.answers_look_poisoned(&["2001:db8::1".parse().unwrap()]));
        assert!(!cfg.answers_look_poisoned(&["8.8.8.8".parse().unwrap()]));
        let bad = DohConfig {
            endpoints: vec!["https://".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = DohConfig {
            pinned_ips: vec!["192.168.1.1".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
    #[test]
    fn traffic_policy_routes_and_validation() {
        let p = TrafficPolicy::default();
        assert!(p.validate().is_ok());
        assert_eq!(
            p.decide_route(None, "192.168.1.5".parse().unwrap(), false),
            TrafficDecision::Bypass
        );
        assert_eq!(
            p.decide_route(None, "8.8.8.8".parse().unwrap(), false),
            TrafficDecision::BlockedByKillSwitch
        );
        let bad = TrafficPolicy {
            bypass_routes: vec!["192.168.0.0/33".into()],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let v6 = TrafficPolicy {
            bypass_routes: vec!["fd00::/8".into()],
            ..Default::default()
        };
        assert_eq!(
            v6.decide_route(None, "fd12::1".parse().unwrap(), false),
            TrafficDecision::Bypass
        );
        assert!(FragmentationProfile {
            enabled: true,
            split_size: 0,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
    #[test]
    fn happy_eyeballs_nan_rtt() {
        let out =
            happy_eyeballs_order(&["v6a".into()], &["v4a".into()], Some(f64::NAN), Some(10.0));
        assert_eq!(out.len(), 2);
    }
}
