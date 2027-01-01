//! Iran ISP profiles, hour-of-day forecasting, explainable transport
//! selection, DPI-signature classification and opt-in aggregated feedback.
//!
//! Honesty rules: the built-in per-ISP priors are *starting heuristics*,
//! not measurements — they exist so a fresh install ranks transports
//! sensibly before any on-device evidence exists, and every forecast
//! says how much of it is prior vs. measured. Feedback counters are off
//! by default, aggregate-only (no bridge, IP, timestamp or device id is
//! ever stored), and small buckets are suppressed on export.

use crate::ai::BridgeStats;
use crate::bridge::Transport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IspId {
    /// Hamrah-e Aval (MCI), mobile.
    Mci,
    /// MTN Irancell, mobile.
    Irancell,
    /// Mokhaberat (TCI), fixed DSL/fiber.
    Mokhaberat,
    /// Shatel, fixed.
    Shatel,
    /// Rightel, mobile.
    Rightel,
    /// User-defined profile; name lives in the profile, not the id.
    Custom,
}

impl IspId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mci => "mci",
            Self::Irancell => "irancell",
            Self::Mokhaberat => "mokhaberat",
            Self::Shatel => "shatel",
            Self::Rightel => "rightel",
            Self::Custom => "custom",
        }
    }
    /// Loose alias parsing for user/settings input. Unknown names map to
    /// `Custom`, never to a guessed real ISP.
    pub fn from_alias(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "mci" | "hamrah-e aval" | "hamrahe aval" | "hamrah aval" | "همراه اول" => {
                Self::Mci
            }
            "irancell" | "mtn" | "mtn irancell" | "ایرانسل" => Self::Irancell,
            "mokhaberat" | "tci" | "telecommunication company of iran" | "مخابرات" => {
                Self::Mokhaberat
            }
            "shatel" | "شاتل" => Self::Shatel,
            "rightel" | "رایتل" => Self::Rightel,
            _ => Self::Custom,
        }
    }
    pub fn all_known() -> [Self; 5] {
        [
            Self::Mci,
            Self::Irancell,
            Self::Mokhaberat,
            Self::Shatel,
            Self::Rightel,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportPrior {
    pub transport: Transport,
    /// Prior success probability, per-mille (0..=1000). Integer so pack
    /// canonicalisation and persisted state are float-stable.
    pub success_permille: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IspProfile {
    pub isp: IspId,
    /// Only meaningful for `IspId::Custom`; ignored otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
    pub transport_priors: Vec<TransportPrior>,
    /// Success multiplier per hour-of-day (local time), per-mille of the
    /// prior: 1000 = no hour effect, 600 = evening-peak degradation.
    pub hour_factor_permille: [u16; 24],
    /// True when these numbers are the shipped heuristic, not learned
    /// from this device. Forecasts surface this instead of hiding it.
    pub priors_are_heuristic: bool,
}

fn priors(
    webtunnel: u16,
    snowflake: u16,
    obfs4: u16,
    conjure: u16,
    meek: u16,
    vanilla: u16,
) -> Vec<TransportPrior> {
    vec![
        TransportPrior {
            transport: Transport::WebTunnel,
            success_permille: webtunnel,
        },
        TransportPrior {
            transport: Transport::Snowflake,
            success_permille: snowflake,
        },
        TransportPrior {
            transport: Transport::Obfs4,
            success_permille: obfs4,
        },
        TransportPrior {
            transport: Transport::Conjure,
            success_permille: conjure,
        },
        TransportPrior {
            transport: Transport::MeekLite,
            success_permille: meek,
        },
        TransportPrior {
            transport: Transport::Vanilla,
            success_permille: vanilla,
        },
    ]
}

/// Evening peak (19:00–23:00 local) degradation, milder on fixed lines.
fn hour_factors(evening: u16, late_night: u16) -> [u16; 24] {
    let mut h = [1000u16; 24];
    for (hour, slot) in h.iter_mut().enumerate() {
        *slot = match hour {
            19..=22 => evening,
            23 | 0 => (evening + 1000) / 2,
            1..=5 => late_night,
            _ => 1000,
        };
    }
    h
}

impl IspProfile {
    /// Shipped heuristic profile. These numbers are a ranking prior, NOT
    /// a claim that any transport was measured on that ISP.
    pub fn heuristic(isp: IspId) -> Self {
        let (p, evening) = match isp {
            // Mobile DPI is typically the strictest; vanilla is hopeless,
            // domain-fronted / WebRTC transports fare best.
            IspId::Mci => (priors(720, 680, 520, 430, 380, 60), 620),
            IspId::Irancell => (priors(700, 660, 560, 450, 360, 80), 650),
            IspId::Rightel => (priors(690, 640, 540, 420, 350, 70), 660),
            // Fixed lines: obfs4 historically survives better.
            IspId::Mokhaberat => (priors(740, 620, 640, 470, 400, 120), 760),
            IspId::Shatel => (priors(730, 610, 620, 460, 390, 110), 780),
            IspId::Custom => (priors(700, 640, 560, 440, 370, 80), 700),
        };
        Self {
            isp,
            custom_name: None,
            transport_priors: p,
            hour_factor_permille: hour_factors(evening, 1080),
            priors_are_heuristic: true,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.transport_priors.is_empty() || self.transport_priors.len() > 6 {
            return Err("isp profile must carry 1..=6 transport priors".to_string());
        }
        let mut seen = Vec::new();
        for p in &self.transport_priors {
            if p.success_permille > 1000 {
                return Err("transport prior exceeds 1000 permille".to_string());
            }
            if seen.contains(&p.transport) {
                return Err("duplicate transport prior".to_string());
            }
            seen.push(p.transport);
        }
        if self.hour_factor_permille.iter().any(|f| *f > 1500) {
            return Err("hour factor exceeds 1500 permille".to_string());
        }
        if let Some(name) = &self.custom_name {
            if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
                return Err("custom isp name is empty, too long, or has controls".to_string());
            }
        }
        Ok(())
    }

    pub fn prior_permille(&self, transport: Transport) -> u16 {
        self.transport_priors
            .iter()
            .find(|p| p.transport == transport)
            .map(|p| p.success_permille.min(1000))
            .unwrap_or(300)
    }

    pub fn hour_factor(&self, hour: u8) -> u16 {
        self.hour_factor_permille
            .get(usize::from(hour % 24))
            .copied()
            .unwrap_or(1000)
            .min(1500)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IspForecast {
    pub isp: IspId,
    pub transport: Transport,
    pub hour: u8,
    pub success_permille: u16,
    /// How much of this is measurement vs. prior (0 = pure heuristic).
    pub confidence_permille: u16,
    pub reasons: Vec<String>,
}

/// Forecast success for one transport on one ISP at one hour. With no
/// on-device stats this is prior × hour factor at zero confidence and
/// says so; with stats, the measured hourly rate dominates as samples grow.
pub fn forecast(
    profile: &IspProfile,
    transport: Transport,
    hour: u8,
    stats: Option<&BridgeStats>,
) -> IspForecast {
    let hour = hour % 24;
    let prior = f64::from(profile.prior_permille(transport)) / 1000.0;
    let factor = f64::from(profile.hour_factor(hour)) / 1000.0;
    let prior_at_hour = (prior * factor).clamp(0.0, 1.0);
    let mut reasons = vec![format!(
        "{} prior for {} is {:.0}%{}; hour {:02}:00 factor {:.2}",
        profile.isp.as_str(),
        transport.as_str(),
        prior * 100.0,
        if profile.priors_are_heuristic {
            " (heuristic, not measured on this device)"
        } else {
            ""
        },
        hour,
        factor
    )];
    let (success, confidence) = match stats {
        Some(s) => {
            let samples = s
                .hourly_samples
                .get(usize::from(hour))
                .copied()
                .unwrap_or(0);
            let measured = if samples > 0 {
                s.hourly_success
                    .get(usize::from(hour))
                    .copied()
                    .unwrap_or(0.5)
            } else {
                s.success_rate()
            };
            let measured = if measured.is_finite() {
                measured.clamp(0.0, 1.0)
            } else {
                0.5
            };
            // Weight: 0 samples -> pure prior; 20+ hourly samples -> mostly measured.
            let w = (samples as f64 / (samples as f64 + 5.0)).clamp(0.0, 0.9);
            reasons.push(format!(
                "on-device measured rate {:.0}% from {} samples this hour (weight {:.0}%)",
                measured * 100.0,
                samples,
                w * 100.0
            ));
            (
                (1.0 - w) * prior_at_hour + w * measured,
                (w * 1000.0) as u16,
            )
        }
        None => {
            reasons.push("no on-device measurements yet; forecast is prior-only".to_string());
            (prior_at_hour, 0)
        }
    };
    IspForecast {
        isp: profile.isp,
        transport,
        hour,
        success_permille: (success.clamp(0.0, 1.0) * 1000.0).round() as u16,
        confidence_permille: confidence.min(1000),
        reasons,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedTransport {
    pub transport: Transport,
    pub score_permille: u16,
    pub confidence_permille: u16,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransportSelection {
    pub isp: IspId,
    pub hour: u8,
    /// Best first. Empty only when no transport was offered.
    pub ranked: Vec<RankedTransport>,
    pub explanation: String,
}

/// Explainable selection: every ranked entry carries the reasons that
/// produced its score, and the summary names the winner and its basis.
pub fn select_transport(
    profile: &IspProfile,
    hour: u8,
    available: &[Transport],
    stats: &BTreeMap<Transport, BridgeStats>,
) -> TransportSelection {
    let mut ranked: Vec<RankedTransport> = Vec::new();
    for t in available {
        if ranked.iter().any(|r| r.transport == *t) {
            continue;
        }
        let f = forecast(profile, *t, hour, stats.get(t));
        ranked.push(RankedTransport {
            transport: *t,
            score_permille: f.success_permille,
            confidence_permille: f.confidence_permille,
            reasons: f.reasons,
        });
    }
    // Deterministic: score desc, then confidence desc, then transport order.
    ranked.sort_by(|a, b| {
        b.score_permille
            .cmp(&a.score_permille)
            .then(b.confidence_permille.cmp(&a.confidence_permille))
            .then(a.transport.cmp(&b.transport))
    });
    let explanation = match ranked.first() {
        Some(best) => format!(
            "on {} at {:02}:00 try {} first (forecast {:.0}% success, {:.0}% measurement confidence); order: {}",
            profile.isp.as_str(),
            hour % 24,
            best.transport.as_str(),
            f64::from(best.score_permille) / 10.0,
            f64::from(best.confidence_permille) / 10.0,
            ranked
                .iter()
                .map(|r| r.transport.as_str())
                .collect::<Vec<_>>()
                .join(" > ")
        ),
        None => "no transports available to rank".to_string(),
    };
    TransportSelection {
        isp: profile.isp,
        hour: hour % 24,
        ranked,
        explanation,
    }
}

/// Observable signals for DPI-signature classification. All fields are
/// things the client can actually observe; `None`/false means unobserved,
/// never assumed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpiSignals {
    /// TCP connect to the bridge IP itself succeeded.
    pub tcp_connect_ok: bool,
    /// DNS answer was a reserved/poisoned address or contradicted DoH.
    pub dns_poisoned: bool,
    /// ClientHello (with SNI) was sent.
    pub sni_sent: bool,
    /// ServerHello was received.
    pub server_hello_received: bool,
    /// A control connection without the suspect SNI (or to a known-good
    /// host on the same IP) succeeded — isolates SNI as the trigger.
    pub control_without_sni_ok: bool,
    /// RST observed after this many payload bytes, if any.
    pub rst_after_bytes: Option<u64>,
    /// How many attempts showed the same RST pattern.
    pub rst_repeat_count: u32,
    pub throughput_before_kbps: Option<f64>,
    pub throughput_after_kbps: Option<f64>,
    /// Sustained for at least ~10 s (a momentary dip is not a cliff).
    pub throughput_drop_sustained: bool,
    pub udp_loss_pct: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiSignature {
    /// RST injected after a consistent number of payload bytes.
    RstAfterNBytes,
    /// TCP connects, ClientHello sent, then silence; control works.
    SniBlackhole,
    /// TCP connect to the IP itself never completes.
    IpBlackhole,
    DnsPoisoning,
    /// Throughput collapses off a cliff without RST evidence.
    ThrottlingCliff,
    UdpThrottling,
    /// Connection worked; no DPI signature.
    None,
    Unknown,
}

impl DpiSignature {
    pub fn countermeasure(self) -> &'static str {
        match self {
            Self::RstAfterNBytes => {
                "migrate bridge/transport; prefer webtunnel/snowflake over vanilla/obfs4 on this ISP"
            }
            Self::SniBlackhole => {
                "change SNI/front candidate or switch to snowflake/conjure; fragmentation may help"
            }
            Self::IpBlackhole => "bridge IP is blocked on this ISP; rotate to a different bridge",
            Self::DnsPoisoning => "use built-in DoH/DoT with pinned fallbacks; ignore system DNS",
            Self::ThrottlingCliff => {
                "prefer another transport/bridge; retest off-peak before quarantining"
            }
            Self::UdpThrottling => "prefer TCP-based transports; snowflake WebRTC may degrade",
            Self::None => "no countermeasure needed",
            Self::Unknown => "collect diagnostics and retest; do not quarantine on this alone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DpiClassification {
    pub signature: DpiSignature,
    /// For `RstAfterNBytes`, the observed N.
    pub rst_after_bytes: Option<u64>,
    pub confidence_permille: u16,
    pub evidence: Vec<String>,
    pub countermeasure: &'static str,
}

fn classification(
    signature: DpiSignature,
    rst_after_bytes: Option<u64>,
    confidence: u16,
    evidence: Vec<String>,
) -> DpiClassification {
    DpiClassification {
        signature,
        rst_after_bytes,
        confidence_permille: confidence.min(1000),
        evidence,
        countermeasure: signature.countermeasure(),
    }
}

/// Classify the DPI signature from observed signals. Order matters:
/// DNS poisoning invalidates everything downstream, and an RST pattern
/// is stronger evidence than a throughput drop. A single RST is weak
/// evidence (servers reset too); repetition raises confidence.
pub fn classify_dpi(s: &DpiSignals) -> DpiClassification {
    if s.dns_poisoned {
        return classification(
            DpiSignature::DnsPoisoning,
            None,
            900,
            vec!["DNS answer poisoned/reserved or contradicted encrypted DNS".to_string()],
        );
    }
    if let Some(n) = s.rst_after_bytes {
        let confidence = match s.rst_repeat_count {
            0 | 1 => 450,
            2 => 700,
            _ => 900,
        };
        return classification(
            DpiSignature::RstAfterNBytes,
            Some(n),
            confidence,
            vec![format!(
                "RST after {n} payload bytes, seen {} time(s)",
                s.rst_repeat_count.max(1)
            )],
        );
    }
    if !s.tcp_connect_ok {
        return classification(
            DpiSignature::IpBlackhole,
            None,
            750,
            vec!["TCP connect to bridge IP never completed; DNS was clean".to_string()],
        );
    }
    if s.sni_sent && !s.server_hello_received {
        if s.control_without_sni_ok {
            return classification(
                DpiSignature::SniBlackhole,
                None,
                850,
                vec![
                    "ClientHello with SNI blackholed (no RST, no ServerHello)".to_string(),
                    "control connection without that SNI succeeded".to_string(),
                ],
            );
        }
        return classification(
            DpiSignature::SniBlackhole,
            None,
            500,
            vec![
                "ClientHello sent, no ServerHello and no RST; no control test, so SNI is suspected not proven"
                    .to_string(),
            ],
        );
    }
    if let (Some(before), Some(after)) = (s.throughput_before_kbps, s.throughput_after_kbps) {
        if before.is_finite()
            && after.is_finite()
            && before > 0.0
            && after >= 0.0
            && s.throughput_drop_sustained
            && after < 0.2 * before
        {
            return classification(
                DpiSignature::ThrottlingCliff,
                None,
                800,
                vec![format!(
                    "sustained throughput cliff {before:.0} -> {after:.0} kbps without RST"
                )],
            );
        }
    }
    if let Some(loss) = s.udp_loss_pct {
        if loss.is_finite() && loss.clamp(0.0, 100.0) > 40.0 {
            return classification(
                DpiSignature::UdpThrottling,
                None,
                700,
                vec![format!("UDP loss {loss:.0}% exceeds 40%")],
            );
        }
    }
    if s.tcp_connect_ok && s.server_hello_received {
        return classification(
            DpiSignature::None,
            None,
            900,
            vec!["TCP + TLS handshake completed; no DPI signature observed".to_string()],
        );
    }
    classification(
        DpiSignature::Unknown,
        None,
        200,
        vec!["signals do not match a known DPI signature".to_string()],
    )
}

/// Minimum bucket size before an aggregated count may leave the device.
pub const FEEDBACK_MIN_BUCKET: u64 = 5;

/// Opt-in, aggregate-only feedback. Off by default; while off, `record`
/// stores nothing at all. Keys are `isp|transport|signature` — no bridge
/// line, host, IP, timestamp or identifier can enter this structure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedbackCounters {
    pub enabled: bool,
    pub counts: BTreeMap<String, u64>,
}

impl FeedbackCounters {
    pub fn new() -> Self {
        Self::default()
    }
    /// Returns true only when the event was actually counted.
    pub fn record(&mut self, isp: IspId, transport: Transport, signature: DpiSignature) -> bool {
        if !self.enabled {
            return false;
        }
        if self.counts.len() >= 512 {
            // Bounded state however it was deserialised; known buckets
            // still count, new ones are refused rather than growing.
            let key = Self::key(isp, transport, signature);
            if !self.counts.contains_key(&key) {
                return false;
            }
        }
        let key = Self::key(isp, transport, signature);
        let slot = self.counts.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
        true
    }
    fn key(isp: IspId, transport: Transport, signature: DpiSignature) -> String {
        let sig = match signature {
            DpiSignature::RstAfterNBytes => "rst_after_n",
            DpiSignature::SniBlackhole => "sni_blackhole",
            DpiSignature::IpBlackhole => "ip_blackhole",
            DpiSignature::DnsPoisoning => "dns_poisoning",
            DpiSignature::ThrottlingCliff => "throttling_cliff",
            DpiSignature::UdpThrottling => "udp_throttling",
            DpiSignature::None => "none",
            DpiSignature::Unknown => "unknown",
        };
        format!("{}|{}|{}", isp.as_str(), transport.as_str(), sig)
    }
    /// Aggregated export with k-anonymity suppression: buckets below
    /// [`FEEDBACK_MIN_BUCKET`] never leave the device. Empty while off.
    pub fn export_aggregated(&self) -> BTreeMap<String, u64> {
        if !self.enabled {
            return BTreeMap::new();
        }
        self.counts
            .iter()
            .filter(|(_, n)| **n >= FEEDBACK_MIN_BUCKET)
            .map(|(k, n)| (k.clone(), *n))
            .collect()
    }
    /// Turning feedback off wipes what was collected.
    pub fn disable_and_wipe(&mut self) {
        self.enabled = false;
        self.counts.clear();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn aliases_and_heuristic_profiles_validate() {
        assert_eq!(IspId::from_alias("MTN Irancell"), IspId::Irancell);
        assert_eq!(IspId::from_alias("همراه اول"), IspId::Mci);
        assert_eq!(IspId::from_alias("some-new-isp"), IspId::Custom);
        for isp in IspId::all_known() {
            let p = IspProfile::heuristic(isp);
            assert!(p.validate().is_ok(), "{isp:?}");
            assert!(p.priors_are_heuristic);
            assert!(p.prior_permille(Transport::Vanilla) < p.prior_permille(Transport::WebTunnel));
        }
    }

    #[test]
    fn forecast_evening_peak_and_measured_weight() {
        let p = IspProfile::heuristic(IspId::Mci);
        let noon = forecast(&p, Transport::WebTunnel, 12, None);
        let evening = forecast(&p, Transport::WebTunnel, 20, None);
        assert!(evening.success_permille < noon.success_permille);
        assert_eq!(noon.confidence_permille, 0);
        assert!(noon.reasons.iter().any(|r| r.contains("heuristic")));
        let mut stats = BridgeStats::default();
        for _ in 0..30 {
            stats.record(true, Some(100.0), false, 20, 0);
        }
        let measured = forecast(&p, Transport::WebTunnel, 20, Some(&stats));
        assert!(measured.success_permille > evening.success_permille);
        assert!(measured.confidence_permille > 500);
    }

    #[test]
    fn selection_is_explainable_and_deterministic() {
        let p = IspProfile::heuristic(IspId::Shatel);
        let avail = [
            Transport::Vanilla,
            Transport::Obfs4,
            Transport::WebTunnel,
            Transport::Obfs4,
        ];
        let sel = select_transport(&p, 21, &avail, &BTreeMap::new());
        assert_eq!(sel.ranked.len(), 3);
        assert_eq!(sel.ranked[0].transport, Transport::WebTunnel);
        assert!(sel.explanation.contains("webtunnel"));
        assert!(sel.ranked.iter().all(|r| !r.reasons.is_empty()));
        assert!(select_transport(&p, 21, &[], &BTreeMap::new())
            .ranked
            .is_empty());
    }

    #[test]
    fn dpi_signatures_classified() {
        let rst = classify_dpi(&DpiSignals {
            tcp_connect_ok: true,
            rst_after_bytes: Some(512),
            rst_repeat_count: 3,
            ..Default::default()
        });
        assert_eq!(rst.signature, DpiSignature::RstAfterNBytes);
        assert_eq!(rst.rst_after_bytes, Some(512));
        assert!(rst.confidence_permille >= 900);

        let sni = classify_dpi(&DpiSignals {
            tcp_connect_ok: true,
            sni_sent: true,
            control_without_sni_ok: true,
            ..Default::default()
        });
        assert_eq!(sni.signature, DpiSignature::SniBlackhole);
        assert!(sni.confidence_permille > 800);
        let sni_weak = classify_dpi(&DpiSignals {
            tcp_connect_ok: true,
            sni_sent: true,
            ..Default::default()
        });
        assert!(sni_weak.confidence_permille < sni.confidence_permille);

        let ip = classify_dpi(&DpiSignals::default());
        assert_eq!(ip.signature, DpiSignature::IpBlackhole);

        let dns = classify_dpi(&DpiSignals {
            dns_poisoned: true,
            rst_after_bytes: Some(10),
            ..Default::default()
        });
        assert_eq!(dns.signature, DpiSignature::DnsPoisoning);

        let cliff = classify_dpi(&DpiSignals {
            tcp_connect_ok: true,
            server_hello_received: true,
            throughput_before_kbps: Some(4000.0),
            throughput_after_kbps: Some(100.0),
            throughput_drop_sustained: true,
            ..Default::default()
        });
        assert_eq!(cliff.signature, DpiSignature::ThrottlingCliff);
        // Momentary dip is not a cliff.
        let dip = classify_dpi(&DpiSignals {
            tcp_connect_ok: true,
            server_hello_received: true,
            throughput_before_kbps: Some(4000.0),
            throughput_after_kbps: Some(100.0),
            throughput_drop_sustained: false,
            ..Default::default()
        });
        assert_eq!(dip.signature, DpiSignature::None);
    }

    #[test]
    fn feedback_off_by_default_and_suppresses_small_buckets() {
        let mut fb = FeedbackCounters::new();
        assert!(!fb.enabled);
        assert!(!fb.record(IspId::Mci, Transport::Obfs4, DpiSignature::RstAfterNBytes));
        assert!(fb.counts.is_empty());
        fb.enabled = true;
        for _ in 0..4 {
            assert!(fb.record(IspId::Mci, Transport::Obfs4, DpiSignature::RstAfterNBytes));
        }
        assert!(fb.export_aggregated().is_empty(), "bucket of 4 suppressed");
        assert!(fb.record(IspId::Mci, Transport::Obfs4, DpiSignature::RstAfterNBytes));
        let exported = fb.export_aggregated();
        assert_eq!(exported.get("mci|obfs4|rst_after_n"), Some(&5));
        fb.disable_and_wipe();
        assert!(fb.counts.is_empty() && fb.export_aggregated().is_empty());
    }
}
