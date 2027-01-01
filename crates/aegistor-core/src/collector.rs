//! Collector-side truth labelling, tiering, quarantine/aging, and
//! `.aegis` pack generation from tiered bridges.
//!
//! Honesty rules enforced here:
//! - `iran_device_verified` / `global_ci_verified` require Stage-4 data
//!   transfer evidence from that vantage; `relay_verified` is identity /
//!   handshake evidence only; everything else is `unknown`.
//! - UNKNOWN is fail-safe: an unknown-but-healthy bridge is never dropped
//!   for being unknown or old. Only measured failure quarantines, and
//!   quarantine is temporary with a cooldown, not deletion.
//! - Pack generation excludes quarantined/invalid bridges and reports
//!   reconciling counts. The generated payload is unsigned; signing is
//!   external (see [`crate::aegis_pack`]).

use crate::aegis_pack::{
    AegisPackPayload, BridgeTier, IspPrior, PackBridge, SniCandidate, SnowflakeFallback,
    TransportHint, TruthLabel, AEGIS_PACK_FORMAT, AEGIS_PACK_SCHEMA_VERSION, MAX_PACK_BRIDGES,
    MAX_PACK_TTL_SECS,
};
use crate::bridge::{parse_bridge_line, Transport};
use crate::pipeline::{Evidence, Stage, Vantage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::aegis_pack::TruthLabel as CollectorTruthLabel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeRecord {
    /// Canonical native bridge line.
    pub line: String,
    pub label: TruthLabel,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    /// Last time the labelled evidence was observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_at_unix: Option<i64>,
    pub consecutive_failures: u32,
    pub successes: u32,
    /// Currently passing health checks (reachability at minimum).
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_until_unix: Option<i64>,
}

impl BridgeRecord {
    pub fn transport(&self) -> Option<Transport> {
        parse_bridge_line(&self.line).ok().map(|b| b.transport)
    }
    pub fn canonical_key(&self) -> Option<String> {
        parse_bridge_line(&self.line)
            .ok()
            .map(|b| b.canonical_key())
    }
    pub fn is_valid(&self) -> bool {
        parse_bridge_line(&self.line).is_ok_and(|b| b.to_line() == self.line)
            && self.first_seen_unix >= 0
            && self.last_seen_unix >= self.first_seen_unix
    }
}

/// Derive the truth label from evidence. Stage-4 with circuit + bytes
/// from the device vantage is Iran-device verified; from CI it is
/// global-CI verified; Stage-3 handshake or relay identity is
/// relay-verified; imported claims and everything else stay unknown.
/// Inconsistent evidence (see [`Evidence::validate`]) proves nothing.
pub fn label_from_evidence(evidence: &[Evidence]) -> TruthLabel {
    let mut label = TruthLabel::Unknown;
    for e in evidence {
        if !e.success || !e.is_consistent() || e.vantage == Vantage::Imported {
            continue;
        }
        let real_s4 =
            e.stage == Stage::S4DataTransfer && e.circuit_built && e.bytes_transferred > 0;
        let candidate = if real_s4 && e.vantage == Vantage::OnDevice {
            TruthLabel::IranDeviceVerified
        } else if real_s4 && e.vantage == Vantage::CiRunner {
            TruthLabel::GlobalCiVerified
        } else if e.stage >= Stage::S3Handshake {
            TruthLabel::RelayVerified
        } else {
            TruthLabel::Unknown
        };
        label = TruthLabel::strongest(label, candidate);
    }
    label
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierPolicy {
    /// Consecutive failures before quarantine.
    pub quarantine_failure_threshold: u32,
    pub quarantine_cooldown_secs: i64,
    /// Iran-verified evidence fresher than this is Platinum.
    pub platinum_max_age_secs: i64,
    /// Verified evidence fresher than this keeps Gold.
    pub gold_max_age_secs: i64,
    /// Beyond this, verified evidence is stale (Bronze at best).
    pub stale_age_secs: i64,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self {
            quarantine_failure_threshold: 5,
            quarantine_cooldown_secs: 6 * 3600,
            platinum_max_age_secs: 72 * 3600,
            gold_max_age_secs: 7 * 24 * 3600,
            stale_age_secs: 30 * 24 * 3600,
        }
    }
}

impl TierPolicy {
    pub fn bounded(&self) -> Self {
        Self {
            quarantine_failure_threshold: self.quarantine_failure_threshold.clamp(1, 100),
            quarantine_cooldown_secs: self.quarantine_cooldown_secs.clamp(0, 30 * 24 * 3600),
            platinum_max_age_secs: self.platinum_max_age_secs.clamp(0, 365 * 24 * 3600),
            gold_max_age_secs: self
                .gold_max_age_secs
                .clamp(self.platinum_max_age_secs.max(0), 365 * 24 * 3600),
            stale_age_secs: self
                .stale_age_secs
                .clamp(self.gold_max_age_secs.max(0), 730 * 24 * 3600),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorTier {
    Platinum,
    Gold,
    Silver,
    Bronze,
    Quarantined,
}

impl CollectorTier {
    /// Pack tier, or `None` when the bridge must not be distributed.
    pub fn pack_tier(self) -> Option<BridgeTier> {
        match self {
            Self::Platinum => Some(BridgeTier::Platinum),
            Self::Gold => Some(BridgeTier::Gold),
            Self::Silver => Some(BridgeTier::Silver),
            Self::Bronze => Some(BridgeTier::Bronze),
            Self::Quarantined => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierAssignment {
    pub tier: CollectorTier,
    pub reasons: Vec<String>,
}

/// Tier one record at `now_unix`, with reasons. Aging downgrades tiers
/// but never deletes; UNKNOWN + healthy is Silver however old it is.
pub fn tier_for(record: &BridgeRecord, now_unix: i64, policy: &TierPolicy) -> TierAssignment {
    let policy = policy.bounded();
    let mut reasons = Vec::new();
    if let Some(until) = record.quarantined_until_unix {
        if now_unix < until {
            reasons.push(format!("quarantined until {until}"));
            return TierAssignment {
                tier: CollectorTier::Quarantined,
                reasons,
            };
        }
        reasons.push("quarantine cooldown elapsed; probation".to_string());
        return TierAssignment {
            tier: CollectorTier::Bronze,
            reasons,
        };
    }
    if record.consecutive_failures >= policy.quarantine_failure_threshold && !record.healthy {
        reasons.push(format!(
            "{} consecutive failures (threshold {})",
            record.consecutive_failures, policy.quarantine_failure_threshold
        ));
        return TierAssignment {
            tier: CollectorTier::Quarantined,
            reasons,
        };
    }
    let evidence_age = record
        .evidence_at_unix
        .map(|at| now_unix.saturating_sub(at).max(0));
    let tier = match record.label {
        TruthLabel::IranDeviceVerified => match evidence_age {
            Some(age) if age <= policy.platinum_max_age_secs => {
                reasons.push("iran-device stage-4 evidence is fresh".to_string());
                CollectorTier::Platinum
            }
            Some(age) if age <= policy.gold_max_age_secs => {
                reasons.push("iran-device evidence aged past platinum window".to_string());
                CollectorTier::Gold
            }
            _ => {
                reasons.push("iran-device evidence stale or undated".to_string());
                CollectorTier::Silver
            }
        },
        TruthLabel::GlobalCiVerified => match evidence_age {
            Some(age) if age <= policy.gold_max_age_secs => {
                reasons.push("global CI stage-4 evidence is fresh".to_string());
                CollectorTier::Gold
            }
            Some(age) if age <= policy.stale_age_secs => {
                reasons.push("global CI evidence aging".to_string());
                CollectorTier::Silver
            }
            _ => {
                reasons.push("global CI evidence stale or undated".to_string());
                CollectorTier::Bronze
            }
        },
        TruthLabel::RelayVerified => match evidence_age {
            Some(age) if age <= policy.gold_max_age_secs && record.healthy => {
                reasons.push("relay-verified and healthy".to_string());
                CollectorTier::Silver
            }
            _ => {
                reasons.push("relay-verified but aging or unhealthy".to_string());
                CollectorTier::Bronze
            }
        },
        TruthLabel::Unknown => {
            if record.healthy {
                reasons.push("unknown label but healthy: fail-safe retain at silver".to_string());
                CollectorTier::Silver
            } else if record.consecutive_failures > 0 {
                reasons.push("unknown and failing below quarantine threshold".to_string());
                CollectorTier::Bronze
            } else {
                reasons.push("unknown, unmeasured: candidate".to_string());
                CollectorTier::Bronze
            }
        }
    };
    TierAssignment { tier, reasons }
}

/// UNKNOWN fail-safe retention: a healthy bridge is retained regardless
/// of label or age. Retention is about not deleting data; distribution
/// is governed by tier/quarantine separately.
pub fn retain(record: &BridgeRecord) -> bool {
    record.is_valid()
        && (record.healthy || record.label != TruthLabel::Unknown || record.successes > 0)
}

/// Apply a measured outcome, updating failure streaks and quarantine.
/// Success clears quarantine immediately; failure at threshold starts a
/// cooldown. Returns the resulting tier.
pub fn record_outcome(
    record: &mut BridgeRecord,
    success: bool,
    now_unix: i64,
    policy: &TierPolicy,
) -> CollectorTier {
    let policy = policy.bounded();
    record.last_seen_unix = record.last_seen_unix.max(now_unix);
    if success {
        record.healthy = true;
        record.consecutive_failures = 0;
        record.successes = record.successes.saturating_add(1);
        record.quarantined_until_unix = None;
    } else {
        record.healthy = false;
        record.consecutive_failures = record.consecutive_failures.saturating_add(1);
        if record.consecutive_failures >= policy.quarantine_failure_threshold {
            record.quarantined_until_unix =
                Some(now_unix.saturating_add(policy.quarantine_cooldown_secs));
        }
    }
    tier_for(record, now_unix, &policy).tier
}

/// Merge duplicate records (same canonical bridge): strongest label,
/// latest evidence, health if any copy is healthy, worst failure streak
/// only when no copy is healthy. Invalid records are counted, not merged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TieredSet {
    pub platinum: Vec<BridgeRecord>,
    pub gold: Vec<BridgeRecord>,
    pub silver: Vec<BridgeRecord>,
    pub bronze: Vec<BridgeRecord>,
    pub quarantined: Vec<BridgeRecord>,
    pub invalid: usize,
    pub duplicates_merged: usize,
}

impl TieredSet {
    pub fn total(&self) -> usize {
        self.platinum.len()
            + self.gold.len()
            + self.silver.len()
            + self.bronze.len()
            + self.quarantined.len()
    }
    pub fn distributable(&self) -> usize {
        self.total() - self.quarantined.len()
    }
}

pub fn tier_bridges(records: &[BridgeRecord], now_unix: i64, policy: &TierPolicy) -> TieredSet {
    let mut by_key: BTreeMap<String, BridgeRecord> = BTreeMap::new();
    let mut invalid = 0usize;
    let mut duplicates_merged = 0usize;
    for record in records {
        if !record.is_valid() {
            invalid += 1;
            continue;
        }
        let Some(key) = record.canonical_key() else {
            invalid += 1;
            continue;
        };
        match by_key.get_mut(&key) {
            None => {
                by_key.insert(key, record.clone());
            }
            Some(existing) => {
                duplicates_merged += 1;
                existing.label = TruthLabel::strongest(existing.label, record.label);
                existing.first_seen_unix = existing.first_seen_unix.min(record.first_seen_unix);
                existing.last_seen_unix = existing.last_seen_unix.max(record.last_seen_unix);
                existing.evidence_at_unix =
                    match (existing.evidence_at_unix, record.evidence_at_unix) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                existing.successes = existing.successes.max(record.successes);
                if record.healthy {
                    existing.healthy = true;
                    existing.consecutive_failures = 0;
                    existing.quarantined_until_unix = None;
                } else if !existing.healthy {
                    existing.consecutive_failures = existing
                        .consecutive_failures
                        .max(record.consecutive_failures);
                    existing.quarantined_until_unix = match (
                        existing.quarantined_until_unix,
                        record.quarantined_until_unix,
                    ) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                }
            }
        }
    }
    let mut set = TieredSet {
        platinum: Vec::new(),
        gold: Vec::new(),
        silver: Vec::new(),
        bronze: Vec::new(),
        quarantined: Vec::new(),
        invalid,
        duplicates_merged,
    };
    // BTreeMap iteration is canonical-key order: deterministic output.
    for record in by_key.into_values() {
        match tier_for(&record, now_unix, policy).tier {
            CollectorTier::Platinum => set.platinum.push(record),
            CollectorTier::Gold => set.gold.push(record),
            CollectorTier::Silver => set.silver.push(record),
            CollectorTier::Bronze => set.bronze.push(record),
            CollectorTier::Quarantined => set.quarantined.push(record),
        }
    }
    set
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectorError {
    InvalidPack(String),
    NoDistributableBridges,
}

impl std::fmt::Display for CollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPack(e) => write!(f, "generated pack invalid: {e}"),
            Self::NoDistributableBridges => {
                write!(f, "no distributable bridges (all quarantined/invalid)")
            }
        }
    }
}
impl std::error::Error for CollectorError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackExtras {
    pub transport_hints: Vec<TransportHint>,
    pub sni_candidates: Vec<SniCandidate>,
    pub snowflake_fallbacks: Vec<SnowflakeFallback>,
    pub isp_priors: Vec<IspPrior>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackGeneration {
    /// Unsigned payload; sign `payload.signing_bytes()` externally.
    pub payload: AegisPackPayload,
    pub included: usize,
    pub excluded_quarantined: usize,
    pub excluded_invalid: usize,
    pub duplicates_merged: usize,
    /// Distributable bridges dropped only by the pack size cap
    /// (lowest tiers first).
    pub excluded_over_cap: usize,
}

/// Generate a `.aegis` payload from records: tier, exclude quarantined,
/// order Platinum→Bronze deterministically, cap at the pack limit.
pub fn generate_pack(
    records: &[BridgeRecord],
    pack_id: &str,
    sequence: u64,
    now_unix: i64,
    ttl_secs: i64,
    extras: PackExtras,
    policy: &TierPolicy,
) -> Result<PackGeneration, CollectorError> {
    let set = tier_bridges(records, now_unix, policy);
    if set.distributable() == 0 {
        return Err(CollectorError::NoDistributableBridges);
    }
    let ttl = ttl_secs.clamp(3600, MAX_PACK_TTL_SECS);
    let mut bridges: Vec<PackBridge> = Vec::new();
    let mut excluded_over_cap = 0usize;
    for (tier, group) in [
        (BridgeTier::Platinum, &set.platinum),
        (BridgeTier::Gold, &set.gold),
        (BridgeTier::Silver, &set.silver),
        (BridgeTier::Bronze, &set.bronze),
    ] {
        for record in group {
            if bridges.len() >= MAX_PACK_BRIDGES {
                excluded_over_cap += 1;
                continue;
            }
            bridges.push(PackBridge {
                line: record.line.clone(),
                tier,
                label: record.label,
                evidence_at_unix: record.evidence_at_unix.filter(|at| *at <= now_unix + 300),
            });
        }
    }
    let included = bridges.len();
    let payload = AegisPackPayload {
        format: AEGIS_PACK_FORMAT.to_string(),
        schema_version: AEGIS_PACK_SCHEMA_VERSION,
        pack_id: pack_id.to_string(),
        sequence,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(ttl),
        bridges,
        transport_hints: extras.transport_hints,
        sni_candidates: extras.sni_candidates,
        snowflake_fallbacks: extras.snowflake_fallbacks,
        isp_priors: extras.isp_priors,
    };
    payload
        .validate()
        .map_err(|e| CollectorError::InvalidPack(e.to_string()))?;
    Ok(PackGeneration {
        payload,
        included,
        excluded_quarantined: set.quarantined.len(),
        excluded_invalid: set.invalid,
        duplicates_merged: set.duplicates_merged,
        excluded_over_cap,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::pipeline::FailureMode;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const NOW: i64 = 1_700_000_000;

    fn record(host: &str, label: TruthLabel, healthy: bool) -> BridgeRecord {
        BridgeRecord {
            line: format!("{host}:9001 {FP}"),
            label,
            first_seen_unix: NOW - 90 * 24 * 3600,
            last_seen_unix: NOW,
            evidence_at_unix: Some(NOW - 3600),
            consecutive_failures: 0,
            successes: 1,
            healthy,
            quarantined_until_unix: None,
        }
    }

    fn evidence(stage: Stage, vantage: Vantage, bytes: u64, circuit: bool) -> Evidence {
        Evidence {
            stage,
            vantage,
            success: true,
            rtt_ms: Some(100.0),
            jitter_ms: None,
            packet_loss_pct: None,
            bytes_transferred: bytes,
            circuit_built: circuit,
            failure: None,
            observed_at_unix: NOW,
        }
    }

    #[test]
    fn truth_labels_from_evidence_are_honest() {
        assert_eq!(
            label_from_evidence(&[evidence(
                Stage::S4DataTransfer,
                Vantage::OnDevice,
                1024,
                true
            )]),
            TruthLabel::IranDeviceVerified
        );
        assert_eq!(
            label_from_evidence(&[evidence(
                Stage::S4DataTransfer,
                Vantage::CiRunner,
                1024,
                true
            )]),
            TruthLabel::GlobalCiVerified
        );
        // S4 claim without bytes is not verified; handshake is relay-level.
        assert_eq!(
            label_from_evidence(&[evidence(Stage::S4DataTransfer, Vantage::OnDevice, 0, true)]),
            TruthLabel::RelayVerified
        );
        assert_eq!(
            label_from_evidence(&[evidence(Stage::S2Tcp, Vantage::OnDevice, 0, false)]),
            TruthLabel::Unknown
        );
        // Imported claims prove nothing.
        assert_eq!(
            label_from_evidence(&[evidence(
                Stage::S4DataTransfer,
                Vantage::Imported,
                1024,
                true
            )]),
            TruthLabel::Unknown
        );
        let mut failed = evidence(Stage::S4DataTransfer, Vantage::OnDevice, 0, false);
        failed.success = false;
        failed.failure = Some(FailureMode::Timeout);
        assert_eq!(label_from_evidence(&[failed]), TruthLabel::Unknown);
    }

    #[test]
    fn unknown_healthy_never_dropped() {
        let policy = TierPolicy::default();
        let mut old_unknown = record("45.33.32.156", TruthLabel::Unknown, true);
        old_unknown.evidence_at_unix = None;
        assert!(retain(&old_unknown));
        assert_eq!(
            tier_for(&old_unknown, NOW + 365 * 24 * 3600, &policy).tier,
            CollectorTier::Silver
        );
    }

    #[test]
    fn tiering_aging_and_quarantine() {
        let policy = TierPolicy::default();
        let iran = record("45.33.32.156", TruthLabel::IranDeviceVerified, true);
        assert_eq!(tier_for(&iran, NOW, &policy).tier, CollectorTier::Platinum);
        assert_eq!(
            tier_for(&iran, NOW + 4 * 24 * 3600, &policy).tier,
            CollectorTier::Gold
        );
        let ci = record("45.33.32.157", TruthLabel::GlobalCiVerified, true);
        assert_eq!(tier_for(&ci, NOW, &policy).tier, CollectorTier::Gold);
        assert_eq!(
            tier_for(&ci, NOW + 40 * 24 * 3600, &policy).tier,
            CollectorTier::Bronze
        );
        // Failure streak quarantines; success releases; cooldown probations.
        let mut failing = record("45.33.32.158", TruthLabel::Unknown, false);
        for _ in 0..5 {
            record_outcome(&mut failing, false, NOW, &policy);
        }
        assert_eq!(
            tier_for(&failing, NOW, &policy).tier,
            CollectorTier::Quarantined
        );
        assert_eq!(
            tier_for(&failing, NOW + 7 * 3600, &policy).tier,
            CollectorTier::Bronze
        );
        record_outcome(&mut failing, true, NOW, &policy);
        assert_eq!(tier_for(&failing, NOW, &policy).tier, CollectorTier::Silver);
    }

    #[test]
    fn pack_generation_counts_reconcile() {
        let policy = TierPolicy::default();
        let mut quarantined = record("45.33.32.159", TruthLabel::Unknown, false);
        quarantined.consecutive_failures = 9;
        let mut invalid = record("45.33.32.160", TruthLabel::Unknown, true);
        invalid.line = "not a bridge".to_string();
        let records = vec![
            record("45.33.32.156", TruthLabel::IranDeviceVerified, true),
            record("45.33.32.157", TruthLabel::GlobalCiVerified, true),
            record("45.33.32.158", TruthLabel::Unknown, true),
            // Duplicate of the first with a weaker label: merged, strongest wins.
            record("45.33.32.156", TruthLabel::Unknown, true),
            quarantined,
            invalid,
        ];
        let gen = generate_pack(
            &records,
            "aegistor-iran",
            42,
            NOW,
            7 * 24 * 3600,
            PackExtras::default(),
            &policy,
        )
        .unwrap();
        assert_eq!(gen.included, 3);
        assert_eq!(gen.excluded_quarantined, 1);
        assert_eq!(gen.excluded_invalid, 1);
        assert_eq!(gen.duplicates_merged, 1);
        assert_eq!(
            gen.included + gen.excluded_quarantined + gen.excluded_invalid + gen.duplicates_merged,
            records.len()
        );
        assert_eq!(gen.payload.bridges[0].tier, BridgeTier::Platinum);
        assert_eq!(gen.payload.bridges[0].label, TruthLabel::IranDeviceVerified);
        assert!(gen.payload.signing_bytes().is_ok());
        // All-quarantined input is an error, not an empty pack.
        let mut only_q = record("45.33.32.161", TruthLabel::Unknown, false);
        only_q.consecutive_failures = 9;
        assert_eq!(
            generate_pack(&[only_q], "x", 1, NOW, 3600, PackExtras::default(), &policy),
            Err(CollectorError::NoDistributableBridges)
        );
    }
}
