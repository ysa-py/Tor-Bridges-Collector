//! Signed `.aegis` intelligence packs.
//!
//! A pack is a strict-schema JSON payload (bridge tiers with honest truth
//! labels, transport hints, SNI/front candidates, snowflake broker/AMP
//! fallbacks, ISP priors) plus an Ed25519 signature verified against a
//! *pinned* public key. The key embedded in the file is never trusted on
//! its own. Applying a pack is atomic: the candidate is fully verified
//! before any state changes, the previous pack is kept as a snapshot,
//! and measured degradation rolls back to that snapshot. A rolled-back
//! pack sequence is refused if offered again.
//!
//! Signing happens outside the app (collector/CI holds the private key);
//! this module only verifies. [`AegisPackPayload::signing_bytes`] is the
//! exact byte string the external signer must sign.

use crate::bridge::{parse_bridge_line, valid_hostname, valid_https_url, Transport};
use crate::isp::IspId;
use crate::sync_bundle::{should_rollback, verify_ed25519_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub const AEGIS_PACK_FORMAT: &str = "aegis-pack";
pub const AEGIS_PACK_SCHEMA_VERSION: u32 = 1;
pub const MAX_PACK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PACK_BRIDGES: usize = 5_000;
pub const MAX_PACK_TTL_SECS: i64 = 90 * 24 * 3600;
const SIGNING_DOMAIN: &[u8] = b"AEGIS-PACK-v1\n";

/// Honest provenance label for a bridge. These are never interchangeable:
/// CI evidence says nothing about an Iran ISP, relay-identity evidence is
/// not data transfer, and `Unknown` is the fail-safe default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruthLabel {
    /// Stage-4 data transfer observed on a device inside Iran.
    IranDeviceVerified,
    /// Stage-4 data transfer observed from a global CI runner.
    GlobalCiVerified,
    /// Relay identity/handshake confirmed; no Stage-4 data transfer.
    RelayVerified,
    /// No qualifying evidence. Fail-safe: never a reason to drop a
    /// bridge that is otherwise healthy.
    Unknown,
}

impl TruthLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IranDeviceVerified => "iran_device_verified",
            Self::GlobalCiVerified => "global_ci_verified",
            Self::RelayVerified => "relay_verified",
            Self::Unknown => "unknown",
        }
    }
    /// Evidence strength for merging duplicate records (higher wins).
    pub fn strength(self) -> u8 {
        match self {
            Self::IranDeviceVerified => 3,
            Self::GlobalCiVerified => 2,
            Self::RelayVerified => 1,
            Self::Unknown => 0,
        }
    }
    pub fn strongest(a: Self, b: Self) -> Self {
        if a.strength() >= b.strength() {
            a
        } else {
            b
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeTier {
    Platinum,
    Gold,
    Silver,
    Bronze,
}

impl BridgeTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Platinum => "platinum",
            Self::Gold => "gold",
            Self::Silver => "silver",
            Self::Bronze => "bronze",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackBridge {
    /// Canonical native bridge line (must re-parse to itself exactly).
    pub line: String,
    pub tier: BridgeTier,
    pub label: TruthLabel,
    /// Last time the labelled evidence was observed (unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_at_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportHint {
    pub transport: Transport,
    /// Lower tries first (0..=100).
    pub priority: u8,
    pub fragmentation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SniCandidate {
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub front_host: Option<String>,
    pub transport: Transport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnowflakeFallback {
    pub broker_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amp_cache_url: Option<String>,
    #[serde(default)]
    pub fronts: Vec<String>,
    /// `stun:host:port` / `turns:host:port` entries.
    #[serde(default)]
    pub ice_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IspPrior {
    pub isp: IspId,
    pub transport: Transport,
    pub success_permille: u16,
    pub sample_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hour_utc: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AegisPackPayload {
    pub format: String,
    pub schema_version: u32,
    /// Slug identifying this pack series, e.g. `aegistor-iran`.
    pub pack_id: String,
    /// Monotonic sequence; replayed/older packs are refused.
    pub sequence: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub bridges: Vec<PackBridge>,
    #[serde(default)]
    pub transport_hints: Vec<TransportHint>,
    #[serde(default)]
    pub sni_candidates: Vec<SniCandidate>,
    #[serde(default)]
    pub snowflake_fallbacks: Vec<SnowflakeFallback>,
    #[serde(default)]
    pub isp_priors: Vec<IspPrior>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    TooLarge,
    NotUtf8,
    Malformed(String),
    InvalidSchema(String),
    UntrustedKey,
    BadSignature,
    Expired,
    FutureDated,
    Replay { sequence: u64, active_sequence: u64 },
    PreviouslyRolledBack { sequence: u64 },
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "pack exceeds {MAX_PACK_BYTES} bytes"),
            Self::NotUtf8 => write!(f, "pack is not valid UTF-8"),
            Self::Malformed(e) => write!(f, "pack is malformed: {e}"),
            Self::InvalidSchema(e) => write!(f, "pack schema invalid: {e}"),
            Self::UntrustedKey => write!(f, "pack signed by untrusted key"),
            Self::BadSignature => write!(f, "pack signature verification failed"),
            Self::Expired => write!(f, "pack is expired"),
            Self::FutureDated => write!(f, "pack is future-dated"),
            Self::Replay {
                sequence,
                active_sequence,
            } => write!(
                f,
                "pack sequence {sequence} does not advance active sequence {active_sequence}"
            ),
            Self::PreviouslyRolledBack { sequence } => {
                write!(
                    f,
                    "pack sequence {sequence} was rolled back for degradation"
                )
            }
        }
    }
}
impl std::error::Error for PackError {}

fn schema_err(msg: &str) -> PackError {
    PackError::InvalidSchema(msg.to_string())
}

fn valid_ice_server(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    if !matches!(scheme, "stun" | "turn" | "turns") {
        return false;
    }
    let Some((host, port)) = rest.rsplit_once(':') else {
        return false;
    };
    valid_hostname(host, true) && port.parse::<u16>().is_ok_and(|p| p > 0) && !port.starts_with('0')
}

impl AegisPackPayload {
    /// Strict schema validation. Every bridge line must be canonical
    /// (re-parse to itself) so a pack cannot smuggle healed/ambiguous
    /// spellings, and tier claims must be backed by their truth label:
    /// Platinum/Gold require real verified evidence, never `Unknown`.
    pub fn validate(&self) -> Result<(), PackError> {
        if self.format != AEGIS_PACK_FORMAT {
            return Err(schema_err("format is not aegis-pack"));
        }
        if self.schema_version != AEGIS_PACK_SCHEMA_VERSION {
            return Err(schema_err("unsupported schema_version"));
        }
        if self.pack_id.is_empty()
            || self.pack_id.len() > 64
            || !self
                .pack_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(schema_err("pack_id is not a plain slug"));
        }
        if self.issued_at_unix < 0
            || self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix - self.issued_at_unix > MAX_PACK_TTL_SECS
        {
            return Err(schema_err("issued/expires window invalid or over 90 days"));
        }
        if self.bridges.is_empty() || self.bridges.len() > MAX_PACK_BRIDGES {
            return Err(schema_err("bridge count out of range"));
        }
        let mut seen = BTreeSet::new();
        for b in &self.bridges {
            let parsed = parse_bridge_line(&b.line)
                .map_err(|e| PackError::InvalidSchema(format!("bridge line rejected: {e}")))?;
            if parsed.to_line() != b.line {
                return Err(schema_err("bridge line is not canonical"));
            }
            if !seen.insert(parsed.canonical_key()) {
                return Err(schema_err("duplicate bridge in pack"));
            }
            match b.tier {
                BridgeTier::Platinum | BridgeTier::Gold if b.label == TruthLabel::Unknown => {
                    return Err(schema_err(
                        "platinum/gold tier requires verified evidence, not unknown",
                    ));
                }
                BridgeTier::Platinum
                    if !matches!(
                        b.label,
                        TruthLabel::IranDeviceVerified | TruthLabel::GlobalCiVerified
                    ) =>
                {
                    return Err(schema_err(
                        "platinum tier requires stage-4 verified evidence",
                    ));
                }
                _ => {}
            }
            if let Some(at) = b.evidence_at_unix {
                if at < 0 || at > self.issued_at_unix + 300 {
                    return Err(schema_err("evidence_at_unix is negative or after issue"));
                }
            }
        }
        if self.transport_hints.len() > 6 {
            return Err(schema_err("too many transport hints"));
        }
        let mut hinted = BTreeSet::new();
        for h in &self.transport_hints {
            if h.priority > 100 || !hinted.insert(h.transport) {
                return Err(schema_err("transport hint priority/duplicate invalid"));
            }
        }
        if self.sni_candidates.len() > 64 {
            return Err(schema_err("too many sni candidates"));
        }
        for c in &self.sni_candidates {
            if !valid_hostname(&c.sni, true) {
                return Err(schema_err("sni candidate is not a hostname"));
            }
            if let Some(front) = &c.front_host {
                if !valid_hostname(front, true) {
                    return Err(schema_err("front_host is not a hostname"));
                }
            }
        }
        if self.snowflake_fallbacks.len() > 16 {
            return Err(schema_err("too many snowflake fallbacks"));
        }
        for fb in &self.snowflake_fallbacks {
            if !valid_https_url(&fb.broker_url) {
                return Err(schema_err("snowflake broker_url is not public https"));
            }
            if let Some(amp) = &fb.amp_cache_url {
                if !valid_https_url(amp) {
                    return Err(schema_err("snowflake amp_cache_url is not public https"));
                }
            }
            if fb.fronts.len() > 16 || fb.fronts.iter().any(|f| !valid_hostname(f, true)) {
                return Err(schema_err("snowflake fronts invalid"));
            }
            if fb.ice_servers.len() > 16 || fb.ice_servers.iter().any(|s| !valid_ice_server(s)) {
                return Err(schema_err("snowflake ice_servers invalid"));
            }
        }
        if self.isp_priors.len() > 5 * 6 * 24 {
            return Err(schema_err("too many isp priors"));
        }
        let mut prior_keys = BTreeSet::new();
        for p in &self.isp_priors {
            if p.success_permille > 1000 || p.hour_utc.is_some_and(|h| h > 23) {
                return Err(schema_err("isp prior out of range"));
            }
            if !prior_keys.insert((p.isp, p.transport, p.hour_utc)) {
                return Err(schema_err("duplicate isp prior"));
            }
        }
        Ok(())
    }

    /// Exact bytes the external signer signs: domain separator + canonical
    /// JSON (struct field order, integer per-mille values, no floats, so
    /// serialisation is byte-stable).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, PackError> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|e| PackError::Malformed(e.to_string()))?;
        let mut out = Vec::with_capacity(SIGNING_DOMAIN.len() + json.len());
        out.extend_from_slice(SIGNING_DOMAIN);
        out.extend_from_slice(&json);
        Ok(out)
    }

    pub fn bridges_in_tier(&self, tier: BridgeTier) -> Vec<&PackBridge> {
        self.bridges.iter().filter(|b| b.tier == tier).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAegisPack {
    pub payload: AegisPackPayload,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedAegisPack {
    /// Verify against the pinned key, strict schema, and freshness.
    /// The embedded key must equal the pin; a self-signed pack from any
    /// other key is rejected however valid its signature is.
    pub fn verify_pinned(
        &self,
        pinned_public_key_hex: &str,
        now_unix: i64,
    ) -> Result<(), PackError> {
        if !self
            .public_key_hex
            .trim()
            .eq_ignore_ascii_case(pinned_public_key_hex.trim())
        {
            return Err(PackError::UntrustedKey);
        }
        let bytes = self.payload.signing_bytes()?;
        verify_ed25519_hex(pinned_public_key_hex, &bytes, &self.signature_hex)
            .map_err(|_| PackError::BadSignature)?;
        if self.payload.issued_at_unix > now_unix.saturating_add(300) {
            return Err(PackError::FutureDated);
        }
        if now_unix > self.payload.expires_at_unix {
            return Err(PackError::Expired);
        }
        Ok(())
    }
}

/// Parse + verify a `.aegis` file's bytes in one step.
pub fn parse_signed_pack(
    bytes: &[u8],
    pinned_public_key_hex: &str,
    now_unix: i64,
) -> Result<SignedAegisPack, PackError> {
    if bytes.len() > MAX_PACK_BYTES {
        return Err(PackError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PackError::NotUtf8)?;
    let pack: SignedAegisPack =
        serde_json::from_str(text).map_err(|e| PackError::Malformed(e.to_string()))?;
    pack.verify_pinned(pinned_public_key_hex, now_unix)?;
    Ok(pack)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedPack {
    pub pack: SignedAegisPack,
    pub applied_at_unix: i64,
    /// Measured verified rate of this pack once known (per-mille).
    pub measured_rate_permille: Option<u16>,
    pub measured_samples: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyOutcome {
    Applied,
    /// Health evaluation restored the snapshot pack.
    RolledBack,
    /// Degradation measured but no snapshot exists to restore.
    DegradedNoSnapshot,
    /// Health acceptable; pack kept.
    Kept,
}

/// Atomic pack store: at most active + one snapshot. A candidate is
/// verified completely before any mutation, so a bad pack can never
/// leave the store half-applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackStore {
    pub active: Option<AppliedPack>,
    pub snapshot: Option<AppliedPack>,
    /// Sequence most recently rolled back for degradation; refused again.
    pub rolled_back_sequence: Option<u64>,
}

impl PackStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply(
        &mut self,
        candidate: SignedAegisPack,
        pinned_public_key_hex: &str,
        now_unix: i64,
    ) -> Result<ApplyOutcome, PackError> {
        // Verify first, mutate after: atomicity.
        candidate.verify_pinned(pinned_public_key_hex, now_unix)?;
        if self.rolled_back_sequence == Some(candidate.payload.sequence)
            && self
                .active
                .as_ref()
                .is_some_and(|a| a.pack.payload.pack_id == candidate.payload.pack_id)
        {
            return Err(PackError::PreviouslyRolledBack {
                sequence: candidate.payload.sequence,
            });
        }
        if let Some(active) = &self.active {
            if candidate.payload.pack_id == active.pack.payload.pack_id
                && candidate.payload.sequence <= active.pack.payload.sequence
            {
                return Err(PackError::Replay {
                    sequence: candidate.payload.sequence,
                    active_sequence: active.pack.payload.sequence,
                });
            }
        }
        self.snapshot = self.active.take();
        self.active = Some(AppliedPack {
            pack: candidate,
            applied_at_unix: now_unix,
            measured_rate_permille: None,
            measured_samples: 0,
        });
        Ok(ApplyOutcome::Applied)
    }

    /// Feed the measured verified rate for the active pack. On sharp
    /// degradation vs. the snapshot's measured rate (same rule as bundle
    /// rollback: >50% relative drop with >=20 samples) the snapshot is
    /// restored and the bad sequence is blocklisted.
    pub fn evaluate_health(&mut self, rate_permille: u16, samples: u64) -> ApplyOutcome {
        let Some(active) = &mut self.active else {
            return ApplyOutcome::Kept;
        };
        // Baseline: the snapshot's measured rate if there is one, else
        // this pack's own previous measurement (degradation over time).
        let baseline = self
            .snapshot
            .as_ref()
            .and_then(|s| s.measured_rate_permille)
            .or(active.measured_rate_permille);
        active.measured_rate_permille = Some(rate_permille.min(1000));
        active.measured_samples = samples;
        let Some(old_rate) = baseline else {
            // No baseline measurement: degradation is unknowable, keep.
            return ApplyOutcome::Kept;
        };
        if should_rollback(
            f64::from(old_rate) / 1000.0,
            f64::from(rate_permille.min(1000)) / 1000.0,
            samples,
        ) {
            return if self.rollback() {
                ApplyOutcome::RolledBack
            } else {
                ApplyOutcome::DegradedNoSnapshot
            };
        }
        ApplyOutcome::Kept
    }

    /// Manual rollback to the snapshot. Returns false when none exists.
    pub fn rollback(&mut self) -> bool {
        match self.snapshot.take() {
            Some(prev) => {
                if let Some(displaced) = self.active.take() {
                    self.rolled_back_sequence = Some(displaced.pack.payload.sequence);
                }
                self.active = Some(prev);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn payload(sequence: u64) -> AegisPackPayload {
        AegisPackPayload {
            format: AEGIS_PACK_FORMAT.to_string(),
            schema_version: AEGIS_PACK_SCHEMA_VERSION,
            pack_id: "aegistor-iran".to_string(),
            sequence,
            issued_at_unix: 1_000,
            expires_at_unix: 1_000 + 7 * 24 * 3600,
            bridges: vec![
                PackBridge {
                    line: format!("obfs4 45.33.32.156:443 {FP} cert=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcd iat-mode=0"),
                    tier: BridgeTier::Gold,
                    label: TruthLabel::GlobalCiVerified,
                    evidence_at_unix: Some(900),
                },
                PackBridge {
                    line: format!("45.33.32.157:9001 {FP}"),
                    tier: BridgeTier::Silver,
                    label: TruthLabel::Unknown,
                    evidence_at_unix: None,
                },
            ],
            transport_hints: vec![TransportHint {
                transport: Transport::WebTunnel,
                priority: 0,
                fragmentation: true,
            }],
            sni_candidates: vec![SniCandidate {
                sni: "cdn.example.com".to_string(),
                front_host: Some("front.example.net".to_string()),
                transport: Transport::WebTunnel,
            }],
            snowflake_fallbacks: vec![SnowflakeFallback {
                broker_url: "https://broker.example.com/".to_string(),
                amp_cache_url: Some("https://amp.example.com/".to_string()),
                fronts: vec!["front.example.net".to_string()],
                ice_servers: vec!["stun:stun.example.com:3478".to_string()],
            }],
            isp_priors: vec![IspPrior {
                isp: IspId::Mci,
                transport: Transport::WebTunnel,
                success_permille: 720,
                sample_count: 100,
                hour_utc: Some(17),
            }],
        }
    }

    fn sign(payload: AegisPackPayload, seed: [u8; 32]) -> (SignedAegisPack, String) {
        let key = SigningKey::from_bytes(&seed);
        let sig = key.sign(&payload.signing_bytes().unwrap());
        let pk_hex: String = key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sig_hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        (
            SignedAegisPack {
                payload,
                public_key_hex: pk_hex.clone(),
                signature_hex: sig_hex,
            },
            pk_hex,
        )
    }

    #[test]
    fn pinned_verify_accepts_real_signature_rejects_tamper_and_wrong_key() {
        let (pack, pk) = sign(payload(1), [7u8; 32]);
        assert!(pack.verify_pinned(&pk, 2_000).is_ok());
        // Tamper after signing.
        let mut tampered = pack.clone();
        tampered.payload.sequence = 2;
        assert_eq!(
            tampered.verify_pinned(&pk, 2_000),
            Err(PackError::BadSignature)
        );
        // Self-signed by another key: valid signature, untrusted pin.
        let (other, _other_pk) = sign(payload(1), [9u8; 32]);
        assert_eq!(
            other.verify_pinned(&pk, 2_000),
            Err(PackError::UntrustedKey)
        );
        // Expired / future.
        assert_eq!(
            pack.verify_pinned(&pk, pack.payload.expires_at_unix + 1),
            Err(PackError::Expired)
        );
        assert_eq!(pack.verify_pinned(&pk, 0), Err(PackError::FutureDated));
    }

    #[test]
    fn strict_schema_rejects_unknown_fields_and_inflated_tiers() {
        let mut p = payload(1);
        p.bridges[1].tier = BridgeTier::Platinum; // unknown label
        assert!(p.validate().is_err());
        let mut p = payload(1);
        p.bridges[0].line = format!("Bridge {}", p.bridges[0].line); // non-canonical
        assert!(p.validate().is_err());
        let (pack, pk) = sign(payload(1), [7u8; 32]);
        let mut json = serde_json::to_value(&pack).unwrap();
        json["payload"]["surprise"] = serde_json::json!(true);
        let bytes = serde_json::to_vec(&json).unwrap();
        assert!(matches!(
            parse_signed_pack(&bytes, &pk, 2_000),
            Err(PackError::Malformed(_))
        ));
        let good = serde_json::to_vec(&pack).unwrap();
        assert!(parse_signed_pack(&good, &pk, 2_000).is_ok());
        assert_eq!(
            parse_signed_pack(&vec![b'x'; MAX_PACK_BYTES + 1], &pk, 2_000),
            Err(PackError::TooLarge)
        );
    }

    #[test]
    fn atomic_apply_snapshot_and_degradation_rollback() {
        let (pack1, pk) = sign(payload(1), [7u8; 32]);
        let (pack2, _) = sign(payload(2), [7u8; 32]);
        let mut store = PackStore::new();
        // Bad candidate first: no state change.
        let (bad, _) = sign(payload(1), [9u8; 32]);
        assert!(store.apply(bad, &pk, 2_000).is_err());
        assert!(store.active.is_none() && store.snapshot.is_none());

        assert_eq!(
            store.apply(pack1, &pk, 2_000).unwrap(),
            ApplyOutcome::Applied
        );
        assert_eq!(store.evaluate_health(800, 50), ApplyOutcome::Kept);
        // Replay refused, state untouched.
        let (replay, _) = sign(payload(1), [7u8; 32]);
        assert!(matches!(
            store.apply(replay, &pk, 2_100),
            Err(PackError::Replay { .. })
        ));
        assert_eq!(store.active.as_ref().unwrap().pack.payload.sequence, 1);

        assert_eq!(
            store.apply(pack2, &pk, 2_200).unwrap(),
            ApplyOutcome::Applied
        );
        assert_eq!(store.snapshot.as_ref().unwrap().pack.payload.sequence, 1);
        // Sharp degradation with enough samples -> rollback + blocklist.
        assert_eq!(store.evaluate_health(200, 50), ApplyOutcome::RolledBack);
        assert_eq!(store.active.as_ref().unwrap().pack.payload.sequence, 1);
        let (pack2_again, _) = sign(payload(2), [7u8; 32]);
        assert!(matches!(
            store.apply(pack2_again, &pk, 2_300),
            Err(PackError::PreviouslyRolledBack { .. })
        ));
        // A newer sequence is still accepted.
        let (pack3, _) = sign(payload(3), [7u8; 32]);
        assert_eq!(
            store.apply(pack3, &pk, 2_400).unwrap(),
            ApplyOutcome::Applied
        );
    }

    #[test]
    fn degradation_without_snapshot_is_flagged_not_hidden() {
        let (pack1, pk) = sign(payload(1), [7u8; 32]);
        let mut store = PackStore::new();
        store.apply(pack1, &pk, 2_000).unwrap();
        assert_eq!(store.evaluate_health(800, 50), ApplyOutcome::Kept);
        assert_eq!(
            store.evaluate_health(200, 50),
            ApplyOutcome::DegradedNoSnapshot
        );
        // Still active (nothing better to restore), but flagged above.
        assert_eq!(store.active.as_ref().unwrap().pack.payload.sequence, 1);
    }

    #[test]
    fn truth_label_strength_and_names() {
        assert_eq!(
            TruthLabel::IranDeviceVerified.as_str(),
            "iran_device_verified"
        );
        assert_eq!(TruthLabel::GlobalCiVerified.as_str(), "global_ci_verified");
        assert_eq!(
            TruthLabel::strongest(TruthLabel::Unknown, TruthLabel::RelayVerified),
            TruthLabel::RelayVerified
        );
        assert_eq!(
            TruthLabel::strongest(TruthLabel::GlobalCiVerified, TruthLabel::IranDeviceVerified),
            TruthLabel::IranDeviceVerified
        );
    }
}
