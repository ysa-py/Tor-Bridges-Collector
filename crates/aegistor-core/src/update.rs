//! Update manifest validation and the staged-update rollback machine.
//!
//! Desktop `latest.json` (Tauri-updater shape) and Android per-ABI
//! metadata are validated strictly: semver, channel, https URLs, SHA-256
//! shape, and *signature presence*. Presence is all this module checks —
//! it never fabricates or "verifies" a signature; cryptographic
//! verification is the platform updater's job (minisign / APK signing
//! cert), and the state machine refuses to stage an artifact whose
//! signature is absent or whose hash was not verified by the caller.
//! Downgrades are never offered, and a failed post-update health check
//! rolls back instead of stranding the user on a broken build.

use crate::bridge::valid_https_url;
use crate::sync_bundle::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Stable,
    Beta,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

/// Strict `x.y.z` with optional `-beta.N` / `-rc.N` prerelease.
/// Prereleases sort before the release they precede.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease: Option<Prerelease>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prerelease {
    pub kind: PrereleaseKind,
    pub number: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrereleaseKind {
    Beta,
    Rc,
}

impl Version {
    pub fn parse(s: &str) -> Result<Self, UpdateError> {
        let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut parts = core.split('.');
        let num = |part: Option<&str>| -> Result<u32, UpdateError> {
            let part = part.ok_or_else(|| UpdateError::BadVersion(s.to_string()))?;
            if part.is_empty()
                || part.len() > 6
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return Err(UpdateError::BadVersion(s.to_string()));
            }
            part.parse::<u32>()
                .map_err(|_| UpdateError::BadVersion(s.to_string()))
        };
        let major = num(parts.next())?;
        let minor = num(parts.next())?;
        let patch = num(parts.next())?;
        if parts.next().is_some() {
            return Err(UpdateError::BadVersion(s.to_string()));
        }
        let prerelease = match pre {
            None => None,
            Some(p) => {
                let (kind, n) = p
                    .split_once('.')
                    .ok_or_else(|| UpdateError::BadVersion(s.to_string()))?;
                let kind = match kind {
                    "beta" => PrereleaseKind::Beta,
                    "rc" => PrereleaseKind::Rc,
                    _ => return Err(UpdateError::BadVersion(s.to_string())),
                };
                Some(Prerelease {
                    kind,
                    number: num(Some(n))?,
                })
            }
        };
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then(match (self.prerelease, other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                // Release > prerelease of the same core version.
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => (a.kind, a.number).cmp(&(b.kind, b.number)),
            })
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(p) = self.prerelease {
            let kind = match p.kind {
                PrereleaseKind::Beta => "beta",
                PrereleaseKind::Rc => "rc",
            };
            write!(f, "-{kind}.{}", p.number)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    TooLarge,
    Malformed(String),
    BadVersion(String),
    InvalidManifest(String),
    MissingSignature,
    HashMismatch,
    InvalidTransition {
        from: UpdateState,
        event: &'static str,
    },
    SignatureAbsent,
    HashNotVerified,
    NotNewer,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "update manifest exceeds {MAX_MANIFEST_BYTES} bytes"),
            Self::Malformed(e) => write!(f, "update manifest malformed: {e}"),
            Self::BadVersion(v) => write!(f, "bad version: {v:?}"),
            Self::InvalidManifest(e) => write!(f, "update manifest invalid: {e}"),
            Self::MissingSignature => write!(f, "update artifact has no signature"),
            Self::HashMismatch => write!(f, "artifact sha256 mismatch"),
            Self::InvalidTransition { from, event } => {
                write!(f, "event {event} not allowed in state {from:?}")
            }
            Self::SignatureAbsent => write!(f, "refusing to stage unsigned artifact"),
            Self::HashNotVerified => write!(f, "refusing to stage hash-unverified artifact"),
            Self::NotNewer => write!(f, "staged version is not newer than current"),
        }
    }
}
impl std::error::Error for UpdateError {}

fn invalid(msg: &str) -> UpdateError {
    UpdateError::InvalidManifest(msg.to_string())
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Signature *presence* shape check: non-empty, bounded, base64/hex
/// charset. This deliberately does not claim cryptographic validity.
fn signature_present(s: &str) -> bool {
    let s = s.trim();
    (16..=8192).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'.')
        })
}

fn validate_artifact(
    url: &str,
    sha256: &str,
    signature: &str,
    size_bytes: u64,
) -> Result<(), UpdateError> {
    if !valid_https_url(url) {
        return Err(invalid("artifact url is not public https"));
    }
    if !valid_sha256_hex(sha256) {
        return Err(invalid("artifact sha256 is not 64 hex chars"));
    }
    if signature.trim().is_empty() {
        return Err(UpdateError::MissingSignature);
    }
    if !signature_present(signature) {
        return Err(invalid("artifact signature has invalid shape"));
    }
    if size_bytes == 0 || size_bytes > MAX_ARTIFACT_BYTES {
        return Err(invalid("artifact size out of range"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformArtifact {
    pub url: String,
    pub sha256: String,
    pub signature: String,
    pub size_bytes: u64,
}

pub const DESKTOP_PLATFORMS: &[&str] = &[
    "linux-x86_64",
    "linux-aarch64",
    "windows-x86_64",
    "windows-aarch64",
    "darwin-x86_64",
    "darwin-aarch64",
];

/// Desktop `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopManifest {
    pub version: String,
    pub channel: UpdateChannel,
    pub pub_date_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    pub platforms: BTreeMap<String, PlatformArtifact>,
}

impl DesktopManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateError::TooLarge);
        }
        let m: Self =
            serde_json::from_slice(bytes).map_err(|e| UpdateError::Malformed(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }
    pub fn version(&self) -> Result<Version, UpdateError> {
        Version::parse(&self.version)
    }
    pub fn validate(&self) -> Result<(), UpdateError> {
        let v = self.version()?;
        // Channel/version coherence: beta channel carries prereleases or
        // releases; stable channel must never carry a prerelease.
        if self.channel == UpdateChannel::Stable && v.is_prerelease() {
            return Err(invalid("stable channel carries a prerelease version"));
        }
        if self.pub_date_unix < 0 {
            return Err(invalid("pub_date_unix is negative"));
        }
        if let Some(notes) = &self.notes_url {
            if !valid_https_url(notes) {
                return Err(invalid("notes_url is not public https"));
            }
        }
        if self.platforms.is_empty() {
            return Err(invalid("manifest has no platforms"));
        }
        for (platform, artifact) in &self.platforms {
            if !DESKTOP_PLATFORMS.contains(&platform.as_str()) {
                return Err(invalid("unknown desktop platform key"));
            }
            validate_artifact(
                &artifact.url,
                &artifact.sha256,
                &artifact.signature,
                artifact.size_bytes,
            )?;
        }
        Ok(())
    }
    pub fn artifact_for(&self, platform: &str) -> Option<&PlatformArtifact> {
        self.platforms.get(platform)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AndroidAbi {
    #[serde(rename = "arm64-v8a")]
    Arm64V8a,
    #[serde(rename = "armeabi-v7a")]
    ArmeabiV7a,
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "x86")]
    X86,
}

impl AndroidAbi {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arm64V8a => "arm64-v8a",
            Self::ArmeabiV7a => "armeabi-v7a",
            Self::X86_64 => "x86_64",
            Self::X86 => "x86",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidArtifact {
    pub abi: AndroidAbi,
    pub url: String,
    pub sha256: String,
    pub signature: String,
    pub size_bytes: u64,
    /// Expected APK signing-certificate SHA-256 (pinned identity).
    pub signing_cert_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidManifest {
    pub version: String,
    pub version_code: u64,
    pub channel: UpdateChannel,
    pub min_sdk: u16,
    pub pub_date_unix: i64,
    pub artifacts: Vec<AndroidArtifact>,
}

impl AndroidManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateError::TooLarge);
        }
        let m: Self =
            serde_json::from_slice(bytes).map_err(|e| UpdateError::Malformed(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }
    pub fn version(&self) -> Result<Version, UpdateError> {
        Version::parse(&self.version)
    }
    pub fn validate(&self) -> Result<(), UpdateError> {
        let v = self.version()?;
        if self.channel == UpdateChannel::Stable && v.is_prerelease() {
            return Err(invalid("stable channel carries a prerelease version"));
        }
        if self.version_code == 0 {
            return Err(invalid("version_code must be positive"));
        }
        if !(21..=40).contains(&self.min_sdk) {
            return Err(invalid("min_sdk out of supported range"));
        }
        if self.pub_date_unix < 0 || self.artifacts.is_empty() || self.artifacts.len() > 4 {
            return Err(invalid("android manifest date/artifacts invalid"));
        }
        let mut seen = Vec::new();
        for a in &self.artifacts {
            if seen.contains(&a.abi) {
                return Err(invalid("duplicate android abi artifact"));
            }
            seen.push(a.abi);
            validate_artifact(&a.url, &a.sha256, &a.signature, a.size_bytes)?;
            if !valid_sha256_hex(&a.signing_cert_sha256) {
                return Err(invalid("signing_cert_sha256 is not 64 hex chars"));
            }
            // All ABIs must be signed by the same certificate.
            if let Some(first) = self.artifacts.first() {
                if !a
                    .signing_cert_sha256
                    .eq_ignore_ascii_case(&first.signing_cert_sha256)
                {
                    return Err(invalid("per-abi signing certificates differ"));
                }
            }
        }
        Ok(())
    }
    pub fn artifact_for(&self, abi: AndroidAbi) -> Option<&AndroidArtifact> {
        self.artifacts.iter().find(|a| a.abi == abi)
    }
}

/// Verify downloaded artifact bytes against the manifest hash. This is a
/// real SHA-256 check; signature verification remains the platform's.
pub fn verify_artifact_sha256(expected_hex: &str, bytes: &[u8]) -> Result<(), UpdateError> {
    if !valid_sha256_hex(expected_hex) {
        return Err(invalid("expected sha256 is not 64 hex chars"));
    }
    if sha256_hex(bytes).eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(UpdateError::HashMismatch)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateDecision {
    UpToDate,
    Available,
    /// Manifest is older than installed: never offer a downgrade.
    DowngradeRejected,
    /// Beta manifest offered to a stable user who did not opt in.
    ChannelMismatch,
}

pub fn decide_update(
    current: Version,
    manifest_version: Version,
    manifest_channel: UpdateChannel,
    allow_beta: bool,
) -> UpdateDecision {
    if manifest_channel == UpdateChannel::Beta && !allow_beta {
        return UpdateDecision::ChannelMismatch;
    }
    match manifest_version.cmp(&current) {
        std::cmp::Ordering::Greater => UpdateDecision::Available,
        std::cmp::Ordering::Equal => UpdateDecision::UpToDate,
        std::cmp::Ordering::Less => UpdateDecision::DowngradeRejected,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    Idle,
    Checking,
    Staged,
    HealthCheck,
    RolledBack,
    Committed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateEvent {
    StartCheck,
    CheckFailed,
    NoUpdate,
    /// Artifact downloaded; caller asserts hash verified + signature
    /// present (platform-verified). Both must be true to stage.
    ArtifactStaged {
        version: Version,
        sha256_verified: bool,
        signature_present: bool,
    },
    BeginHealthCheck {
        deadline_unix: i64,
    },
    HealthPassed,
    HealthFailed,
    /// Clock tick; rolls back a health check past its deadline.
    Tick {
        now_unix: i64,
    },
    Acknowledge,
}

/// Staged-update machine with rollback. Invalid transitions are errors
/// and leave the machine untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateMachine {
    pub state: UpdateState,
    pub current_version: Version,
    pub previous_version: Option<Version>,
    pub staged_version: Option<Version>,
    pub health_deadline_unix: Option<i64>,
    pub rollback_count: u32,
}

impl UpdateMachine {
    pub fn new(current_version: Version) -> Self {
        Self {
            state: UpdateState::Idle,
            current_version,
            previous_version: None,
            staged_version: None,
            health_deadline_unix: None,
            rollback_count: 0,
        }
    }

    fn invalid(&self, event: &'static str) -> UpdateError {
        UpdateError::InvalidTransition {
            from: self.state,
            event,
        }
    }

    pub fn transition(&mut self, event: UpdateEvent) -> Result<UpdateState, UpdateError> {
        match (self.state, event) {
            (UpdateState::Idle, UpdateEvent::StartCheck) => {
                self.state = UpdateState::Checking;
            }
            (UpdateState::Checking, UpdateEvent::CheckFailed | UpdateEvent::NoUpdate) => {
                self.state = UpdateState::Idle;
            }
            (
                UpdateState::Checking,
                UpdateEvent::ArtifactStaged {
                    version,
                    sha256_verified,
                    signature_present,
                },
            ) => {
                if !signature_present {
                    return Err(UpdateError::SignatureAbsent);
                }
                if !sha256_verified {
                    return Err(UpdateError::HashNotVerified);
                }
                if version <= self.current_version {
                    return Err(UpdateError::NotNewer);
                }
                self.previous_version = Some(self.current_version);
                self.staged_version = Some(version);
                self.state = UpdateState::Staged;
            }
            (UpdateState::Staged, UpdateEvent::BeginHealthCheck { deadline_unix }) => {
                if deadline_unix < 0 {
                    return Err(invalid("health deadline is negative"));
                }
                self.health_deadline_unix = Some(deadline_unix);
                self.state = UpdateState::HealthCheck;
            }
            (UpdateState::HealthCheck, UpdateEvent::HealthPassed) => {
                // A deserialised/corrupt machine in HealthCheck with no
                // staged version must not "commit" nothing.
                let Some(staged) = self.staged_version.take() else {
                    return Err(self.invalid("health_passed"));
                };
                self.current_version = staged;
                self.health_deadline_unix = None;
                self.state = UpdateState::Committed;
            }
            (UpdateState::HealthCheck, UpdateEvent::HealthFailed) => {
                self.do_rollback();
            }
            (UpdateState::HealthCheck, UpdateEvent::Tick { now_unix }) => {
                if self.health_deadline_unix.is_some_and(|d| now_unix > d) {
                    self.do_rollback();
                }
            }
            (UpdateState::RolledBack | UpdateState::Committed, UpdateEvent::Acknowledge) => {
                self.state = UpdateState::Idle;
                self.previous_version = None;
            }
            (_, UpdateEvent::Tick { .. }) => {
                // Ticks are harmless outside health check.
            }
            (_, other) => {
                let name = match other {
                    UpdateEvent::StartCheck => "start_check",
                    UpdateEvent::CheckFailed => "check_failed",
                    UpdateEvent::NoUpdate => "no_update",
                    UpdateEvent::ArtifactStaged { .. } => "artifact_staged",
                    UpdateEvent::BeginHealthCheck { .. } => "begin_health_check",
                    UpdateEvent::HealthPassed => "health_passed",
                    UpdateEvent::HealthFailed => "health_failed",
                    UpdateEvent::Tick { .. } => "tick",
                    UpdateEvent::Acknowledge => "acknowledge",
                };
                return Err(self.invalid(name));
            }
        }
        Ok(self.state)
    }

    fn do_rollback(&mut self) {
        if let Some(prev) = self.previous_version {
            self.current_version = prev;
        }
        self.staged_version = None;
        self.health_deadline_unix = None;
        self.rollback_count = self.rollback_count.saturating_add(1);
        self.state = UpdateState::RolledBack;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn desktop_json() -> Vec<u8> {
        serde_json::json!({
            "version": "1.2.0",
            "channel": "stable",
            "pub_date_unix": 1_700_000_000,
            "platforms": {
                "linux-x86_64": {
                    "url": "https://example.com/aegistor-1.2.0-linux.tar.gz",
                    "sha256": "a".repeat(64),
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZQ==",
                    "size_bytes": 12_000_000
                },
                "windows-x86_64": {
                    "url": "https://example.com/aegistor-1.2.0-windows.msi",
                    "sha256": "b".repeat(64),
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZQ==",
                    "size_bytes": 14_000_000
                }
            }
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn version_ordering_and_strictness() {
        assert!(Version::parse("1.2.0").unwrap() > Version::parse("1.2.0-rc.1").unwrap());
        assert!(Version::parse("1.2.0-rc.1").unwrap() > Version::parse("1.2.0-beta.9").unwrap());
        assert!(Version::parse("v2.0.0").unwrap() > Version::parse("1.9.9").unwrap());
        for bad in [
            "1.2",
            "1.02.0",
            "1.2.0-alpha.1",
            "1.2.0-",
            "a.b.c",
            "1.2.3.4",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Version::parse("1.2.0-beta.3").unwrap().to_string(),
            "1.2.0-beta.3"
        );
    }

    #[test]
    fn desktop_manifest_validation() {
        let m = DesktopManifest::parse(&desktop_json()).unwrap();
        assert_eq!(m.version().unwrap(), Version::parse("1.2.0").unwrap());
        assert!(m.artifact_for("linux-x86_64").is_some());
        assert!(m.artifact_for("darwin-aarch64").is_none());
        // Missing signature is a hard reject, never filled in.
        let mut v: serde_json::Value = serde_json::from_slice(&desktop_json()).unwrap();
        v["platforms"]["linux-x86_64"]["signature"] = serde_json::json!("");
        assert_eq!(
            DesktopManifest::parse(v.to_string().as_bytes()),
            Err(UpdateError::MissingSignature)
        );
        // http URL, unknown platform, stable prerelease all rejected.
        let mut v: serde_json::Value = serde_json::from_slice(&desktop_json()).unwrap();
        v["platforms"]["linux-x86_64"]["url"] = serde_json::json!("http://example.com/x.tgz");
        assert!(DesktopManifest::parse(v.to_string().as_bytes()).is_err());
        let mut v: serde_json::Value = serde_json::from_slice(&desktop_json()).unwrap();
        v["version"] = serde_json::json!("1.3.0-beta.1");
        assert!(DesktopManifest::parse(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn android_manifest_per_abi() {
        let cert = "c".repeat(64);
        let artifact = |abi: &str| {
            serde_json::json!({
                "abi": abi,
                "url": format!("https://example.com/aegistor-{abi}.apk"),
                "sha256": "d".repeat(64),
                "signature": "c2lnbmF0dXJlLXBsYWNlaG9sZGVyLWZvci10ZXN0",
                "size_bytes": 30_000_000,
                "signing_cert_sha256": cert
            })
        };
        let json = serde_json::json!({
            "version": "1.2.0", "version_code": 120, "channel": "stable",
            "min_sdk": 26, "pub_date_unix": 1_700_000_000,
            "artifacts": [artifact("arm64-v8a"), artifact("armeabi-v7a"), artifact("x86_64")]
        });
        let m = AndroidManifest::parse(json.to_string().as_bytes()).unwrap();
        assert!(m.artifact_for(AndroidAbi::Arm64V8a).is_some());
        assert!(m.artifact_for(AndroidAbi::X86).is_none());
        // Duplicate ABI rejected.
        let mut dup = json.clone();
        dup["artifacts"] = serde_json::json!([artifact("arm64-v8a"), artifact("arm64-v8a")]);
        assert!(AndroidManifest::parse(dup.to_string().as_bytes()).is_err());
    }

    #[test]
    fn artifact_hash_and_decisions() {
        let bytes = b"fake-artifact-bytes";
        let hash = sha256_hex(bytes);
        assert!(verify_artifact_sha256(&hash, bytes).is_ok());
        assert_eq!(
            verify_artifact_sha256(&hash, b"tampered"),
            Err(UpdateError::HashMismatch)
        );
        let cur = Version::parse("1.2.0").unwrap();
        assert_eq!(
            decide_update(
                cur,
                Version::parse("1.3.0").unwrap(),
                UpdateChannel::Stable,
                false
            ),
            UpdateDecision::Available
        );
        assert_eq!(
            decide_update(
                cur,
                Version::parse("1.1.0").unwrap(),
                UpdateChannel::Stable,
                false
            ),
            UpdateDecision::DowngradeRejected
        );
        assert_eq!(
            decide_update(
                cur,
                Version::parse("1.3.0-beta.1").unwrap(),
                UpdateChannel::Beta,
                false
            ),
            UpdateDecision::ChannelMismatch
        );
        assert_eq!(
            decide_update(cur, cur, UpdateChannel::Stable, false),
            UpdateDecision::UpToDate
        );
    }

    #[test]
    fn state_machine_commit_and_rollback_paths() {
        let v1 = Version::parse("1.0.0").unwrap();
        let v2 = Version::parse("2.0.0").unwrap();
        let mut m = UpdateMachine::new(v1);
        // Invalid transition leaves state untouched.
        assert!(m.transition(UpdateEvent::HealthPassed).is_err());
        assert_eq!(m.state, UpdateState::Idle);

        m.transition(UpdateEvent::StartCheck).unwrap();
        // Unsigned / unverified / downgrade staging refused.
        assert_eq!(
            m.transition(UpdateEvent::ArtifactStaged {
                version: v2,
                sha256_verified: true,
                signature_present: false
            }),
            Err(UpdateError::SignatureAbsent)
        );
        assert_eq!(
            m.transition(UpdateEvent::ArtifactStaged {
                version: v2,
                sha256_verified: false,
                signature_present: true
            }),
            Err(UpdateError::HashNotVerified)
        );
        assert_eq!(m.state, UpdateState::Checking);
        m.transition(UpdateEvent::ArtifactStaged {
            version: v2,
            sha256_verified: true,
            signature_present: true,
        })
        .unwrap();
        m.transition(UpdateEvent::BeginHealthCheck {
            deadline_unix: 1_000,
        })
        .unwrap();
        m.transition(UpdateEvent::Tick { now_unix: 500 }).unwrap();
        assert_eq!(m.state, UpdateState::HealthCheck);
        // Deadline passes with no health pass -> rollback to v1.
        m.transition(UpdateEvent::Tick { now_unix: 1_001 }).unwrap();
        assert_eq!(m.state, UpdateState::RolledBack);
        assert_eq!(m.current_version, v1);
        assert_eq!(m.rollback_count, 1);
        m.transition(UpdateEvent::Acknowledge).unwrap();
        assert_eq!(m.state, UpdateState::Idle);

        // Happy path commits.
        m.transition(UpdateEvent::StartCheck).unwrap();
        m.transition(UpdateEvent::ArtifactStaged {
            version: v2,
            sha256_verified: true,
            signature_present: true,
        })
        .unwrap();
        m.transition(UpdateEvent::BeginHealthCheck {
            deadline_unix: 2_000,
        })
        .unwrap();
        m.transition(UpdateEvent::HealthPassed).unwrap();
        assert_eq!(m.state, UpdateState::Committed);
        assert_eq!(m.current_version, v2);
    }
}
