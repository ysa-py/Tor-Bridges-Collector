//! Censorship-resistant bridge sync: manifest SHA-256 verification,
//! offline bundle encode/decode with QR chunking, and last-known-good
//! rollback decisions. Fetching itself (multi-mirror) lives in the app;
//! everything here is verifiable offline.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Bounds: sync payloads are untrusted input however they arrived.
pub const MAX_MANIFEST_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BUNDLE_LINES: usize = 100_000;
pub const MAX_QR_CHUNKS: usize = 10_000;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub non_empty_lines: Option<u64>,
}

/// Verify one downloaded `bridge/` file against the telegram manifest.
/// A mismatch is a hard reject — never parse unverified bytes as bridges.
/// The entry name must be a plain file name (no path traversal: callers
/// write by this name), the hash must be 64 hex chars, size is capped,
/// and a declared non-empty-line count must match the actual bytes.
pub fn verify_manifest_file(entry: &ManifestFile, bytes: &[u8]) -> Result<(), String> {
    // Plain file name only: `.`/`C:evil`/`CON` previously passed and a
    // caller writing by this name would hit a directory, a drive-relative
    // path or a Windows device name.
    let stem = entry.name.split('.').next().unwrap_or_default();
    if entry.name.is_empty()
        || entry.name.len() > 255
        || entry.name.starts_with('.')
        || entry.name.ends_with('.')
        || entry.name.contains("..")
        || !entry
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        || matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    {
        return Err(format!("unsafe manifest file name: {:?}", entry.name));
    }
    if entry.sha256.len() != 64 || !entry.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "{}: manifest sha256 is not 64 hex chars",
            entry.name
        ));
    }
    if entry.size_bytes > MAX_MANIFEST_FILE_BYTES {
        return Err(format!("{}: manifest size exceeds cap", entry.name));
    }
    if bytes.len() as u64 != entry.size_bytes {
        return Err(format!(
            "{}: size {} != manifest {}",
            entry.name,
            bytes.len(),
            entry.size_bytes
        ));
    }
    let got = sha256_hex(bytes);
    if !got.eq_ignore_ascii_case(&entry.sha256) {
        return Err(format!("{}: sha256 mismatch", entry.name));
    }
    // Bridge/manifest files are text: invalid UTF-8 is a hard reject,
    // not lossy-decoded into something parseable. Counted on the
    // borrowed bytes, without copying up to 64 MiB.
    let text =
        std::str::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", entry.name))?;
    if let Some(want) = entry.non_empty_lines {
        let actual = text.lines().filter(|l| !l.trim().is_empty()).count() as u64;
        if actual != want {
            return Err(format!(
                "{}: non-empty lines {actual} != manifest {want}",
                entry.name
            ));
        }
    }
    Ok(())
}

/// Mirror list for bridge sync; first success wins, manifest check applies
/// to every mirror identically. Three independent CDN paths to the same
/// repository so one blocked host does not stop sync. Live reachability of
/// each mirror from Iran is UNVERIFIED here (pure logic, no network).
pub fn default_mirrors() -> Vec<String> {
    vec![
        "https://raw.githubusercontent.com/ysa-py/Tor-Bridges-Collector/main/bridge".to_string(),
        "https://cdn.jsdelivr.net/gh/ysa-py/Tor-Bridges-Collector@main/bridge".to_string(),
        "https://cdn.statically.io/gh/ysa-py/Tor-Bridges-Collector/main/bridge".to_string(),
    ]
}

/// Validate a (possibly user-configured) mirror list: https public URLs,
/// no userinfo, deduplicated, capped. Returns the cleaned list.
pub fn validate_mirrors(mirrors: &[String]) -> Result<Vec<String>, String> {
    if mirrors.is_empty() || mirrors.len() > 16 {
        return Err("1..=16 mirrors are required".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for m in mirrors {
        let trimmed = m.trim().trim_end_matches('/');
        // A query/fragment or `..` path segment would make
        // `mirror_urls` append the file name in the wrong place or
        // escape the intended base path on the CDN.
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.contains(['?', '#'])
            || lower
                .split('/')
                .any(|seg| seg == ".." || seg.contains("%2e"))
            || !crate::bridge::valid_https_url(trimmed)
        {
            return Err(format!("mirror must be a public https URL: {m}"));
        }
        if !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Per-file URLs across all mirrors, in try-order. `file` must be a plain
/// file name; anything path-like is rejected rather than escaped.
pub fn mirror_urls(mirrors: &[String], file: &str) -> Result<Vec<String>, String> {
    if file.is_empty()
        || file.contains('/')
        || file.contains('\\')
        || file.contains("..")
        || !file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!("unsafe bridge file name: {file:?}"));
    }
    let mirrors = validate_mirrors(mirrors)?;
    Ok(mirrors.iter().map(|m| format!("{m}/{file}")).collect())
}

const BUNDLE_MAGIC: &str = "AEGISTOR-BUNDLE-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineBundle {
    pub created_at_unix: i64,
    pub source: String,
    pub lines: Vec<String>,
}

impl OfflineBundle {
    fn validate_shape(&self) -> Result<(), String> {
        if !(0..=4_102_444_800).contains(&self.created_at_unix) {
            return Err("bundle created_at_unix is negative or far-future".to_string());
        }
        if self.source.len() > 256 || self.source.chars().any(|c| c.is_control()) {
            return Err("bundle source label too long or contains controls".to_string());
        }
        if self.lines.len() > MAX_BUNDLE_LINES {
            return Err("bundle has too many lines".to_string());
        }
        // Total-size bound checked before any join/serialise: per-line
        // caps alone allowed 100k x 4096 bytes (~400 MB) to be built
        // before the encoded-size cap rejected it. A line also may not
        // smuggle embedded newlines/controls past the line count.
        let mut total: usize = 0;
        for l in &self.lines {
            if l.len() > 4096 {
                return Err("bundle line exceeds 4096 bytes".to_string());
            }
            if l.chars().any(|c| c.is_control() && c != '\t') {
                return Err("bundle line contains control characters".to_string());
            }
            total = total
                .checked_add(l.len().saturating_add(1))
                .ok_or("bundle exceeds size cap")?;
            if total > MAX_BUNDLE_BYTES {
                return Err("bundle exceeds size cap".to_string());
            }
        }
        Ok(())
    }
    /// Parse every line as a bridge; returns (accepted, rejected, dupes).
    /// A checksummed bundle can still contain garbage lines — checksum is
    /// integrity, not validity.
    pub fn validate_lines(&self) -> (usize, usize, usize) {
        // Never join an unbounded hand-built/deserialised bundle.
        if self.validate_shape().is_err() {
            return (0, self.lines.len(), 0);
        }
        let (ok, bad, dupes) = crate::bridge::parse_bridge_list(&self.lines.join("\n"));
        (ok.len(), bad.len(), dupes)
    }
    /// Zeroize bridge lines and source in memory (quick-wipe path).
    pub fn wipe(&mut self) {
        for line in &mut self.lines {
            line.zeroize();
        }
        self.lines.clear();
        self.lines.shrink_to_fit();
        self.source.zeroize();
        self.created_at_unix = 0;
    }
}

/// Encode a bundle as checksummed text suitable for file share / QR chunks.
pub fn encode_bundle(bundle: &OfflineBundle) -> Result<String, String> {
    bundle.validate_shape()?;
    let json = serde_json::to_string(bundle).map_err(|e| e.to_string())?;
    if json.len() > MAX_BUNDLE_BYTES {
        return Err("bundle exceeds size cap".to_string());
    }
    let checksum = sha256_hex(json.as_bytes());
    Ok(format!("{BUNDLE_MAGIC}\n{checksum}\n{json}"))
}

pub fn decode_bundle(text: &str) -> Result<OfflineBundle, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err("bundle exceeds size cap".to_string());
    }
    let mut parts = text.trim().splitn(3, '\n');
    if parts.next() != Some(BUNDLE_MAGIC) {
        return Err("not an AegisTor bundle".to_string());
    }
    let checksum = parts.next().ok_or("missing checksum")?;
    let json = parts.next().ok_or("missing payload")?;
    if sha256_hex(json.as_bytes()) != checksum {
        return Err("bundle checksum mismatch (corrupt or tampered)".to_string());
    }
    let bundle: OfflineBundle = serde_json::from_str(json).map_err(|e| e.to_string())?;
    bundle.validate_shape()?;
    Ok(bundle)
}

/// Split encoded bundle text into QR-sized chunks with reassembly headers.
/// Chunks are cut on char boundaries with no overlap or gap, so reassembly
/// is exact even for non-ASCII payloads.
pub fn qr_chunks(text: &str, max_chunk: usize) -> Vec<String> {
    // Guarantee reassembly accepts our own chunks: never emit more than
    // MAX_QR_CHUNKS pieces, growing the chunk size if needed.
    let needed = text.len().div_ceil(MAX_QR_CHUNKS).max(1);
    let max = max_chunk.max(64).max(needed);
    let mut pieces: Vec<&str> = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + max).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            end = text[start..]
                .chars()
                .next()
                .map_or(text.len(), |c| start + c.len_utf8());
        }
        pieces.push(&text[start..end]);
        start = end;
    }
    if pieces.is_empty() {
        pieces.push("");
    }
    let total = pieces.len();
    pieces
        .iter()
        .enumerate()
        .map(|(i, piece)| format!("AEGISTOR-QR {}/{} {}", i + 1, total, piece))
        .collect()
}

pub fn qr_reassemble(chunks: &[String]) -> Result<String, String> {
    let total_bytes = chunks
        .iter()
        .try_fold(0usize, |acc, c| acc.checked_add(c.len()));
    if chunks.len() > MAX_QR_CHUNKS || total_bytes.is_none_or(|n| n > MAX_BUNDLE_BYTES) {
        return Err("QR chunk set exceeds size cap".to_string());
    }
    let mut parts: Vec<(usize, usize, String)> = Vec::new();
    for c in chunks {
        let rest = c
            .strip_prefix("AEGISTOR-QR ")
            .ok_or("bad QR chunk header")?;
        let (idx, rest) = rest.split_once('/').ok_or("bad QR chunk header")?;
        let (total, payload) = rest.split_once(' ').ok_or("bad QR chunk header")?;
        // Canonical numerals only: `01`/`+1` spellings of an index are
        // not chunks this encoder emits.
        let parse_canonical = |v: &str| -> Result<usize, String> {
            let n: usize = v.parse().map_err(|_| "bad QR number".to_string())?;
            if v != n.to_string() {
                return Err("bad QR number".to_string());
            }
            Ok(n)
        };
        parts.push((
            parse_canonical(idx)?,
            parse_canonical(total)?,
            payload.to_string(),
        ));
    }
    if parts.is_empty() {
        return Err("no QR chunks".to_string());
    }
    let total = parts.first().map(|p| p.1).unwrap_or(0);
    if total == 0 || parts.len() != total || parts.iter().any(|p| p.1 != total) {
        return Err("incomplete QR chunk set".to_string());
    }
    parts.sort_by_key(|p| p.0);
    if parts.iter().enumerate().any(|(i, p)| p.0 != i + 1) {
        return Err("missing QR chunk".to_string());
    }
    Ok(parts.into_iter().map(|p| p.2).collect())
}

/// Roll back to last-known-good when a new bundle sharply drops verified
/// connectivity (relative drop > 50% with enough samples). A non-finite
/// new rate with a valid old rate protects the last-known-good; an invalid
/// old rate never triggers a rollback.
pub fn should_rollback(old_verified_rate: f64, new_verified_rate: f64, samples: u64) -> bool {
    if samples < 20 || !old_verified_rate.is_finite() {
        return false;
    }
    let old = old_verified_rate.clamp(0.0, 1.0);
    if old <= 0.1 {
        return false;
    }
    if !new_verified_rate.is_finite() {
        return true;
    }
    new_verified_rate.clamp(0.0, 1.0) < 0.5 * old
}

/// Last-known-good store: at most two bundles in memory. A new bundle is
/// promoted only after measurement; if its verified rate collapses, the
/// previous bundle is restored instead of leaving the user with worse
/// bridges than they had.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LastKnownGood {
    pub current: Option<OfflineBundle>,
    pub previous: Option<OfflineBundle>,
}

impl LastKnownGood {
    /// Promote a measured bundle. Returns true if it became current.
    /// `current_rate` is the verified rate of the bundle being replaced.
    /// Invalid-shape or older-than-current (replayed) candidates are
    /// rejected and wiped; a displaced previous bundle is wiped, not
    /// merely dropped with its bridge lines intact in freed memory.
    pub fn promote(
        &mut self,
        mut candidate: OfflineBundle,
        current_rate: f64,
        candidate_rate: f64,
        samples: u64,
    ) -> bool {
        let replayed = self
            .current
            .as_ref()
            .is_some_and(|c| candidate.created_at_unix < c.created_at_unix);
        if candidate.validate_shape().is_err()
            || replayed
            || (self.current.is_some() && should_rollback(current_rate, candidate_rate, samples))
        {
            candidate.wipe();
            return false;
        }
        if let Some(mut old_previous) = self.previous.take() {
            old_previous.wipe();
        }
        self.previous = self.current.take();
        self.current = Some(candidate);
        true
    }
    /// Restore the previous bundle as current. Returns true if one existed.
    /// The displaced current bundle is wiped.
    pub fn rollback(&mut self) -> bool {
        match self.previous.take() {
            Some(prev) => {
                if let Some(mut displaced) = self.current.take() {
                    displaced.wipe();
                }
                self.current = Some(prev);
                true
            }
            None => false,
        }
    }
    pub fn wipe(&mut self) {
        if let Some(mut b) = self.current.take() {
            b.wipe();
        }
        if let Some(mut b) = self.previous.take() {
            b.wipe();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    #[test]
    fn manifest_verification() {
        let bytes = b"obfs4 example\n";
        let entry = ManifestFile {
            name: "obfs4.txt".into(),
            sha256: sha256_hex(bytes),
            size_bytes: bytes.len() as u64,
            non_empty_lines: Some(1),
        };
        assert!(verify_manifest_file(&entry, bytes).is_ok());
        assert!(verify_manifest_file(&entry, b"tampered......").is_err());
    }
    #[test]
    fn bundle_roundtrip_and_tamper() {
        let b = OfflineBundle {
            created_at_unix: 1,
            source: "test".into(),
            lines: vec!["1.2.3.4:9001 A".into()],
        };
        let text = encode_bundle(&b).unwrap();
        assert_eq!(decode_bundle(&text).unwrap().lines, b.lines);
        assert!(decode_bundle(&text.replace("1.2.3.4", "5.6.7.8")).is_err());
        let chunks = qr_chunks(&text, 64);
        assert_eq!(qr_reassemble(&chunks).unwrap(), text);
        assert!(qr_reassemble(&chunks[..chunks.len() - 1]).is_err());
    }
    #[test]
    fn rollback_rule() {
        assert!(should_rollback(0.8, 0.2, 30));
        assert!(!should_rollback(0.8, 0.2, 5));
        assert!(!should_rollback(0.8, 0.6, 30));
    }
}

/// Ed25519 signature verification for signed bridge snapshots and updater
/// metadata. Verify-only: no private key material ever enters the app.
/// Keys/signatures are hex (32-byte public key, 64-byte signature).
pub fn verify_ed25519_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    fn unhex(s: &str, want_bytes: usize) -> Result<Vec<u8>, String> {
        let s = s.trim();
        // Exact length first: bounds allocation and rejects 0x-prefixed or
        // padded encodings. Byte-wise decode: slicing &str at computed
        // offsets panics on non-ASCII input.
        if s.len() != want_bytes * 2 {
            return Err(format!("hex must be {} chars", want_bytes * 2));
        }
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(want_bytes);
        for pair in bytes.chunks_exact(2) {
            let hi = pair.first().copied().unwrap_or_default();
            let lo = pair.get(1).copied().unwrap_or_default();
            let val = |c: u8| -> Result<u8, String> {
                match c {
                    b'0'..=b'9' => Ok(c - b'0'),
                    b'a'..=b'f' => Ok(c - b'a' + 10),
                    b'A'..=b'F' => Ok(c - b'A' + 10),
                    _ => Err("invalid hex".to_string()),
                }
            };
            out.push((val(hi)? << 4) | val(lo)?);
        }
        Ok(out)
    }
    let pk = unhex(public_key_hex, 32)?;
    let sig = unhex(signature_hex, 64)?;
    let pk: [u8; 32] = pk
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|e| e.to_string())?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// A signed snapshot of bridge lines.
///
/// WARNING: the public key inside the snapshot is self-asserted. Anyone can
/// sign a snapshot with their own key and `verify()` will pass. Authenticity
/// requires `verify_trusted` with a pinned key obtained out-of-band.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSnapshot {
    pub bundle: OfflineBundle,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedSnapshot {
    /// Internal consistency only (signature matches the embedded key).
    /// This does NOT authenticate the source; prefer `verify_trusted`.
    pub fn verify(&self) -> Result<(), String> {
        let encoded = encode_bundle(&self.bundle)?;
        verify_ed25519_hex(
            &self.public_key_hex,
            encoded.as_bytes(),
            &self.signature_hex,
        )
    }
    /// Authenticate against a pinned trusted public key.
    pub fn verify_trusted(&self, trusted_public_key_hex: &str) -> Result<(), String> {
        if !self
            .public_key_hex
            .trim()
            .eq_ignore_ascii_case(trusted_public_key_hex.trim())
        {
            return Err("snapshot signed by untrusted key".to_string());
        }
        self.verify()
    }
    /// Trusted + fresh: rejects replayed old snapshots and future-dated
    /// ones (beyond 300 s clock skew).
    /// Zeroize bundle lines and key/signature strings in memory.
    pub fn wipe(&mut self) {
        self.bundle.wipe();
        self.public_key_hex.zeroize();
        self.signature_hex.zeroize();
    }
    pub fn verify_trusted_fresh(
        &self,
        trusted_public_key_hex: &str,
        now_unix: i64,
        max_age_secs: i64,
    ) -> Result<(), String> {
        self.verify_trusted(trusted_public_key_hex)?;
        let created = self.bundle.created_at_unix;
        if created > now_unix.saturating_add(300) {
            return Err("snapshot is future-dated".to_string());
        }
        if max_age_secs < 0 || now_unix.saturating_sub(created) > max_age_secs {
            return Err("snapshot is stale (possible replay)".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_ed25519 {
    use super::*;
    #[test]
    fn rfc8032_vector_verifies_and_tamper_fails() {
        // RFC 8032 TEST 1 (empty message).
        let pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                   5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_ed25519_hex(pk, b"", sig).is_ok());
        assert!(verify_ed25519_hex(pk, b"tampered", sig).is_err());
        assert!(verify_ed25519_hex("00", b"", sig).is_err());
    }
    #[test]
    fn qr_chunks_non_ascii_exact() {
        let text = "پل ".repeat(100);
        let chunks = qr_chunks(&text, 64);
        assert_eq!(qr_reassemble(&chunks).unwrap(), text);
    }

    #[test]
    fn manifest_hardening() {
        let bytes = b"a\n\nb\n";
        let mut entry = ManifestFile {
            name: "../evil.txt".into(),
            sha256: sha256_hex(bytes),
            size_bytes: bytes.len() as u64,
            non_empty_lines: Some(2),
        };
        assert!(verify_manifest_file(&entry, bytes).is_err());
        entry.name = "ok.txt".into();
        assert!(verify_manifest_file(&entry, bytes).is_ok());
        entry.non_empty_lines = Some(3);
        assert!(verify_manifest_file(&entry, bytes).is_err());
        entry.non_empty_lines = None;
        entry.sha256 = "xyz".into();
        assert!(verify_manifest_file(&entry, bytes).is_err());
    }
    #[test]
    fn mirrors_multi_path_and_validation() {
        let urls = mirror_urls(&default_mirrors(), "iran_likely_working_obfs4.txt").unwrap();
        assert_eq!(urls.len(), 3);
        assert!(urls.iter().all(|u| u.starts_with("https://")));
        assert!(mirror_urls(&default_mirrors(), "../secret").is_err());
        assert!(validate_mirrors(&["http://x.example/".into()]).is_err());
        assert!(validate_mirrors(&["https://user@x.example/".into()]).is_err());
        let deduped = validate_mirrors(&[
            "https://a.example/bridge/".into(),
            "https://a.example/bridge".into(),
        ])
        .unwrap();
        assert_eq!(deduped.len(), 1);
    }
    #[test]
    fn bundle_bounds_and_line_validation_and_wipe() {
        let mut b = OfflineBundle {
            created_at_unix: -1,
            source: "test".into(),
            lines: vec!["garbage".into()],
        };
        assert!(encode_bundle(&b).is_err());
        b.created_at_unix = 1;
        assert_eq!(b.validate_lines(), (0, 1, 0));
        let text = encode_bundle(&b).unwrap();
        assert!(decode_bundle(&text).is_ok());
        b.wipe();
        assert!(b.lines.is_empty() && b.source.is_empty());
        let huge = OfflineBundle {
            created_at_unix: 1,
            source: "t".into(),
            lines: vec!["x".repeat(5000)],
        };
        assert!(encode_bundle(&huge).is_err());
    }
    #[test]
    fn lkg_promote_and_rollback() {
        let bundle = |src: &str| OfflineBundle {
            created_at_unix: 1,
            source: src.into(),
            lines: vec![],
        };
        let mut lkg = LastKnownGood::default();
        assert!(lkg.promote(bundle("v1"), 0.0, 0.8, 30));
        // Collapsed candidate is not promoted; current stays v1.
        assert!(!lkg.promote(bundle("v2-bad"), 0.8, 0.2, 30));
        assert_eq!(lkg.current.as_ref().unwrap().source, "v1");
        assert!(lkg.promote(bundle("v2"), 0.8, 0.7, 30));
        assert!(lkg.rollback());
        assert_eq!(lkg.current.as_ref().unwrap().source, "v1");
        assert!(!lkg.rollback());
        assert!(should_rollback(0.8, f64::NAN, 30));
        assert!(!should_rollback(f64::NAN, 0.0, 30));
    }
    #[test]
    fn ed25519_non_ascii_hex_does_not_panic() {
        // Previously sliced &str at computed offsets: panic on non-ASCII.
        assert!(verify_ed25519_hex("aéx", b"", "00").is_err());
        assert!(verify_ed25519_hex(&"é".repeat(32), b"", &"00".repeat(64)).is_err());
        assert!(verify_ed25519_hex(&"zz".repeat(32), b"", &"00".repeat(64)).is_err());
    }
    #[test]
    fn signed_snapshot_trusted_and_fresh() {
        use ed25519_dalek::{Signer, SigningKey};
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex: String = signing
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let bundle = OfflineBundle {
            created_at_unix: 1_000,
            source: "test".into(),
            lines: vec![],
        };
        let encoded = encode_bundle(&bundle).unwrap();
        let sig_hex: String = signing
            .sign(encoded.as_bytes())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let snap = SignedSnapshot {
            bundle,
            public_key_hex: pk_hex.clone(),
            signature_hex: sig_hex,
        };
        assert!(snap.verify().is_ok());
        assert!(snap.verify_trusted(&pk_hex).is_ok());
        // Self-asserted key: a different pinned key rejects it.
        assert!(snap.verify_trusted(&"00".repeat(32)).is_err());
        assert!(snap.verify_trusted_fresh(&pk_hex, 1_100, 3600).is_ok());
        // Replay of an old snapshot and future-dating are rejected.
        assert!(snap.verify_trusted_fresh(&pk_hex, 1_000_000, 3600).is_err());
        assert!(snap.verify_trusted_fresh(&pk_hex, 100, 3600).is_err());
    }

    #[test]
    fn qr_roundtrip_large_text() {
        let text = "x".repeat(1_000_000);
        let chunks = qr_chunks(&text, 64);
        assert!(chunks.len() <= MAX_QR_CHUNKS);
        assert_eq!(qr_reassemble(&chunks).unwrap(), text);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    #[test]
    fn manifest_plain_name_and_utf8() {
        let bytes = b"a\n";
        for name in [
            ".",
            "C:evil.txt",
            "CON.txt",
            ".hidden.txt",
            "a..b.txt",
            "trailing.",
        ] {
            let entry = ManifestFile {
                name: name.into(),
                sha256: sha256_hex(bytes),
                size_bytes: bytes.len() as u64,
                non_empty_lines: Some(1),
            };
            assert!(verify_manifest_file(&entry, bytes).is_err(), "{name}");
        }
        let bad = [0xff, 0xfe, b'\n'];
        let entry = ManifestFile {
            name: "ok.txt".into(),
            sha256: sha256_hex(&bad),
            size_bytes: bad.len() as u64,
            non_empty_lines: None,
        };
        assert!(verify_manifest_file(&entry, &bad).is_err());
    }
    #[test]
    fn mirror_query_and_traversal_rejected() {
        for m in [
            "https://a.example/bridge?x=1",
            "https://a.example/../bridge",
            "https://a.example/%2e%2e/bridge",
        ] {
            assert!(validate_mirrors(&[m.to_string()]).is_err(), "{m}");
        }
    }
    #[test]
    fn bundle_total_cap_and_embedded_newline() {
        // 5000 lines x 4000 bytes: each line legal, total over the cap;
        // rejected by shape before any huge join/serialise.
        let big = OfflineBundle {
            created_at_unix: 1,
            source: "t".into(),
            lines: vec!["x".repeat(4000); 5000],
        };
        assert!(encode_bundle(&big).is_err());
        assert_eq!(big.validate_lines(), (0, 5000, 0));
        let smuggled = OfflineBundle {
            created_at_unix: 1,
            source: "t".into(),
            lines: vec!["1.2.3.4:9001 A\n5.6.7.8:9001 B".into()],
        };
        assert!(encode_bundle(&smuggled).is_err());
    }
    #[test]
    fn lkg_replay_and_invalid_candidate_rejected() {
        let bundle = |at: i64, src: &str| OfflineBundle {
            created_at_unix: at,
            source: src.into(),
            lines: vec![],
        };
        let mut lkg = LastKnownGood::default();
        assert!(lkg.promote(bundle(200, "v2"), 0.0, 0.8, 30));
        // Older (replayed) bundle never replaces a newer current.
        assert!(!lkg.promote(bundle(100, "v1-replay"), 0.8, 0.9, 30));
        assert_eq!(lkg.current.as_ref().unwrap().source, "v2");
        let invalid = OfflineBundle {
            created_at_unix: -5,
            source: "x".into(),
            lines: vec!["secret".into()],
        };
        assert!(!lkg.promote(invalid, 0.8, 0.9, 30));
        // Non-canonical QR numerals are not our chunks.
        assert!(qr_reassemble(&["AEGISTOR-QR 01/1 x".to_string()]).is_err());
        assert!(qr_reassemble(&["AEGISTOR-QR +1/1 x".to_string()]).is_err());
    }
}
