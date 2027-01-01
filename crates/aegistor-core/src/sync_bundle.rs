//! Censorship-resistant bridge sync: manifest SHA-256 verification,
//! offline bundle encode/decode with QR chunking, and last-known-good
//! rollback decisions. Fetching itself (multi-mirror) lives in the app;
//! everything here is verifiable offline.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
pub fn verify_manifest_file(entry: &ManifestFile, bytes: &[u8]) -> Result<(), String> {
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
    Ok(())
}

/// Mirror list for bridge sync; first success wins, manifest check applies
/// to every mirror identically.
pub fn default_mirrors() -> Vec<String> {
    vec![
        "https://raw.githubusercontent.com/ysa-py/Tor-Bridges-Collector/main/bridge".to_string(),
        "https://cdn.jsdelivr.net/gh/ysa-py/Tor-Bridges-Collector@main/bridge".to_string(),
    ]
}

const BUNDLE_MAGIC: &str = "AEGISTOR-BUNDLE-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineBundle {
    pub created_at_unix: i64,
    pub source: String,
    pub lines: Vec<String>,
}

/// Encode a bundle as checksummed text suitable for file share / QR chunks.
pub fn encode_bundle(bundle: &OfflineBundle) -> Result<String, String> {
    let json = serde_json::to_string(bundle).map_err(|e| e.to_string())?;
    let checksum = sha256_hex(json.as_bytes());
    Ok(format!("{BUNDLE_MAGIC}\n{checksum}\n{json}"))
}

pub fn decode_bundle(text: &str) -> Result<OfflineBundle, String> {
    let mut parts = text.trim().splitn(3, '\n');
    if parts.next() != Some(BUNDLE_MAGIC) {
        return Err("not an AegisTor bundle".to_string());
    }
    let checksum = parts.next().ok_or("missing checksum")?;
    let json = parts.next().ok_or("missing payload")?;
    if sha256_hex(json.as_bytes()) != checksum {
        return Err("bundle checksum mismatch (corrupt or tampered)".to_string());
    }
    serde_json::from_str(json).map_err(|e| e.to_string())
}

/// Split encoded bundle text into QR-sized chunks with reassembly headers.
/// Chunks are cut on char boundaries with no overlap or gap, so reassembly
/// is exact even for non-ASCII payloads.
pub fn qr_chunks(text: &str, max_chunk: usize) -> Vec<String> {
    let max = max_chunk.max(64);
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
    let mut parts: Vec<(usize, usize, String)> = Vec::new();
    for c in chunks {
        let rest = c
            .strip_prefix("AEGISTOR-QR ")
            .ok_or("bad QR chunk header")?;
        let (idx, rest) = rest.split_once('/').ok_or("bad QR chunk header")?;
        let (total, payload) = rest.split_once(' ').ok_or("bad QR chunk header")?;
        parts.push((
            idx.parse().map_err(|_| "bad QR index")?,
            total.parse().map_err(|_| "bad QR total")?,
            payload.to_string(),
        ));
    }
    if parts.is_empty() {
        return Err("no QR chunks".to_string());
    }
    let total = parts[0].1;
    if parts.len() != total || parts.iter().any(|p| p.1 != total) {
        return Err("incomplete QR chunk set".to_string());
    }
    parts.sort_by_key(|p| p.0);
    if parts.iter().enumerate().any(|(i, p)| p.0 != i + 1) {
        return Err("missing QR chunk".to_string());
    }
    Ok(parts.into_iter().map(|p| p.2).collect())
}

/// Roll back to last-known-good when a new bundle sharply drops verified
/// connectivity (relative drop > 50% with enough samples).
pub fn should_rollback(old_verified_rate: f64, new_verified_rate: f64, samples: u64) -> bool {
    samples >= 20 && old_verified_rate > 0.1 && new_verified_rate < 0.5 * old_verified_rate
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
    fn unhex(s: &str) -> Result<Vec<u8>, String> {
        let s = s.trim();
        if !s.len().is_multiple_of(2) {
            return Err("odd-length hex".to_string());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
            .collect()
    }
    let pk = unhex(public_key_hex)?;
    let sig = unhex(signature_hex)?;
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

/// A signed snapshot of bridge lines; accepted only if the Ed25519
/// signature over the canonical bundle encoding verifies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSnapshot {
    pub bundle: OfflineBundle,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedSnapshot {
    pub fn verify(&self) -> Result<(), String> {
        let encoded = encode_bundle(&self.bundle)?;
        verify_ed25519_hex(
            &self.public_key_hex,
            encoded.as_bytes(),
            &self.signature_hex,
        )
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
}
