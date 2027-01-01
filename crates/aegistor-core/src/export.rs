//! Export formats: Orbot, Tor Browser / torrc, plain list. Counts in the
//! UI must equal the number of lines actually delivered.
//!
//! Every exported line is re-parsed and checked against the source bridge
//! before delivery: `BridgeLine` fields are public and deserialisable, so a
//! hand-built or corrupt value (e.g. a host containing a newline) must never
//! reach a torrc/Orbot config as injected lines. Invalid or unsupported
//! bridges are skipped and counted, duplicates are delivered once.

use crate::bridge::{parse_bridge_line, BridgeLine};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportResult {
    pub text: String,
    pub delivered: usize,
    /// Bridges skipped because the target cannot represent them, or because
    /// the bridge value itself failed re-validation.
    pub skipped_unsupported: usize,
    /// Exact duplicates delivered only once.
    pub skipped_duplicate: usize,
}

/// A line is exportable only if it re-parses to the same bridge identity;
/// the delivered text is the re-parsed canonical line, never the raw
/// hand-built spelling (upper-case host, expanded IPv6, lower-case
/// fingerprint all deliver in canonical form).
fn validated_line(b: &BridgeLine) -> Option<String> {
    let reparsed = parse_bridge_line(&b.to_line()).ok()?;
    (reparsed.canonical_key() == b.canonical_key()).then(|| reparsed.to_line())
}

fn export(bridges: &[BridgeLine], limit: Option<usize>, orbot: bool, torrc: bool) -> ExportResult {
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();
    let mut skipped = 0usize;
    let mut duplicates = 0usize;
    for b in bridges {
        if limit.is_some_and(|n| lines.len() >= n) {
            break;
        }
        if orbot && !b.transport.orbot_supported() {
            skipped += 1;
            continue;
        }
        match validated_line(b) {
            Some(line) => {
                if seen.insert(b.canonical_key()) {
                    lines.push(if torrc {
                        format!("Bridge {line}")
                    } else {
                        line
                    });
                } else {
                    duplicates += 1;
                }
            }
            None => skipped += 1,
        }
    }
    ExportResult {
        delivered: lines.len(),
        text: lines.join("\n"),
        skipped_unsupported: skipped,
        skipped_duplicate: duplicates,
    }
}

pub fn export_orbot(bridges: &[BridgeLine], limit: Option<usize>) -> ExportResult {
    export(bridges, limit, true, false)
}

pub fn export_torrc(bridges: &[BridgeLine]) -> ExportResult {
    export(bridges, None, false, true)
}

pub fn export_plain(bridges: &[BridgeLine]) -> ExportResult {
    export(bridges, None, false, false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::bridge::{parse_bridge_line, Transport};
    use std::collections::BTreeMap;
    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    #[test]
    fn orbot_count_equals_delivered() {
        let bridges = vec![
            parse_bridge_line(&format!("1.2.3.4:9001 {FP}")).unwrap(),
            parse_bridge_line(&format!("conjure 1.2.3.4:443 {FP}")).unwrap(),
        ];
        let r = export_orbot(&bridges, None);
        assert_eq!(r.delivered, 1);
        assert_eq!(r.skipped_unsupported, 1);
        assert_eq!(r.text.lines().count(), r.delivered);
    }
    #[test]
    fn corrupt_bridge_value_cannot_inject_torrc_lines() {
        let evil = BridgeLine {
            transport: Transport::Vanilla,
            host: "1.2.3.4:9001\nBridge 5.6.7.8:9001".to_string(),
            port: 9001,
            fingerprint: Some(FP.to_string()),
            params: BTreeMap::new(),
            healed: false,
        };
        for r in [
            export_torrc(std::slice::from_ref(&evil)),
            export_plain(std::slice::from_ref(&evil)),
            export_orbot(std::slice::from_ref(&evil), None),
        ] {
            assert_eq!(r.delivered, 0);
            assert_eq!(r.skipped_unsupported, 1);
            assert!(r.text.is_empty());
        }
        // Port 0 / missing fingerprint are likewise never exported.
        let mut bad = parse_bridge_line(&format!("1.2.3.4:9001 {FP}")).unwrap();
        bad.port = 0;
        assert_eq!(export_plain(&[bad]).delivered, 0);
    }
    #[test]
    fn duplicates_and_limit_counts_reconcile() {
        let b = parse_bridge_line(&format!("1.2.3.4:9001 {FP}")).unwrap();
        let c = parse_bridge_line(&format!("conjure 1.2.3.4:443 {FP}")).unwrap();
        let d = parse_bridge_line(&format!("5.6.7.8:9001 {FP}")).unwrap();
        let r = export_orbot(&[b.clone(), b, c, d], Some(2));
        assert_eq!(r.delivered, 2);
        assert_eq!(r.skipped_duplicate, 1);
        assert_eq!(r.skipped_unsupported, 1);
        assert_eq!(r.text.lines().count(), 2);
        // Limit 0 delivers nothing and examines nothing.
        let r = export_orbot(
            &[parse_bridge_line(&format!("1.2.3.4:9001 {FP}")).unwrap()],
            Some(0),
        );
        assert_eq!((r.delivered, r.skipped_unsupported), (0, 0));
    }
    #[test]
    fn exported_lines_reparse() {
        let cert = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcd";
        let bridges = vec![
            parse_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={cert} iat-mode=1")).unwrap(),
            parse_bridge_line(&format!(
                "snowflake 192.0.2.3:80 {FP} url=https://b.example/ front=a.example"
            ))
            .unwrap(),
        ];
        for r in [export_torrc(&bridges), export_plain(&bridges)] {
            for line in r.text.lines() {
                assert!(parse_bridge_line(line).is_ok(), "{line}");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    use crate::bridge::Transport;
    use std::collections::BTreeMap;
    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    #[test]
    fn export_delivers_canonical_spelling_and_rejects_fp_conflict() {
        // Lower-case fingerprint + upper-case host: valid, delivered canonical.
        let b = BridgeLine {
            transport: Transport::Vanilla,
            host: "Bridge.Example.COM".to_string(),
            port: 9001,
            fingerprint: Some(FP.to_lowercase()),
            params: BTreeMap::new(),
            healed: false,
        };
        let r = export_plain(&[b]);
        assert_eq!(r.delivered, 1);
        assert_eq!(r.text, format!("bridge.example.com:9001 {FP}"));
        // Equivalent IPv6 spellings are duplicates, delivered once.
        let a = parse_bridge_line(&format!("[2606:4700:4700:0:0:0:0:1111]:443 {FP}")).unwrap();
        let c = parse_bridge_line(&format!("[2606:4700:4700::1111]:443 {FP}")).unwrap();
        let r = export_plain(&[a, c]);
        assert_eq!((r.delivered, r.skipped_duplicate), (1, 1));
        // Field/param fingerprint conflict never reaches a config.
        let mut params = BTreeMap::new();
        params.insert("fingerprint".to_string(), "A".repeat(40));
        let bad = BridgeLine {
            transport: Transport::Vanilla,
            host: "1.2.3.4".to_string(),
            port: 9001,
            fingerprint: Some(FP.to_string()),
            params,
            healed: false,
        };
        assert_eq!(export_torrc(&[bad]).delivered, 0);
    }
}
