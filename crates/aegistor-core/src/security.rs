//! Security primitives: zeroizing secret wrapper, quick-wipe plan and
//! log redaction. No telemetry: nothing here transmits user IP/ISP/activity.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral secret material wiped on drop; never serialised or logged.
/// Not `Clone`: copies of secrets are how they leak.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Wipe the contents now, without waiting for drop.
    pub fn zeroize_now(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// What the Quick Cache & Telemetry Wipe removes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WipePlan {
    pub bridge_cache: bool,
    pub logs: bool,
    pub ai_weights: bool,
    pub settings: bool,
}

impl Default for WipePlan {
    fn default() -> Self {
        Self {
            bridge_cache: true,
            logs: true,
            ai_weights: true,
            settings: false,
        }
    }
}

impl WipePlan {
    pub fn everything() -> Self {
        Self {
            bridge_cache: true,
            logs: true,
            ai_weights: true,
            settings: true,
        }
    }
    pub fn is_noop(&self) -> bool {
        !self.bridge_cache && !self.logs && !self.ai_weights && !self.settings
    }
}

const SENSITIVE_KEYS: &[&str] = &[
    "cert",
    "fingerprint",
    "url",
    "front",
    "fronts",
    "sni",
    "ampcache",
    "ice",
    "password",
    "token",
    "secret",
];

/// Replace IPv4 literals and >=40-char hex runs (fingerprints) anywhere
/// inside a token, including with surrounding punctuation.
fn redact_embedded(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    let mut out = String::with_capacity(tok.len());
    let mut i = 0;
    while i < chars.len() {
        // Bracketed IPv6: [..] -> <ip>
        if chars.get(i) == Some(&'[') {
            if let Some(close) = chars
                .get(i..)
                .unwrap_or_default()
                .iter()
                .position(|c| *c == ']')
            {
                let inner: String = chars
                    .get(i + 1..i + close)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                if inner.parse::<std::net::Ipv6Addr>().is_ok() {
                    out.push_str("<ip>");
                    i += close + 1;
                    continue;
                }
            }
        }
        // Hex run >= 40 (fingerprint), not part of a longer alnum word
        // boundary check is unnecessary: over-redacting hex is safe.
        if chars.get(i).is_some_and(|c| c.is_ascii_hexdigit()) {
            let mut j = i;
            while chars.get(j).is_some_and(|c| c.is_ascii_hexdigit()) {
                j += 1;
            }
            if j - i >= 40 {
                out.push_str("<fingerprint>");
                i = j;
                continue;
            }
        }
        // IPv4 literal starting here.
        if chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            let mut j = i;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_digit() || *c == '.')
            {
                j += 1;
            }
            let candidate: String = chars.get(i..j).unwrap_or_default().iter().collect();
            let trimmed = candidate.trim_end_matches('.');
            if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
                out.push_str("<ip>");
                out.push_str(candidate.get(trimmed.len()..).unwrap_or_default());
                i = j;
                continue;
            }
        }
        if let Some(c) = chars.get(i) {
            out.push(*c);
        }
        i += 1;
    }
    out
}

/// Redact bridge fingerprints/certs, sensitive parameter values and IPs
/// from a diagnostic log line before export. Conservative by design:
/// `key=value` for sensitive keys (any case), embedded IPv4/IPv6 and
/// fingerprint hex anywhere in a token, punctuation included.
pub fn redact_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for tok in line.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let trailing_len = tok.len() - tok.trim_end_matches([',', ';', ')']).len();
        let (core, trailing) = tok.split_at(tok.len() - trailing_len);
        if let Some((key, _value)) = core.split_once('=') {
            if SENSITIVE_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                out.push_str(&format!("{key}=<redacted>{trailing}"));
                continue;
            }
        }
        if core.parse::<std::net::Ipv6Addr>().is_ok()
            || (core.contains("::")
                && core
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.')))
        {
            out.push_str("<ip>");
        } else {
            out.push_str(&redact_embedded(core));
        }
        out.push_str(trailing);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    #[test]
    fn redaction() {
        let line = "obfs4 1.2.3.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc123";
        let r = redact_log_line(line);
        assert!(!r.contains("1.2.3.4"));
        assert!(!r.contains("0123456789ABCDEF"));
        assert!(!r.contains("abc123"));
        assert!(r.contains("<ip>:443"));
    }
    #[test]
    fn redaction_embedded_and_case_variants() {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        for line in [
            format!("failed ({fp}), retry"),
            format!("fingerprint={fp}"),
            "CERT=abc123".to_string(),
            "url=https://secret.example/path".to_string(),
            "front=secret.example".to_string(),
            "addr=[2606:4700:4700::1111]:443".to_string(),
            "connect 1.2.3.4:443, failed".to_string(),
            "token=hunter2".to_string(),
        ] {
            let r = redact_log_line(&line);
            assert!(!r.contains("0123456789ABCDEF"), "{line} -> {r}");
            assert!(!r.contains("abc123"), "{line} -> {r}");
            assert!(!r.contains("secret.example"), "{line} -> {r}");
            assert!(!r.contains("2606:4700"), "{line} -> {r}");
            assert!(!r.contains("1.2.3.4"), "{line} -> {r}");
            assert!(!r.contains("hunter2"), "{line} -> {r}");
        }
        // Ordinary words survive.
        assert_eq!(redact_log_line("bootstrap ok 100%"), "bootstrap ok 100%");
    }
    #[test]
    fn secret_debug_redacted_and_zeroize_now() {
        let mut s = SecretString::new("hunter2".to_string());
        assert!(!format!("{s:?}").contains("hunter2"));
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(s.len(), 7);
        s.zeroize_now();
        assert!(s.is_empty());
        assert_eq!(s.expose(), "");
    }
    #[test]
    fn wipe_plan() {
        assert!(!WipePlan::default().is_noop());
        assert!(WipePlan::everything().settings);
    }

    #[test]
    fn redaction_bare_ipv6() {
        let r = redact_log_line("peer 2606:4700:4700::1111 down");
        assert!(!r.contains("2606"), "{r}");
        assert!(r.contains("<ip>"));
    }
}
