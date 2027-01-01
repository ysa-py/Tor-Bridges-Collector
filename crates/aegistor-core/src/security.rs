//! Security primitives: zeroizing secret wrapper, quick-wipe plan and
//! log redaction. No telemetry: nothing here transmits user IP/ISP/activity.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral secret material wiped on drop; never serialised or logged.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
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

/// Redact bridge fingerprints/certs and IPs from a diagnostic log line
/// before export. Conservative: replaces 40-hex, cert= values and IPv4.
pub fn redact_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for tok in line.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if tok.len() == 40 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push_str("<fingerprint>");
        } else if let Some(v) = tok.strip_prefix("cert=") {
            let _ = v;
            out.push_str("cert=<redacted>");
        } else if tok.parse::<std::net::IpAddr>().is_ok() {
            out.push_str("<ip>");
        } else if let Some((ip, port)) = tok.rsplit_once(':') {
            if ip.parse::<std::net::IpAddr>().is_ok() && port.chars().all(|c| c.is_ascii_digit()) {
                out.push_str(&format!("<ip>:{port}"));
            } else {
                out.push_str(tok);
            }
        } else {
            out.push_str(tok);
        }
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
    fn secret_debug_redacted() {
        let s = SecretString::new("hunter2".to_string());
        assert!(!format!("{s:?}").contains("hunter2"));
        assert_eq!(s.expose(), "hunter2");
    }
}
