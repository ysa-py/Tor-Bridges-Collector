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
    "passwd",
    "pwd",
    "token",
    "secret",
    "authorization",
    "auth",
    "cookie",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "access_key",
    "session",
    "bridge",
    "host",
    "endpoint",
    "address",
    "addr",
    "server",
    "username",
    "user",
];

/// Sensitive by exact key or by a sensitive component (`access_token`,
/// `client-secret`, `x-api-key`, ...). Leading punctuation/query markers
/// are stripped by the caller before this check.
fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SENSITIVE_KEYS.contains(&k.as_str())
        || [
            "password",
            "secret",
            "token",
            "authorization",
            "cookie",
            "credential",
        ]
        .iter()
        .any(|part| k.contains(part))
        || k.ends_with("_key")
        || k.ends_with("-key")
}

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
            // Also redact leading-zero dotted quads (`001.002.003.004`),
            // which strict parsers reject but logs still leak as IPs.
            let dotted_quad = {
                let parts: Vec<&str> = trimmed.split('.').collect();
                parts.len() == 4
                    && parts.iter().all(|p| {
                        !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit())
                    })
            };
            if trimmed.parse::<std::net::Ipv4Addr>().is_ok() || dotted_quad {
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

/// Redact `key=value` / `key:value` pairs inside one token, including
/// query/fragment parameters (`?token=...&x=1`) and leading punctuation
/// (`(cert=...)`, `"password=..."`). Returns `None` if no sensitive pair.
fn redact_pairs(core: &str) -> Option<String> {
    // Split keeping separators so the shape of the line survives.
    let mut out = String::with_capacity(core.len());
    let mut changed = false;
    let mut rest = core;
    loop {
        let sep_at = rest.find(['&', ';', '?', '#']);
        let (segment, tail) = match sep_at {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let lead_len = segment.len()
            - segment
                .trim_start_matches(['(', '[', '{', '"', '\'', '<'])
                .len();
        let (lead, body) = segment.split_at(lead_len);
        let pair = body.split_once('=').map(|(k, v)| (k, '=', v)).or_else(|| {
            body.split_once(':').and_then(|(k, v)| {
                // Colon form only for plain keys (`token:abc`), never
                // for URLs/times/IPs where the key part is not a word.
                (k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    && !v.starts_with("//"))
                .then_some((k, ':', v))
            })
        });
        match pair {
            Some((key, delim, _value)) if is_sensitive_key(key) => {
                out.push_str(lead);
                out.push_str(key);
                out.push(delim);
                out.push_str("<redacted>");
                changed = true;
            }
            _ => out.push_str(segment),
        }
        if tail.is_empty() {
            break;
        }
        let (sep, next) = tail.split_at(1);
        out.push_str(sep);
        rest = next;
    }
    changed.then_some(out)
}

/// Redact bridge fingerprints/certs, sensitive parameter values and IPs
/// from a diagnostic log line before export. Conservative by design:
/// `key=value`/`key:value` for sensitive keys (any case, punctuation or
/// query-string embedded), `Authorization: Bearer/Basic <cred>`, URL
/// userinfo, embedded IPv4/IPv6 and fingerprint hex anywhere in a token.
pub fn redact_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    // Next token is a credential (`Bearer <tok>`, `Authorization: <tok>`).
    let mut redact_next = false;
    // After `Authorization:` the next token may be the scheme word
    // (`Bearer`) rather than the credential itself.
    let mut scheme_may_follow = false;
    for tok in line.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let trailing_len = tok.len() - tok.trim_end_matches([',', ';', ')', ']', '}', '"']).len();
        let (core, trailing) = tok.split_at(tok.len() - trailing_len);
        let bare = core.trim_matches(['(', '[', '"', '\'', ':', ',']);
        if bare.eq_ignore_ascii_case("bearer") || bare.eq_ignore_ascii_case("basic") {
            out.push_str(core);
            out.push_str(trailing);
            redact_next = true;
            scheme_may_follow = false;
            continue;
        }
        if redact_next && !scheme_may_follow {
            out.push_str("<redacted>");
            out.push_str(trailing);
            redact_next = false;
            continue;
        }
        if core.eq_ignore_ascii_case("authorization:") {
            out.push_str(core);
            out.push_str(trailing);
            redact_next = true;
            scheme_may_follow = true;
            continue;
        }
        if redact_next {
            // `Authorization: <cred>` with no scheme word.
            out.push_str("<redacted>");
            out.push_str(trailing);
            redact_next = false;
            scheme_may_follow = false;
            continue;
        }
        // URL userinfo: scheme://user:pass@host -> scheme://<redacted>@host
        if let Some((scheme, rest)) = core.split_once("://") {
            if let Some((userinfo, hostpart)) = rest.split_once('@') {
                if !userinfo.is_empty() && !hostpart.is_empty() {
                    out.push_str(scheme);
                    out.push_str("://<redacted>@");
                    out.push_str(&redact_embedded(hostpart));
                    out.push_str(trailing);
                    continue;
                }
            }
        }
        if let Some(redacted) = redact_pairs(core) {
            out.push_str(&redact_embedded(&redacted));
            out.push_str(trailing);
            continue;
        }
        // Bare IPv6, optionally with zone id (`fe80::1%eth0`).
        let v6_part = core.split('%').next().unwrap_or_default();
        if v6_part.parse::<std::net::Ipv6Addr>().is_ok()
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    #[test]
    fn redaction_punctuation_query_bearer_userinfo() {
        for line in [
            "(cert=abc123) failed",
            "\"password=hunter2\"",
            "GET https://b.example/?token=abc123&x=1",
            "access_token=abc123 client-secret=abc123 x-api-key=abc123",
            "token:abc123",
            "Authorization: Bearer abc123",
            "Authorization: abc123",
            "proxy https://user:hunter2@b.example/path",
            "peer fe80::1%eth0 down",
            "addr 001.002.003.004 down",
        ] {
            let r = redact_log_line(line);
            assert!(!r.contains("abc123"), "{line} -> {r}");
            assert!(!r.contains("hunter2"), "{line} -> {r}");
            assert!(!r.contains("fe80"), "{line} -> {r}");
            assert!(!r.contains("001.002"), "{line} -> {r}");
        }
        assert_eq!(redact_log_line("bootstrap ok 100%"), "bootstrap ok 100%");
        assert!(redact_log_line("Authorization: Bearer abc123").contains("Bearer <redacted>"));
    }
}
