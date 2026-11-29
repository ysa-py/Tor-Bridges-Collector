//! Strict bridge-line validation ("Validation Engine") and canonical identity.
//!
//! Every candidate is validated *before* it can consume a real Tor probe:
//!
//! * format: allow-listed transport, bounded length, no control / non-ASCII
//!   bytes (torrc directive injection), key=value parameter grammar with no
//!   duplicate keys;
//! * address: a literal IP (IPv6 must be bracketed), port `1..=65535`, and for
//!   *directly dialled* transports (`vanilla`, `obfs4`) a **public** address.
//!   Snowflake / WebTunnel / meek lines legitimately carry placeholder or CDN
//!   addresses (`192.0.2.3:80`, `2001:db8::...`), so the reserved-range rule is
//!   deliberately NOT applied to them;
//! * keys: 40-hex fingerprints, obfs4 `cert=` (70 base64 chars, 52 bytes) and
//!   `iat-mode` in `0..=2`, `https://` `url=` for WebTunnel / meek_lite;
//! * identity: a canonical key that collapses spellings of the same bridge
//!   (case, `Bridge ` prefix, parameter order, CDN edge addresses sharing the
//!   same fingerprint + URL) so one bridge is never probed or published twice.
//!
//! Nothing here guesses: an unknown transport is rejected, not defaulted.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Serialize;

/// Maximum accepted bridge-line length.
pub const MAX_LINE_LEN: usize = 1024;
/// obfs4 `cert=` is 52 bytes of unpadded base64 = 70 characters.
pub const OBFS4_CERT_LEN: usize = 70;

/// Why a bridge line was rejected (stable, machine-readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    Empty,
    TooLong,
    ControlOrNonAscii,
    UnknownTransport,
    MissingEndpoint,
    BadEndpoint,
    BadHost,
    ReservedAddress,
    BadPort,
    BadFingerprint,
    MalformedParam,
    DuplicateParam,
    Obfs4MissingCert,
    Obfs4BadCert,
    Obfs4BadIatMode,
    UrlMissing,
    UrlBad,
}

impl RejectReason {
    /// Stable snake_case identifier used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLong => "too_long",
            Self::ControlOrNonAscii => "control_or_non_ascii",
            Self::UnknownTransport => "unknown_transport",
            Self::MissingEndpoint => "missing_endpoint",
            Self::BadEndpoint => "bad_endpoint",
            Self::BadHost => "bad_host",
            Self::ReservedAddress => "reserved_address",
            Self::BadPort => "bad_port",
            Self::BadFingerprint => "bad_fingerprint",
            Self::MalformedParam => "malformed_param",
            Self::DuplicateParam => "duplicate_param",
            Self::Obfs4MissingCert => "obfs4_missing_cert",
            Self::Obfs4BadCert => "obfs4_bad_cert",
            Self::Obfs4BadIatMode => "obfs4_bad_iat_mode",
            Self::UrlMissing => "url_missing",
            Self::UrlBad => "url_bad",
        }
    }
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A fully validated bridge line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBridge {
    pub transport: String,
    /// Host without IPv6 brackets.
    pub host: String,
    pub port: u16,
    pub ip: IpAddr,
    /// Upper-case 40-hex fingerprint when present.
    pub fingerprint: Option<String>,
    pub params: BTreeMap<String, String>,
}

impl ParsedBridge {
    /// True for transports that dial the listed address directly.
    pub fn dials_listed_address(&self) -> bool {
        matches!(self.transport.as_str(), "vanilla" | "obfs4")
    }

    /// Canonical identity (see module docs). Equal keys == same bridge.
    pub fn canonical_key(&self) -> String {
        let fp = self.fingerprint.clone().unwrap_or_default();
        if self.dials_listed_address() {
            let cert = self.params.get("cert").cloned().unwrap_or_default();
            return format!(
                "{}|{}|{}|{}|{}",
                self.transport,
                self.host.to_ascii_lowercase(),
                self.port,
                fp,
                cert
            );
        }
        // CDN / broker fronted transports: the listed address is incidental, the
        // identity is fingerprint (or address) + URL.
        let url = self
            .params
            .get("url")
            .map(|u| normalize_url(u))
            .unwrap_or_default();
        if fp.is_empty() {
            format!(
                "{}|{}:{}|{}",
                self.transport,
                self.host.to_ascii_lowercase(),
                self.port,
                url
            )
        } else {
            format!("{}|{}|{}", self.transport, fp, url)
        }
    }
}

fn normalize_url(u: &str) -> String {
    let u = u.trim();
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let path = path.trim_end_matches('/');
    format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase(),
        path
    )
}

/// True when `ip` is not a routable public unicast address.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] & 0xff00) == 0xff00
        }
    }
}

fn is_fingerprint(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_transport(tok: &str) -> Option<&'static str> {
    match tok.to_ascii_lowercase().as_str() {
        "obfs4" => Some("obfs4"),
        "webtunnel" => Some("webtunnel"),
        "snowflake" => Some("snowflake"),
        "meek_lite" | "meek-azure" | "meek" => Some("meek_lite"),
        _ => None,
    }
}

fn looks_like_endpoint(tok: &str) -> bool {
    tok.starts_with('[') || tok.contains(':') || tok.contains('.')
}

fn parse_endpoint(ep: &str) -> Result<(String, u16, IpAddr), RejectReason> {
    let (h, p) = ep.rsplit_once(':').ok_or(RejectReason::BadEndpoint)?;
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RejectReason::BadPort);
    }
    let port: u16 = p.parse().map_err(|_| RejectReason::BadPort)?;
    if port == 0 {
        return Err(RejectReason::BadPort);
    }
    let bracketed = h.starts_with('[');
    let host = if bracketed {
        h.strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .ok_or(RejectReason::BadEndpoint)?
    } else {
        h
    };
    let ip: IpAddr = host.parse().map_err(|_| RejectReason::BadHost)?;
    if ip.is_ipv6() && !bracketed {
        // `2001:db8::1:443` is ambiguous; Tor requires `[addr]:port`.
        return Err(RejectReason::BadEndpoint);
    }
    Ok((host.to_string(), port, ip))
}

fn validate_https_url(u: &str) -> Result<(), RejectReason> {
    let rest = u.strip_prefix("https://").ok_or(RejectReason::UrlBad)?;
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(RejectReason::UrlBad);
    }
    Ok(())
}

/// Official Snowflake bridge fingerprints as published by the Tor Project.
pub const SNOWFLAKE_OFFICIAL_FP_1: &str = "2B280B23E1107BB62ABFC40DDCC8824814F80A72";
pub const SNOWFLAKE_OFFICIAL_FP_2: &str = "8838024498816A039FCBBAB14E6F40A0843051FA";
/// The same fingerprints with exactly one hex digit dropped (39 digits). They
/// are present in scraped data and can never work: Tor rejects the line.
/// Each damaged value maps to exactly one official value, so repairing it is a
/// table lookup, not a guess.
pub const SNOWFLAKE_DAMAGED_FP_1: &str = "B280B23E1107BB62ABFC40DDCC8824814F80A72";
pub const SNOWFLAKE_DAMAGED_FP_2: &str = "8838024498816A039FCBBA14E6F40A0843051FA";

const KNOWN_DAMAGED_SNOWFLAKE_FPS: [(&str, &str); 2] = [
    (SNOWFLAKE_DAMAGED_FP_1, SNOWFLAKE_OFFICIAL_FP_1),
    (SNOWFLAKE_DAMAGED_FP_2, SNOWFLAKE_OFFICIAL_FP_2),
];

/// Repairs the *known* damaged official Snowflake fingerprint, only on
/// `snowflake` lines. Returns the (possibly repaired) line and whether it
/// changed. Any other malformed fingerprint is left untouched so validation
/// rejects it.
pub fn heal_known_damaged_fingerprint(raw: &str) -> (String, bool) {
    let t = raw.trim();
    let body = t.strip_prefix("Bridge ").unwrap_or(t).trim_start();
    let is_snowflake = body
        .split_whitespace()
        .next()
        .is_some_and(|f| f.eq_ignore_ascii_case("snowflake"));
    if !is_snowflake {
        return (t.to_string(), false);
    }
    let mut changed = false;
    let healed: Vec<String> = t
        .split_whitespace()
        .map(|tok| {
            let (prefix, value) = match tok.split_once('=') {
                Some(("fingerprint", v)) => ("fingerprint=", v),
                _ => ("", tok),
            };
            match KNOWN_DAMAGED_SNOWFLAKE_FPS
                .iter()
                .find(|(damaged, _)| value.eq_ignore_ascii_case(damaged))
            {
                Some((_, official)) => {
                    changed = true;
                    format!("{prefix}{official}")
                }
                None => tok.to_string(),
            }
        })
        .collect();
    if changed {
        (healed.join(" "), true)
    } else {
        (t.to_string(), false)
    }
}

/// Validates a stored bridge line (with or without the `Bridge ` prefix).
pub fn validate_bridge_line(raw: &str) -> Result<ParsedBridge, RejectReason> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(RejectReason::Empty);
    }
    if t.len() > MAX_LINE_LEN {
        return Err(RejectReason::TooLong);
    }
    if t.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(RejectReason::ControlOrNonAscii);
    }
    let body = t.strip_prefix("Bridge ").unwrap_or(t).trim();
    let mut tokens = body.split_whitespace();
    let first = tokens.next().ok_or(RejectReason::Empty)?;
    let (transport, endpoint) = if looks_like_endpoint(first) {
        ("vanilla", first)
    } else {
        let tr = normalize_transport(first).ok_or(RejectReason::UnknownTransport)?;
        (tr, tokens.next().ok_or(RejectReason::MissingEndpoint)?)
    };
    let (host, port, ip) = parse_endpoint(endpoint)?;
    if matches!(transport, "vanilla" | "obfs4") && is_non_public_ip(ip) {
        return Err(RejectReason::ReservedAddress);
    }

    let mut fingerprint: Option<String> = None;
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for (i, tok) in tokens.enumerate() {
        match tok.split_once('=') {
            None => {
                if i == 0 && fingerprint.is_none() {
                    if !is_fingerprint(tok) {
                        return Err(RejectReason::BadFingerprint);
                    }
                    fingerprint = Some(tok.to_ascii_uppercase());
                } else {
                    return Err(RejectReason::MalformedParam);
                }
            }
            Some((k, v)) => {
                if k.is_empty() || v.is_empty() {
                    return Err(RejectReason::MalformedParam);
                }
                if params.insert(k.to_string(), v.to_string()).is_some() {
                    return Err(RejectReason::DuplicateParam);
                }
            }
        }
    }
    if let Some(v) = params.get("fingerprint") {
        if !is_fingerprint(v) {
            return Err(RejectReason::BadFingerprint);
        }
        let up = v.to_ascii_uppercase();
        match &fingerprint {
            Some(existing) if *existing != up => return Err(RejectReason::BadFingerprint),
            Some(_) => {}
            None => fingerprint = Some(up),
        }
    }

    match transport {
        "obfs4" => {
            let cert = params.get("cert").ok_or(RejectReason::Obfs4MissingCert)?;
            if cert.len() != OBFS4_CERT_LEN
                || !cert
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            {
                return Err(RejectReason::Obfs4BadCert);
            }
            if let Some(iat) = params.get("iat-mode") {
                if !matches!(iat.as_str(), "0" | "1" | "2") {
                    return Err(RejectReason::Obfs4BadIatMode);
                }
            }
        }
        "webtunnel" | "meek_lite" => {
            let url = params.get("url").ok_or(RejectReason::UrlMissing)?;
            validate_https_url(url)?;
        }
        "snowflake" => {
            if let Some(url) = params.get("url") {
                validate_https_url(url)?;
            }
        }
        _ => {}
    }

    Ok(ParsedBridge {
        transport: transport.to_string(),
        host,
        port,
        ip,
        fingerprint,
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "A4B2F2A51F73D408530FA6C8AF63A7FAFFDAA0FC";
    const CERT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn cert_fixture_has_expected_length() {
        assert_eq!(CERT.len(), OBFS4_CERT_LEN);
    }

    #[test]
    fn vanilla_ok_with_and_without_prefix() {
        let a = validate_bridge_line(&format!("102.130.113.30:9001 {FP}")).unwrap();
        let b = validate_bridge_line(&format!("Bridge 102.130.113.30:9001 {}", FP.to_lowercase()))
            .unwrap();
        assert_eq!(a.transport, "vanilla");
        assert_eq!(a.canonical_key(), b.canonical_key());
    }

    #[test]
    fn rejects_private_and_documentation_for_direct_transports() {
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "127.0.0.1",
            "100.64.0.1",
            "203.0.113.9",
        ] {
            assert_eq!(
                validate_bridge_line(&format!("{ip}:443 {FP}")),
                Err(RejectReason::ReservedAddress),
                "{ip}"
            );
        }
        assert_eq!(
            validate_bridge_line(&format!("obfs4 192.0.2.5:443 {FP} cert={CERT} iat-mode=0")),
            Err(RejectReason::ReservedAddress)
        );
    }

    #[test]
    fn placeholder_addresses_are_legal_for_fronted_transports() {
        let sf = format!("snowflake 192.0.2.3:80 {FP} url=https://broker.example.net/ front=a.b");
        assert!(validate_bridge_line(&sf).is_ok());
        let wt = format!("webtunnel [2001:db8:1::2]:443 {FP} url=https://h.example/p ver=0.0.1");
        assert!(validate_bridge_line(&wt).is_ok());
    }

    #[test]
    fn port_and_endpoint_errors() {
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:0 {FP}")),
            Err(RejectReason::BadPort)
        );
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:65536 {FP}")),
            Err(RejectReason::BadPort)
        );
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:+443 {FP}")),
            Err(RejectReason::BadPort)
        );
        assert_eq!(
            validate_bridge_line(&format!("2001:db8::1:443 {FP}")),
            Err(RejectReason::BadEndpoint)
        );
        assert_eq!(
            validate_bridge_line(&format!("example.com:443 {FP}")),
            Err(RejectReason::BadHost)
        );
    }

    #[test]
    fn fingerprint_rules() {
        assert_eq!(
            validate_bridge_line("1.2.3.4:443 ABCDEF"),
            Err(RejectReason::BadFingerprint)
        );
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:443 {}Z", &FP[..39])),
            Err(RejectReason::BadFingerprint)
        );
        assert!(validate_bridge_line("1.2.3.4:443").is_ok());
    }

    #[test]
    fn obfs4_cert_and_iat_validation() {
        let ok = format!("obfs4 1.2.3.4:443 {FP} cert={CERT} iat-mode=2");
        assert!(validate_bridge_line(&ok).is_ok());
        assert_eq!(
            validate_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} iat-mode=0")),
            Err(RejectReason::Obfs4MissingCert)
        );
        assert_eq!(
            validate_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert=short")),
            Err(RejectReason::Obfs4BadCert)
        );
        let bad_chars = format!("{}!", &CERT[..69]);
        assert_eq!(
            validate_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={bad_chars}")),
            Err(RejectReason::Obfs4BadCert)
        );
        assert_eq!(
            validate_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={CERT} iat-mode=7")),
            Err(RejectReason::Obfs4BadIatMode)
        );
    }

    #[test]
    fn webtunnel_and_meek_require_https_url() {
        assert_eq!(
            validate_bridge_line(&format!("webtunnel 1.2.3.4:443 {FP} ver=0.0.1")),
            Err(RejectReason::UrlMissing)
        );
        assert_eq!(
            validate_bridge_line(&format!(
                "webtunnel 1.2.3.4:443 {FP} url=http://x.example/a"
            )),
            Err(RejectReason::UrlBad)
        );
        assert_eq!(
            validate_bridge_line(&format!("meek_lite 1.2.3.4:443 {FP} url=https://")),
            Err(RejectReason::UrlBad)
        );
    }

    #[test]
    fn injection_and_grammar_defences() {
        assert_eq!(validate_bridge_line("   "), Err(RejectReason::Empty));
        assert_eq!(
            validate_bridge_line("1.2.3.4:443\nSocksPort 0"),
            Err(RejectReason::ControlOrNonAscii)
        );
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:443 {FP} \u{e9}=1")),
            Err(RejectReason::ControlOrNonAscii)
        );
        assert_eq!(
            validate_bridge_line(&"a".repeat(MAX_LINE_LEN + 1)),
            Err(RejectReason::TooLong)
        );
        assert_eq!(
            validate_bridge_line(&format!("1.2.3.4:443 {FP} stray")),
            Err(RejectReason::MalformedParam)
        );
        assert_eq!(
            validate_bridge_line(&format!(
                "webtunnel 1.2.3.4:443 {FP} url=https://a.b/ url=https://c.d/"
            )),
            Err(RejectReason::DuplicateParam)
        );
        assert_eq!(
            validate_bridge_line(&format!("quic 1.2.3.4:443 {FP}")),
            Err(RejectReason::UnknownTransport)
        );
        assert_eq!(
            validate_bridge_line("obfs4"),
            Err(RejectReason::MissingEndpoint)
        );
    }

    #[test]
    fn cdn_edges_with_same_fingerprint_and_url_share_identity() {
        let a = validate_bridge_line(&format!(
            "webtunnel 172.66.156.239:443 {FP} url=https://Mstdn.Party/abc/ ver=0.0.2"
        ))
        .unwrap();
        let b = validate_bridge_line(&format!(
            "webtunnel 104.20.26.62:443 {FP} ver=0.0.2 url=https://mstdn.party/abc"
        ))
        .unwrap();
        assert_eq!(a.canonical_key(), b.canonical_key());
        let other_path = validate_bridge_line(&format!(
            "webtunnel 104.20.26.62:443 {FP} url=https://mstdn.party/other ver=0.0.2"
        ))
        .unwrap();
        assert_ne!(a.canonical_key(), other_path.canonical_key());
    }

    #[test]
    fn direct_transports_keep_distinct_ports_and_addresses() {
        let a = validate_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={CERT}")).unwrap();
        let b = validate_bridge_line(&format!("obfs4 1.2.3.4:444 {FP} cert={CERT}")).unwrap();
        let c = validate_bridge_line(&format!("obfs4 [2a01:4f8::1]:443 {FP} cert={CERT}")).unwrap();
        assert_ne!(a.canonical_key(), b.canonical_key());
        assert_ne!(a.canonical_key(), c.canonical_key());
    }

    #[test]
    fn non_public_ip_table() {
        for ip in [
            "0.1.1.1",
            "169.254.1.1",
            "172.16.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_non_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.63.0.1",
            "2606:4700::1111",
        ] {
            assert!(!is_non_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn heals_only_the_known_damaged_snowflake_fingerprint() {
        let damaged = format!(
            "snowflake 192.0.2.4:80 {SNOWFLAKE_DAMAGED_FP_2} fingerprint={SNOWFLAKE_DAMAGED_FP_2} url=https://b.example/"
        );
        assert_eq!(
            validate_bridge_line(&damaged),
            Err(RejectReason::BadFingerprint)
        );
        let (fixed, changed) = heal_known_damaged_fingerprint(&damaged);
        assert!(changed);
        let p = validate_bridge_line(&fixed).unwrap();
        assert_eq!(p.fingerprint.as_deref(), Some(SNOWFLAKE_OFFICIAL_FP_2));
        let first =
            format!("snowflake 192.0.2.4:80 {SNOWFLAKE_DAMAGED_FP_1} url=https://b.example/");
        let (fixed1, changed1) = heal_known_damaged_fingerprint(&first);
        assert!(changed1);
        assert_eq!(
            validate_bridge_line(&fixed1)
                .unwrap()
                .fingerprint
                .as_deref(),
            Some(SNOWFLAKE_OFFICIAL_FP_1)
        );
        // Other 39-hex values are never "guessed" back to health.
        let other = format!(
            "snowflake 192.0.2.4:80 {} url=https://b.example/",
            &FP[..39]
        );
        let (same, changed) = heal_known_damaged_fingerprint(&other);
        assert!(!changed);
        assert_eq!(
            validate_bridge_line(&same),
            Err(RejectReason::BadFingerprint)
        );
        // Non-snowflake lines are untouched even with the damaged value.
        let obfs = format!("obfs4 1.2.3.4:443 {SNOWFLAKE_DAMAGED_FP_2} cert={CERT}");
        assert!(!heal_known_damaged_fingerprint(&obfs).1);
    }
}
