//! Strict Tor bridge line parsing with conservative healing.
//!
//! Healing never invents cryptographic material: it only strips wrappers
//! (`Bridge ` prefix, quotes, trailing commas/semicolons), normalises the
//! transport alias `meek` -> `meek_lite`, upper-cases fingerprints and
//! collapses whitespace. Anything structurally invalid is rejected with a
//! typed error instead of being silently dropped or mislabelled — the
//! filename a line came from is never trusted as its transport.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Obfs4,
    WebTunnel,
    Snowflake,
    Conjure,
    MeekLite,
    Vanilla,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Obfs4 => "obfs4",
            Self::WebTunnel => "webtunnel",
            Self::Snowflake => "snowflake",
            Self::Conjure => "conjure",
            Self::MeekLite => "meek_lite",
            Self::Vanilla => "vanilla",
        }
    }
    /// Orbot cannot use conjure; exporting it produces an invalid config.
    pub fn orbot_supported(self) -> bool {
        !matches!(self, Self::Conjure)
    }
    /// Transports whose listed address is a documentation placeholder
    /// (192.0.2.x / 2001:db8::/32) and must not be dialled directly.
    pub fn uses_placeholder_address(self) -> bool {
        matches!(self, Self::Snowflake | Self::MeekLite | Self::WebTunnel)
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeLine {
    pub transport: Transport,
    pub host: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub params: BTreeMap<String, String>,
    /// True when healing changed the input spelling.
    pub healed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseError {
    Empty,
    TooLong,
    ControlOrNonAscii,
    UnknownTransport(String),
    MissingEndpoint,
    BadEndpoint(String),
    BadPort(String),
    ReservedAddress(String),
    BadFingerprint(String),
    MissingFingerprint,
    MalformedParam(String),
    DuplicateParam(String),
    MissingParam(&'static str),
    BadParam(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ParseError {}

const MAX_LINE_LEN: usize = 4096;

fn is_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 2)
                || (v4.octets()[0] == 198 && v4.octets()[1] == 51 && v4.octets()[2] == 100)
                || (v4.octets()[0] == 203 && v4.octets()[1] == 0 && v4.octets()[2] == 113)
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
        }
    }
}

fn valid_fingerprint(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_like_endpoint(tok: &str) -> bool {
    tok.starts_with('[')
        || tok
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Parse (and conservatively heal) one bridge line.
pub fn parse_bridge_line(raw: &str) -> Result<BridgeLine, ParseError> {
    let original = raw;
    let mut healed = false;
    let mut t = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if t != original.trim() {
        healed = true;
    }
    while let Some(stripped) = t.strip_suffix(|c| c == ',' || c == ';') {
        t = stripped.trim_end();
        healed = true;
    }
    if t.is_empty() {
        return Err(ParseError::Empty);
    }
    if t.len() > MAX_LINE_LEN {
        return Err(ParseError::TooLong);
    }
    if t.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(ParseError::ControlOrNonAscii);
    }
    if let Some(rest) = t
        .strip_prefix("Bridge ")
        .or_else(|| t.strip_prefix("bridge "))
    {
        t = rest.trim();
        healed = true;
    }
    let tokens: Vec<&str> = t.split_whitespace().collect();
    let first = tokens.first().copied().ok_or(ParseError::Empty)?;
    let (transport, ep_idx) = if looks_like_endpoint(first) {
        (Transport::Vanilla, 0usize)
    } else {
        let name = first.to_ascii_lowercase();
        let tr = match name.as_str() {
            "obfs4" => Transport::Obfs4,
            "webtunnel" => Transport::WebTunnel,
            "snowflake" => Transport::Snowflake,
            "conjure" => Transport::Conjure,
            "meek_lite" | "meek" | "meek-azure" => {
                if name != "meek_lite" {
                    healed = true;
                }
                Transport::MeekLite
            }
            "vanilla" => Transport::Vanilla,
            other => return Err(ParseError::UnknownTransport(other.to_string())),
        };
        (tr, 1usize)
    };
    let ep = tokens
        .get(ep_idx)
        .copied()
        .ok_or(ParseError::MissingEndpoint)?;
    let (host, port_s) = if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| ParseError::BadEndpoint(ep.to_string()))?;
        (h.to_string(), p)
    } else {
        let (h, p) = ep
            .rsplit_once(':')
            .ok_or_else(|| ParseError::BadEndpoint(ep.to_string()))?;
        (h.to_string(), p)
    };
    if host.is_empty() {
        return Err(ParseError::BadEndpoint(ep.to_string()));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| ParseError::BadPort(port_s.to_string()))?;
    if port == 0 {
        return Err(ParseError::BadPort(port_s.to_string()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_reserved(ip) && !transport.uses_placeholder_address() {
            return Err(ParseError::ReservedAddress(host));
        }
    } else if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(ParseError::BadEndpoint(ep.to_string()));
    }

    let mut fingerprint: Option<String> = None;
    let mut params = BTreeMap::new();
    for tok in &tokens[ep_idx + 1..] {
        if let Some((k, v)) = tok.split_once('=') {
            if k.is_empty() || v.is_empty() {
                return Err(ParseError::MalformedParam((*tok).to_string()));
            }
            if params
                .insert(k.to_ascii_lowercase(), v.to_string())
                .is_some()
            {
                return Err(ParseError::DuplicateParam(k.to_string()));
            }
        } else if fingerprint.is_none() {
            if !valid_fingerprint(tok) {
                return Err(ParseError::BadFingerprint((*tok).to_string()));
            }
            let up = tok.to_ascii_uppercase();
            if up != *tok {
                healed = true;
            }
            fingerprint = Some(up);
        } else {
            return Err(ParseError::MalformedParam((*tok).to_string()));
        }
    }
    if let Some(fp) = params.get("fingerprint") {
        if !valid_fingerprint(fp) {
            return Err(ParseError::BadFingerprint(fp.clone()));
        }
        match &fingerprint {
            None => fingerprint = Some(fp.to_ascii_uppercase()),
            Some(existing) if !existing.eq_ignore_ascii_case(fp) => {
                return Err(ParseError::BadFingerprint(fp.clone()));
            }
            _ => {}
        }
    }
    // Per-transport required material. Never invent it.
    match transport {
        Transport::Obfs4 => {
            let cert = params.get("cert").ok_or(ParseError::MissingParam("cert"))?;
            if cert.len() < 40
                || !cert
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
            {
                return Err(ParseError::BadParam("cert"));
            }
            if let Some(iat) = params.get("iat-mode") {
                if !matches!(iat.as_str(), "0" | "1" | "2") {
                    return Err(ParseError::BadParam("iat-mode"));
                }
            }
            if fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
        Transport::WebTunnel | Transport::Snowflake | Transport::MeekLite => {
            let url = params.get("url").ok_or(ParseError::MissingParam("url"))?;
            if !url.starts_with("https://") {
                return Err(ParseError::BadParam("url"));
            }
            if transport != Transport::MeekLite && fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
        Transport::Conjure => {
            if fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
        Transport::Vanilla => {
            if fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
    }
    Ok(BridgeLine {
        transport,
        host,
        port,
        fingerprint,
        params,
        healed,
    })
}

impl BridgeLine {
    /// Canonical native line (no `Bridge ` prefix), params sorted.
    pub fn to_line(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut out = match self.transport {
            Transport::Vanilla => format!("{host}:{}", self.port),
            tr => format!("{} {host}:{}", tr.as_str(), self.port),
        };
        if let Some(fp) = &self.fingerprint {
            out.push(' ');
            out.push_str(fp);
        }
        for (k, v) in &self.params {
            if k == "fingerprint" {
                continue;
            }
            out.push_str(&format!(" {k}={v}"));
        }
        out
    }
    pub fn canonical_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.transport.as_str(),
            self.host.to_ascii_lowercase(),
            self.port,
            self.fingerprint.clone().unwrap_or_default()
        )
    }
    /// Orbot line, or `None` when Orbot cannot represent this transport.
    pub fn orbot_line(&self) -> Option<String> {
        self.transport.orbot_supported().then(|| self.to_line())
    }
    pub fn torrc_line(&self) -> String {
        format!("Bridge {}", self.to_line())
    }
}

/// Parse a whole list; returns (accepted, rejected-with-reason) and dedupes
/// by canonical key. Counts always reconcile: accepted + rejected + dupes
/// equals the number of non-empty input lines.
pub fn parse_bridge_list(text: &str) -> (Vec<BridgeLine>, Vec<(String, ParseError)>, usize) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut dupes = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_bridge_line(line) {
            Ok(b) => {
                if seen.insert(b.canonical_key()) {
                    accepted.push(b);
                } else {
                    dupes += 1;
                }
            }
            Err(e) => rejected.push((line.to_string(), e)),
        }
    }
    (accepted, rejected, dupes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const CERT: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcd";

    #[test]
    fn parses_all_transports() {
        assert_eq!(
            parse_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={CERT} iat-mode=1"))
                .map(|b| b.transport),
            Ok(Transport::Obfs4)
        );
        assert_eq!(
            parse_bridge_line(&format!(
                "webtunnel [2001:db8::1]:443 {FP} url=https://h.example/p ver=0.0.3"
            ))
            .map(|b| b.transport),
            Ok(Transport::WebTunnel)
        );
        assert_eq!(
            parse_bridge_line(&format!(
                "snowflake 192.0.2.3:80 {FP} fingerprint={FP} url=https://broker.example/ front=a.example ice=stun:s.example:3478"
            ))
            .map(|b| b.transport),
            Ok(Transport::Snowflake)
        );
        assert_eq!(
            parse_bridge_line("meek_lite 192.0.2.20:80 url=https://cdn.example/ front=a.example")
                .map(|b| b.transport),
            Ok(Transport::MeekLite)
        );
        assert_eq!(
            parse_bridge_line(&format!("conjure 1.2.3.4:443 {FP}")).map(|b| b.transport),
            Ok(Transport::Conjure)
        );
        assert_eq!(
            parse_bridge_line(&format!("1.2.3.4:9001 {FP}")).map(|b| b.transport),
            Ok(Transport::Vanilla)
        );
    }

    #[test]
    fn heals_wrappers_but_never_invents_material() {
        let b = parse_bridge_line(&format!(
            "Bridge obfs4 1.2.3.4:443 {} cert={CERT},",
            FP.to_lowercase()
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(b.healed);
        assert_eq!(b.fingerprint.as_deref(), Some(FP));
        // Missing cert is rejected, not healed.
        assert_eq!(
            parse_bridge_line(&format!("obfs4 1.2.3.4:443 {FP}")),
            Err(ParseError::MissingParam("cert"))
        );
        // Truncated fingerprint (seen in bridge_list_for_testing.json) rejected.
        assert!(matches!(
            parse_bridge_line(&format!("1.2.3.4:9001 {}", &FP[..39])),
            Err(ParseError::BadFingerprint(_))
        ));
    }

    #[test]
    fn filename_transport_is_never_trusted() {
        // Regression: verified_snowflake.txt contained webtunnel lines.
        let b = parse_bridge_line(&format!(
            "webtunnel 1.2.3.4:443 {FP} url=https://h.example/p ver=0.0.3"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(b.transport, Transport::WebTunnel);
    }

    #[test]
    fn reserved_direct_endpoint_rejected_placeholder_allowed() {
        assert!(matches!(
            parse_bridge_line(&format!("obfs4 192.168.1.1:443 {FP} cert={CERT}")),
            Err(ParseError::ReservedAddress(_))
        ));
        assert!(parse_bridge_line(&format!(
            "snowflake 192.0.2.3:80 {FP} url=https://b.example/"
        ))
        .is_ok());
    }

    #[test]
    fn conjure_has_no_orbot_line() {
        let b = parse_bridge_line(&format!("conjure 1.2.3.4:443 {FP}"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(b.orbot_line(), None);
        assert!(b.torrc_line().starts_with("Bridge conjure "));
    }

    #[test]
    fn list_counts_reconcile() {
        let text =
            format!("1.2.3.4:9001 {FP}\n1.2.3.4:9001 {FP}\ngarbage line here\n\n# comment\n");
        let (ok, bad, dupes) = parse_bridge_list(&text);
        assert_eq!((ok.len(), bad.len(), dupes), (1, 1, 1));
    }
}
