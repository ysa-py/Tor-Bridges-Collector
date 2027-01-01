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

/// Documentation ranges (TEST-NET-1/2/3, 2001:db8::/32): the only reserved
/// addresses a placeholder-address transport may legitimately list.
pub(crate) fn is_documentation(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
        ),
        IpAddr::V6(v6) => matches!(v6.segments(), [0x2001, 0x0db8, ..]),
    }
}

pub(crate) fn is_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0)
                || (a == 198 && (b == 18 || b == 19))
                || is_documentation(ip)
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped/compatible forms must not smuggle a private v4.
            if let Some(v4) = v6.to_ipv4() {
                return is_reserved(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let [s0, s1, s2, ..] = seg;
            // 6to4 (2002::/16) embeds an IPv4 address; a private embedded
            // address must not smuggle past the v4 checks.
            let six_to_four_private = s0 == 0x2002
                && is_reserved(IpAddr::V4(std::net::Ipv4Addr::new(
                    (s1 >> 8) as u8,
                    (s1 & 0xff) as u8,
                    (s2 >> 8) as u8,
                    (s2 & 0xff) as u8,
                )));
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s0 & 0xfe00) == 0xfc00
                || (s0 & 0xffc0) == 0xfe80
                || (s0 & 0xffc0) == 0xfec0
                // Discard-only 100::/64, Teredo 2001::/32, benchmarking
                // 2001:2::/48, ORCHIDv2 2001:20::/28, NAT64 64:ff9b::/96
                // and 64:ff9b:1::/48, SRv6 SIDs 5f00::/16: none of these is
                // a directly diallable public bridge/DNS address.
                || (s0 == 0x0100 && s1 == 0 && s2 == 0 && seg.get(3) == Some(&0))
                || (s0 == 0x2001 && s1 == 0)
                || (s0 == 0x2001 && s1 == 0x0002 && s2 == 0)
                || (s0 == 0x2001 && (0x0020..=0x002f).contains(&s1))
                || (s0 == 0x0064 && s1 == 0xff9b)
                || s0 == 0x5f00
                || six_to_four_private
                || is_documentation(ip)
        }
    }
}

/// Strict DNS hostname: labels of alphanumerics/hyphens, no leading or
/// trailing hyphen/dot, no all-numeric dotted form (a malformed IPv4).
pub(crate) fn valid_hostname(host: &str, require_dot: bool) -> bool {
    if host.is_empty() || host.len() > 253 || (require_dot && !host.contains('.')) {
        return false;
    }
    let mut all_numeric = true;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    if all_numeric {
        return false;
    }
    // A numeric final label is a malformed IP literal, not a hostname
    // (e.g. `bridge.example.123` must not be dialled as a name).
    if host
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    // Local-only names must never be dialled as bridge/front/DoH hosts.
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || [".local", ".internal", ".lan", ".intranet", ".home.arpa"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    {
        return false;
    }
    true
}

fn valid_port_str(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 5
        && p.chars().all(|c| c.is_ascii_digit())
        && p.parse::<u16>().is_ok_and(|n| n > 0)
}

/// `https://` URL with a real public host: no userinfo, no fragment, no
/// reserved/documentation host, valid optional port and %-escapes.
pub(crate) fn valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('#') {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    // '@' in the authority is userinfo (forbidden); in the path it is a
    // legitimate character (e.g. jsdelivr gh/user/repo@branch mirrors).
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host_ok = if let Some(bracketed) = authority.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((h, tail)) => {
                (tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port_str))
                    && h.parse::<std::net::Ipv6Addr>()
                        .is_ok_and(|ip| !is_reserved(IpAddr::V6(ip)))
            }
            None => false,
        }
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        port.is_none_or(valid_port_str)
            && match host.parse::<IpAddr>() {
                Ok(ip) => !is_reserved(ip),
                Err(_) => valid_hostname(host, true),
            }
    };
    if !host_ok {
        return false;
    }
    // Path/query: printable ASCII, valid %-escapes, no quote/backslash.
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = match bytes.get(i) {
            Some(c) => *c,
            None => break,
        };
        if !(0x21..=0x7e).contains(&c)
            || matches!(
                c,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            return false;
        }
        if c == b'%' {
            let hex = |j: usize| bytes.get(j).is_some_and(|b| b.is_ascii_hexdigit());
            if !hex(i + 1) || !hex(i + 2) {
                return false;
            }
            i += 2;
        }
        i += 1;
    }
    true
}

fn valid_ice(v: &str) -> bool {
    let entries: Vec<&str> = v.split(',').collect();
    !entries.is_empty()
        && entries.len() <= 16
        && entries.iter().all(|e| {
            let Some((scheme, hostport)) = e.split_once(':') else {
                return false;
            };
            if !matches!(scheme, "stun" | "turn" | "turns") {
                return false;
            }
            // turn/turns entries may carry `?transport=udp|tcp`.
            let (hostport, query) = match hostport.split_once('?') {
                Some((h, q)) => (h, Some(q)),
                None => (hostport, None),
            };
            if query.is_some_and(|q| !matches!(q, "transport=udp" | "transport=tcp")) {
                return false;
            }
            // Bracketed IPv6: stun:[2606:4700:4700::1111]:3478
            if let Some(rest) = hostport.strip_prefix('[') {
                return match rest.split_once("]:") {
                    Some((h, port)) => {
                        valid_port_str(port)
                            && h.parse::<std::net::Ipv6Addr>()
                                .is_ok_and(|ip| !is_reserved(IpAddr::V6(ip)))
                    }
                    None => false,
                };
            }
            match hostport.rsplit_once(':') {
                Some((host, port)) => {
                    valid_port_str(port)
                        && match host.parse::<IpAddr>() {
                            Ok(ip) => !is_reserved(ip),
                            Err(_) => valid_hostname(host, true),
                        }
                }
                None => false,
            }
        })
}

fn valid_cert(cert: &str) -> bool {
    if !(40..=128).contains(&cert.len()) || cert.len() % 4 == 1 {
        return false;
    }
    let body = cert.trim_end_matches('=');
    cert.len() - body.len() <= 2
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

/// Validate known parameter values wherever they appear, on any transport.
/// Unknown parameters are kept (forward compatibility) but their key/value
/// shape is still checked by the caller.
fn validate_params(
    transport: Transport,
    params: &BTreeMap<String, String>,
) -> Result<(), ParseError> {
    for (k, v) in params {
        match k.as_str() {
            "cert" => {
                if transport != Transport::Obfs4 || !valid_cert(v) {
                    return Err(ParseError::BadParam("cert"));
                }
            }
            "iat-mode" => {
                if transport != Transport::Obfs4 || !matches!(v.as_str(), "0" | "1" | "2") {
                    return Err(ParseError::BadParam("iat-mode"));
                }
            }
            "url" | "ampcache" => {
                if !valid_https_url(v) {
                    return Err(ParseError::BadParam("url"));
                }
            }
            "front" | "sni" => {
                // `front=` is sometimes a comma list, like `fronts=`.
                let parts: Vec<&str> = v.split(',').collect();
                if parts.is_empty()
                    || parts.len() > 16
                    || !parts.iter().all(|h| valid_hostname(h, true))
                {
                    return Err(ParseError::BadParam("front"));
                }
            }
            "fronts" => {
                let parts: Vec<&str> = v.split(',').collect();
                if parts.is_empty()
                    || parts.len() > 16
                    || !parts.iter().all(|h| valid_hostname(h, true))
                {
                    return Err(ParseError::BadParam("fronts"));
                }
            }
            "ice" => {
                if !valid_ice(v) {
                    return Err(ParseError::BadParam("ice"));
                }
            }
            "ver" => {
                let parts: Vec<&str> = v.split('.').collect();
                if !(2..=4).contains(&parts.len())
                    || !parts.iter().all(|p| {
                        !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit())
                    })
                {
                    return Err(ParseError::BadParam("ver"));
                }
            }
            "utls" | "utls-imitate" | "covertdtls-config" => {
                if v.len() > 128
                    || !v
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                {
                    return Err(ParseError::BadParam("utls"));
                }
            }
            _ => {}
        }
    }
    Ok(())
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
    let mut healed = false;
    let mut t = raw.trim();
    // Strip one matched pair of wrapping quotes only; mismatched or inner
    // quotes are malformed input, not healing material.
    if t.len() >= 2 {
        let bytes = t.as_bytes();
        let (first, last) = (bytes.first().copied(), bytes.last().copied());
        if matches!(
            (first, last),
            (Some(b'"'), Some(b'"')) | (Some(b'\''), Some(b'\''))
        ) {
            t = t.get(1..t.len() - 1).unwrap_or_default().trim();
            healed = true;
        }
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
    if t.chars()
        .any(|c| (c.is_control() && c != '\t') || !c.is_ascii())
    {
        return Err(ParseError::ControlOrNonAscii);
    }
    let mut tokens: Vec<&str> = t.split_whitespace().collect();
    // Optional `Bridge` prefix token (any case, any whitespace).
    if tokens.len() > 1
        && tokens
            .first()
            .is_some_and(|w| w.eq_ignore_ascii_case("bridge"))
    {
        tokens.remove(0);
        healed = true;
    }
    let first = tokens.first().copied().ok_or(ParseError::Empty)?;
    let (transport, ep_idx) = if looks_like_endpoint(first) {
        (Transport::Vanilla, 0usize)
    } else {
        let name = first.to_ascii_lowercase();
        if name != first {
            healed = true;
        }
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
        // Brackets are IPv6 syntax only; [hostname]:port is malformed.
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ParseError::BadEndpoint(ep.to_string()));
        }
        (h.to_string(), p)
    } else {
        let (h, p) = ep
            .rsplit_once(':')
            .ok_or_else(|| ParseError::BadEndpoint(ep.to_string()))?;
        if h.contains(':') {
            // Unbracketed IPv6 is ambiguous with the port; require brackets.
            return Err(ParseError::BadEndpoint(ep.to_string()));
        }
        (h.to_string(), p)
    };
    if host.is_empty() {
        return Err(ParseError::BadEndpoint(ep.to_string()));
    }
    if !valid_port_str(port_s) {
        return Err(ParseError::BadPort(port_s.to_string()));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| ParseError::BadPort(port_s.to_string()))?;
    if port_s != port.to_string() {
        healed = true; // e.g. leading-zero port spelling
    }
    let mut host = host;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_reserved(ip) && !is_documentation(ip) {
            if transport.uses_placeholder_address() {
                // The listed address is a dummy the PT never dials (real
                // material is url/front/ice), and some sources use private
                // dummies (e.g. snowflake 10.0.3.1). Heal to the equivalent
                // documentation address, preserving the last octet so
                // distinct dummy endpoints stay distinct for tor, instead
                // of discarding a usable bridge or dialling a private IP.
                host = match ip {
                    IpAddr::V4(v4) => {
                        let last = v4.octets().last().copied().unwrap_or(1).max(1);
                        format!("192.0.2.{last}")
                    }
                    IpAddr::V6(_) => "2001:db8::1".to_string(),
                };
                healed = true;
            } else {
                return Err(ParseError::ReservedAddress(host));
            }
        }
    } else if !valid_hostname(&host, true) {
        return Err(ParseError::BadEndpoint(ep.to_string()));
    }

    // Canonical host spelling: expanded/upper-case IPv6 and upper-case
    // hostnames are the same bridge as their canonical form, so dedupe
    // and export identity must not treat them as distinct bridges.
    let canonical_host = match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    };
    if canonical_host != host {
        healed = true;
        host = canonical_host;
    }

    let mut fingerprint: Option<String> = None;
    let mut params = BTreeMap::new();
    let rest_tokens = tokens.get(ep_idx + 1..).unwrap_or_default();
    for tok in rest_tokens {
        if let Some((k, v)) = tok.split_once('=') {
            let key = k.to_ascii_lowercase();
            if key.is_empty()
                || v.is_empty()
                || v.len() > 1024
                || !key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                || key.starts_with('-')
                || key.ends_with('-')
                || v.chars()
                    .any(|c| matches!(c, '"' | '\'' | '\\' | '<' | '>'))
            {
                return Err(ParseError::MalformedParam((*tok).to_string()));
            }
            if key != k {
                healed = true;
            }
            let value = if key == "fingerprint" {
                let up = v.to_ascii_uppercase();
                if up != v {
                    healed = true;
                }
                up
            } else {
                v.to_string()
            };
            if params.insert(key.clone(), value).is_some() {
                return Err(ParseError::DuplicateParam(key));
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
            None => fingerprint = Some(fp.clone()),
            Some(existing) if existing != fp => {
                return Err(ParseError::BadFingerprint(fp.clone()));
            }
            _ => {}
        }
    }
    validate_params(transport, &params)?;
    // Per-transport required material. Never invent it.
    match transport {
        Transport::Obfs4 => {
            if !params.contains_key("cert") {
                return Err(ParseError::MissingParam("cert"));
            }
            if fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
        Transport::WebTunnel | Transport::Snowflake | Transport::MeekLite => {
            if !params.contains_key("url") {
                return Err(ParseError::MissingParam("url"));
            }
            if transport != Transport::MeekLite && fingerprint.is_none() {
                return Err(ParseError::MissingFingerprint);
            }
        }
        Transport::Conjure | Transport::Vanilla => {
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
        // Effective fingerprint (field, else `fingerprint=` param),
        // upper-cased: a hand-built value carrying it only as a param
        // must not lose it in the exported line.
        let effective_fp = self.fingerprint.clone().or_else(|| {
            self.params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("fingerprint"))
                .map(|(_, v)| v.clone())
        });
        if let Some(fp) = &effective_fp {
            out.push(' ');
            out.push_str(&fp.to_ascii_uppercase());
        }
        for (k, v) in &self.params {
            if k.eq_ignore_ascii_case("fingerprint") {
                continue;
            }
            out.push_str(&format!(" {k}={v}"));
        }
        out
    }
    pub fn canonical_key(&self) -> String {
        // Length-prefixed components: a param value containing `|`/`=`
        // must not forge the identity of a different bridge (the old
        // `a=b|c=d` vs `a=b, c=d` collision). Host/fingerprint/param-key
        // case and IPv6 spelling are normalised; param values are exact
        // (certs and URL paths are case-sensitive).
        fn push(key: &mut String, part: &str) {
            key.push_str(&part.len().to_string());
            key.push(':');
            key.push_str(part);
            key.push(';');
        }
        let host = match self.host.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => self.host.to_ascii_lowercase(),
        };
        // Effective fingerprint: the field, else a `fingerprint=` param
        // (any key case). A param conflicting with the field is kept as a
        // distinct component so re-validation rejects the corrupt value
        // instead of silently exporting the field value.
        let param_fp = self
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("fingerprint"))
            .map(|(_, v)| v.to_ascii_uppercase());
        let effective_fp = self
            .fingerprint
            .as_ref()
            .map(|f| f.to_ascii_uppercase())
            .or_else(|| param_fp.clone())
            .unwrap_or_default();
        let mut key = String::new();
        push(&mut key, self.transport.as_str());
        push(&mut key, &host);
        push(&mut key, &self.port.to_string());
        push(&mut key, &effective_fp);
        for (k, v) in &self.params {
            let lk = k.to_ascii_lowercase();
            if lk == "fingerprint"
                && self
                    .fingerprint
                    .as_ref()
                    .is_none_or(|f| f.eq_ignore_ascii_case(v))
            {
                continue;
            }
            push(&mut key, &lk);
            push(&mut key, v);
        }
        key
    }
    /// Re-validated canonical line, or `None` when this (possibly
    /// hand-built/deserialised) value does not re-parse to itself.
    fn validated_line(&self) -> Option<String> {
        let reparsed = parse_bridge_line(&self.to_line()).ok()?;
        (reparsed.canonical_key() == self.canonical_key()).then(|| reparsed.to_line())
    }
    /// Orbot line, or `None` when Orbot cannot represent this transport
    /// (conjure) or when this value fails re-validation (corrupt fields
    /// must not reach an Orbot config).
    pub fn orbot_line(&self) -> Option<String> {
        if !self.transport.orbot_supported() {
            return None;
        }
        self.validated_line()
    }
    /// torrc `Bridge ...` line, or `None` when this value fails
    /// re-validation. Previously this formatted fields unchecked, so a
    /// corrupt host containing a newline injected arbitrary torrc lines.
    pub fn torrc_line(&self) -> Option<String> {
        self.validated_line().map(|line| format!("Bridge {line}"))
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
    const MAX_LIST_LINES: usize = 200_000;
    let mut seen_lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        seen_lines += 1;
        if seen_lines > MAX_LIST_LINES {
            // Bounded memory: excess lines are rejected, never silently
            // dropped, so counts still reconcile.
            rejected.push((line.chars().take(256).collect(), ParseError::TooLong));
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
            Err(e) => rejected.push((line.chars().take(256).collect(), e)),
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
        assert!(b
            .torrc_line()
            .is_some_and(|l| l.starts_with("Bridge conjure ")));
    }

    #[test]
    fn list_counts_reconcile() {
        let text =
            format!("1.2.3.4:9001 {FP}\n1.2.3.4:9001 {FP}\ngarbage line here\n\n# comment\n");
        let (ok, bad, dupes) = parse_bridge_list(&text);
        assert_eq!((ok.len(), bad.len(), dupes), (1, 1, 1));
    }

    #[test]
    fn malformed_endpoints_rejected() {
        for bad in [
            format!("[example.com]:443 {FP}"),        // brackets are IPv6-only
            format!("2001:4860::8888:443 {FP}"),      // unbracketed IPv6
            format!("[::ffff:192.168.1.1]:443 {FP}"), // v4-mapped private
            format!("[fe80::1]:443 {FP}"),            // link-local
            format!("999.1.1.1:443 {FP}"),            // malformed dotted quad
            format!("-bad-.example.com:443 {FP}"),
            format!("a..b.example.com:443 {FP}"),
            format!("under_score.example.com:443 {FP}"),
            format!("1.2.3.4:+443 {FP}"),
            format!("1.2.3.4:0 {FP}"),
            format!("1.2.3.4:65536 {FP}"),
            format!("1.2.3.4:443 {FP} extra-token"),
        ] {
            assert!(parse_bridge_line(&bad).is_err(), "accepted: {bad}");
        }
        // Public IPv6 bracketed and documentation placeholder still work.
        assert!(parse_bridge_line(&format!("[2606:4700:4700::1111]:443 {FP}")).is_ok());
        assert!(parse_bridge_line(&format!(
            "webtunnel [2001:db8::2]:443 {FP} url=https://h.example/p"
        ))
        .is_ok());
        // Placeholder dummy private endpoints heal to documentation range.
        let healed = parse_bridge_line(&format!(
            "snowflake 10.0.3.2:80 {FP} url=https://b.example/ front=a.example,b.example"
        ))
        .unwrap();
        assert!(healed.healed);
        assert_eq!(healed.host, "192.0.2.2");
    }

    #[test]
    fn malformed_params_rejected() {
        for bad in [
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} iat-mode=3"),
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} iat-mode="),
            format!("obfs4 1.2.3.4:443 {FP} cert=short"),
            format!("obfs4 1.2.3.4:443 {FP} cert={}===", &CERT[..60]),
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} cert={CERT}"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://user@b.example/"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://192.168.1.1/"),
            format!("snowflake 192.0.2.3:80 {FP} url=http://b.example/"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ front=!!!"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ front=https://x.example/"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=garbage"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=stun:s.example:99999"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=stun:s.example:3478,,stun:t.example:3478"),
            format!("webtunnel 1.2.3.4:443 {FP} url=https://h.example/%zz"),
            format!("webtunnel 1.2.3.4:443 {FP} url=https://h.example/p ver=abc"),
            format!("1.2.3.4:9001 {FP} cert={CERT}"), // cert on vanilla
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} =value"),
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} Bad_Key!=v"),
        ] {
            assert!(parse_bridge_line(&bad).is_err(), "accepted: {bad}");
        }
        // Real-world snowflake/meek shapes from the collector still parse.
        assert!(parse_bridge_line(&format!(
            "snowflake 192.0.2.3:80 {FP} fingerprint={FP} url=https://broker.example/ fronts=a.example,b.example ice=stun:s.example:3478,stun:t.example:3478 utls-imitate=hellorandomizedalpn"
        ))
        .is_ok());
        assert!(parse_bridge_line(
            "meek_lite 192.0.2.20:80 url=https://cdn.example/ front=a.example ampcache=https://amp.example/"
        )
        .is_ok());
    }

    #[test]
    fn healing_case_and_prefix_and_roundtrip() {
        let b = parse_bridge_line(&format!(
            "BRIDGE\tOBFS4 1.2.3.4:443 {} CERT={CERT} IAT-MODE=2",
            FP.to_lowercase()
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(b.healed);
        let line = b.to_line();
        let reparsed = parse_bridge_line(&line).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reparsed.canonical_key(), b.canonical_key());
        assert!(!reparsed.healed);
        // Mismatched quotes are not healed away.
        assert!(parse_bridge_line(&format!("\"1.2.3.4:9001 {FP}'")).is_err());
    }

    #[test]
    fn canonical_key_distinguishes_cert() {
        let a = parse_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={CERT}")).unwrap();
        let other_cert = format!("B{}", &CERT[1..]);
        let b = parse_bridge_line(&format!("obfs4 1.2.3.4:443 {FP} cert={other_cert}")).unwrap();
        assert_ne!(a.canonical_key(), b.canonical_key());
        let (ok, bad, dupes) = parse_bridge_list(&format!("{}\n{}\n", a.to_line(), b.to_line()));
        assert_eq!((ok.len(), bad.len(), dupes), (2, 0, 0));
    }

    #[test]
    fn local_names_rejected() {
        for bad in [
            format!("localhost:9001 {FP}"),
            format!("bridge.local:9001 {FP}"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://x.local/"),
            format!("obfs4 1.2.3.4:443 {FP} cert={CERT} note=a\"b"),
        ] {
            assert!(parse_bridge_line(&bad).is_err(), "accepted: {bad}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_audit2 {
    use super::*;
    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const CERT: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcd";
    #[test]
    fn equivalent_ipv6_and_hostname_spellings_dedupe() {
        let a = parse_bridge_line(&format!(
            "[2606:4700:4700:0000:0000:0000:0000:1111]:443 {FP}"
        ))
        .unwrap();
        let b = parse_bridge_line(&format!("[2606:4700:4700::1111]:443 {FP}")).unwrap();
        assert_eq!(a.host, "2606:4700:4700::1111");
        assert_eq!(a.canonical_key(), b.canonical_key());
        let (ok, _, dupes) = parse_bridge_list(&format!("{}\n{}\n", a.to_line(), b.to_line()));
        assert_eq!((ok.len(), dupes), (1, 1));
        let h = parse_bridge_line(&format!("Bridge.Example.COM:9001 {FP}")).unwrap();
        assert_eq!(h.host, "bridge.example.com");
        assert!(h.healed);
        // Single-label / numeric-TLD hosts are not public bridge hosts.
        assert!(parse_bridge_line(&format!("router:9001 {FP}")).is_err());
        assert!(parse_bridge_line(&format!("bridge.example.123:9001 {FP}")).is_err());
    }
    #[test]
    fn canonical_key_param_separator_collision_impossible() {
        let a = parse_bridge_line(&format!("1.2.3.4:9001 {FP} note=b|c=d")).unwrap();
        let b = parse_bridge_line(&format!("1.2.3.4:9001 {FP} note=b c=d")).unwrap();
        assert_ne!(a.canonical_key(), b.canonical_key());
        let (ok, _, dupes) = parse_bridge_list(&format!("{}\n{}\n", a.to_line(), b.to_line()));
        assert_eq!((ok.len(), dupes), (2, 0));
    }
    #[test]
    fn ice_ipv6_and_turn_transport_and_special_v6() {
        assert!(parse_bridge_line(&format!(
            "snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=stun:[2606:4700:4700::1111]:3478,turn:t.example:3478?transport=udp"
        )).is_ok());
        for bad in [
            format!("[2001::1]:443 {FP}"),          // Teredo
            format!("[64:ff9b::a9fe:a9fe]:443 {FP}"), // NAT64 embedding link-local
            format!("[100::1]:443 {FP}"),            // discard-only
            format!("[2002:c0a8:101::1]:443 {FP}"),  // 6to4 embedding 192.168.1.1
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=stun:[fe80::1]:3478"),
            format!("snowflake 192.0.2.3:80 {FP} url=https://b.example/ ice=turn:t.example:3478?transport=sctp"),
        ] {
            assert!(parse_bridge_line(&bad).is_err(), "accepted: {bad}");
        }
    }
    #[test]
    fn torrc_line_validates_and_fingerprint_param_only_value_exports() {
        let evil = BridgeLine {
            transport: Transport::Vanilla,
            host: "1.2.3.4:9001\nBridge 5.6.7.8:9001".to_string(),
            port: 9001,
            fingerprint: Some(FP.to_string()),
            params: BTreeMap::new(),
            healed: false,
        };
        assert_eq!(evil.torrc_line(), None);
        // Fingerprint carried only as a param is not lost.
        let mut params = BTreeMap::new();
        params.insert("fingerprint".to_string(), FP.to_lowercase());
        params.insert("cert".to_string(), CERT.to_string());
        let b = BridgeLine {
            transport: Transport::Obfs4,
            host: "1.2.3.4".to_string(),
            port: 443,
            fingerprint: None,
            params,
            healed: false,
        };
        let line = b.orbot_line().unwrap();
        assert!(line.contains(FP), "{line}");
        // Conflicting field vs param fingerprint is rejected, not exported.
        let mut conflict = b.clone();
        conflict.fingerprint = Some("A".repeat(40));
        assert_eq!(conflict.orbot_line(), None);
        assert_eq!(conflict.torrc_line(), None);
    }
}
