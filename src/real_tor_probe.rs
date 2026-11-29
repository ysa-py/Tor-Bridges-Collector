//! Real Tor bridge prober (Stage 1 + Stage 2 + Stage 3 with *observed* evidence).
//!
//! For every candidate this module:
//!   1. writes a hardened, isolated `torrc` (`UseBridges 1`, the matching
//!      pluggable-transport client, a private `DataDirectory`, an ephemeral
//!      `SocksPort`),
//!   2. spawns a real `tor` process and parses its notice log
//!      (`Bootstrapped N% (tag)`), detecting stalls and explicit failures,
//!   3. once bootstrap reaches 100 %, performs several real HTTP requests through
//!      Tor's SOCKS5 port, each on its own isolated circuit, verifying
//!      `IsTor:true` from the Tor Project check service and measuring RTT,
//!      jitter and (bulk) throughput.
//!
//! Nothing here is inferred from history or RTT formulas. If the probe
//! infrastructure itself fails (missing binary, cannot spawn, no SOCKS
//! listener) the result is `EvidenceKind::Unavailable`, which never moves a
//! bridge's lifecycle state, so a broken runner cannot mass-quarantine bridges.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
#[cfg(not(all(target_arch = "arm", target_env = "musl")))]
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

use crate::strict_ml_quarantine_engine::{
    EvidenceKind, MultiStageProbeProof, ProbeVantageKind, Stage1HandshakeEvidence,
    Stage2BootstrapEvidence, Stage3CircuitEvidence,
};

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum accepted bridge-line length (defence against torrc abuse).
pub const MAX_BRIDGE_LINE_LEN: usize = 1024;

/// A parsed `Bootstrapped N% (tag): summary` notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapNotice {
    pub percent: u8,
    pub tag: String,
}

/// Parses a Tor notice-log line into a bootstrap notice.
pub fn parse_bootstrap_line(line: &str) -> Option<BootstrapNotice> {
    let rest = line.split("Bootstrapped ").nth(1)?;
    let (pct, after) = rest.split_once('%')?;
    let percent: u8 = pct.trim().parse().ok()?;
    if percent > 100 {
        return None;
    }
    let tag = after
        .trim_start()
        .strip_prefix('(')
        .and_then(|t| t.split_once(')'))
        .map(|(t, _)| t.to_string())
        .unwrap_or_default();
    Some(BootstrapNotice { percent, tag })
}

/// Extracts the local SOCKS listener port from a Tor log line.
pub fn parse_socks_listener(line: &str) -> Option<u16> {
    if let Some(rest) = line.split("Socks listener listening on port ").nth(1) {
        return rest.trim().trim_end_matches('.').parse().ok();
    }
    if line.contains("Opened Socks listener connection (ready) on ") {
        let addr = line.rsplit(" on ").next()?.trim();
        return addr.rsplit_once(':')?.1.parse().ok();
    }
    None
}

/// Normalises Tor's `Problem bootstrapping. Stuck at 10% (conn_done): ...`
/// warning into a stable, address-free failure class.
pub fn classify_bootstrap_failure(line: &str) -> String {
    let Some(rest) = line.split("Stuck at ").nth(1) else {
        return "bootstrap_problem_unparsed".to_string();
    };
    let pct: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let tag = rest
        .split_once('(')
        .and_then(|(_, t)| t.split_once(')'))
        .map(|(t, _)| t.trim())
        .unwrap_or("unknown");
    let tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    format!("bootstrap_failed_at_{pct}_{tag}")
}

/// True when the line is Tor's explicit bootstrap-failure warning.
pub fn is_bootstrap_failure_line(line: &str) -> bool {
    line.contains("Problem bootstrapping")
}

/// Errors that prevent a probe from even being attempted (never bridge faults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeSetupError {
    InvalidBridgeLine(&'static str),
    UnsupportedTransport(String),
    SpawnFailed(String),
    NoSocksListener,
}

impl std::fmt::Display for ProbeSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBridgeLine(why) => write!(f, "invalid_bridge_line:{why}"),
            Self::UnsupportedTransport(t) => write!(f, "unsupported_transport_on_runner:{t}"),
            Self::SpawnFailed(e) => write!(f, "spawn_failed:{e}"),
            Self::NoSocksListener => write!(f, "no_socks_listener"),
        }
    }
}

impl std::error::Error for ProbeSetupError {}

/// Prober configuration (binary locations, timeouts, request targets).
#[derive(Debug, Clone)]
pub struct TorProbeConfig {
    pub tor_bin: PathBuf,
    pub tor_version: Option<String>,
    /// `lyrebird` or `obfs4proxy` (handles `obfs4` and `meek_lite`).
    pub obfs4_bin: Option<PathBuf>,
    pub snowflake_bin: Option<PathBuf>,
    pub webtunnel_bin: Option<PathBuf>,
    pub bootstrap_timeout: Duration,
    /// Abort when bootstrap makes no progress for this long.
    pub stall_timeout: Duration,
    pub request_timeout: Duration,
    pub rounds: u32,
    pub check_host: String,
    pub check_port: u16,
    pub check_path: String,
    /// Optional bulk object `(host, port, path)` used to measure throughput.
    pub bulk_target: Option<(String, u16, String)>,
    pub max_bulk_bytes: usize,
    pub work_root: PathBuf,
    pub vantage: ProbeVantageKind,
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|c| c.is_file())
}

fn env_or_path(env_key: &str, candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(env_key) {
        if !v.trim().is_empty() {
            return find_in_path(v.trim());
        }
    }
    candidates.iter().find_map(|c| find_in_path(c))
}

impl TorProbeConfig {
    /// Discovers binaries from `TOR_BIN`, `OBFS4_BIN`, `SNOWFLAKE_BIN`,
    /// `WEBTUNNEL_BIN` or `PATH`. Returns `None` when `tor` itself is absent.
    pub fn discover(work_root: &Path) -> Option<Self> {
        let tor_bin = env_or_path("TOR_BIN", &["tor"])?;
        let tor_version = std::process::Command::new(&tor_bin)
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .filter(|l| !l.is_empty());
        Some(Self {
            tor_bin,
            tor_version,
            obfs4_bin: env_or_path("OBFS4_BIN", &["lyrebird", "obfs4proxy"]),
            snowflake_bin: env_or_path("SNOWFLAKE_BIN", &["snowflake-client"]),
            webtunnel_bin: env_or_path("WEBTUNNEL_BIN", &["webtunnel-client", "webtunnel"]),
            bootstrap_timeout: Duration::from_secs(120),
            stall_timeout: Duration::from_secs(40),
            request_timeout: Duration::from_secs(25),
            rounds: 3,
            check_host: "check.torproject.org".to_string(),
            check_port: 443,
            check_path: "/api/ip".to_string(),
            bulk_target: Some((
                "deb.debian.org".to_string(),
                443,
                "/debian/dists/stable/Release".to_string(),
            )),
            max_bulk_bytes: 256 * 1024,
            work_root: work_root.to_path_buf(),
            vantage: ProbeVantageKind::GithubActionsRunner,
        })
    }

    /// Whether this runner can exercise the given transport at all.
    pub fn supports_transport(&self, transport: &str) -> bool {
        match transport {
            "vanilla" => true,
            "obfs4" | "meek_lite" | "meek-azure" => self.obfs4_bin.is_some(),
            "snowflake" => self.snowflake_bin.is_some(),
            "webtunnel" => self.webtunnel_bin.is_some(),
            _ => false,
        }
    }
}

/// Normalises a stored bridge line into `(transport, bridge_line_without_prefix)`.
pub fn normalize_bridge_line(
    raw: &str,
    default_transport: &str,
) -> Result<(String, String), ProbeSetupError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProbeSetupError::InvalidBridgeLine("empty"));
    }
    if trimmed.len() > MAX_BRIDGE_LINE_LEN {
        return Err(ProbeSetupError::InvalidBridgeLine("too_long"));
    }
    // Control characters (notably CR/LF) would allow injecting torrc directives.
    if trimmed.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(ProbeSetupError::InvalidBridgeLine("control_or_non_ascii"));
    }
    let body = trimmed.strip_prefix("Bridge ").unwrap_or(trimmed).trim();
    let first = body
        .split_whitespace()
        .next()
        .ok_or(ProbeSetupError::InvalidBridgeLine("no_tokens"))?;
    let is_endpoint = first.contains(':') || first.contains('.');
    if is_endpoint {
        let dt = default_transport.to_ascii_lowercase();
        let transport = if dt.is_empty() {
            "vanilla".to_string()
        } else {
            dt
        };
        if !transport
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(ProbeSetupError::InvalidBridgeLine("bad_transport_token"));
        }
        // An endpoint-first line is a bare (vanilla) bridge regardless of any
        // stale default label; PT lines always start with the transport name.
        return Ok(("vanilla".to_string(), body.to_string()));
    }
    let transport = first.to_ascii_lowercase();
    if !transport
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ProbeSetupError::InvalidBridgeLine("bad_transport_token"));
    }
    let rest = body[first.len()..].trim().to_string();
    if rest.is_empty() {
        return Err(ProbeSetupError::InvalidBridgeLine("no_endpoint"));
    }
    Ok((transport, rest))
}

/// Builds the `torrc` for a bridge probe. Pure function (unit-tested).
pub fn build_bridge_torrc(
    cfg: &TorProbeConfig,
    transport: &str,
    bridge_body: &str,
    data_dir: &Path,
) -> Result<String, ProbeSetupError> {
    let mut rc = base_torrc(data_dir);
    rc.push_str("UseBridges 1\n");
    let unsupported = || ProbeSetupError::UnsupportedTransport(transport.to_string());
    let pt_line = match transport {
        "vanilla" => None,
        "obfs4" | "meek_lite" | "meek-azure" => {
            let bin = cfg.obfs4_bin.as_ref().ok_or_else(unsupported)?;
            Some(format!("obfs4,meek_lite exec {}", bin.display()))
        }
        "snowflake" => {
            let bin = cfg.snowflake_bin.as_ref().ok_or_else(unsupported)?;
            Some(format!("snowflake exec {}", bin.display()))
        }
        "webtunnel" => {
            let bin = cfg.webtunnel_bin.as_ref().ok_or_else(unsupported)?;
            Some(format!("webtunnel exec {}", bin.display()))
        }
        _ => return Err(unsupported()),
    };
    if let Some(pt) = pt_line {
        rc.push_str(&format!("ClientTransportPlugin {pt}\n"));
    }
    let bridge_transport = match transport {
        "vanilla" => String::new(),
        "meek-azure" => "meek_lite ".to_string(),
        t => format!("{t} "),
    };
    rc.push_str(&format!("Bridge {bridge_transport}{bridge_body}\n"));
    Ok(rc)
}

/// `torrc` for the known-good control probe (direct Tor, no bridge).
pub fn build_direct_torrc(data_dir: &Path) -> String {
    base_torrc(data_dir)
}

fn base_torrc(data_dir: &Path) -> String {
    format!(
        "DataDirectory {}\nSocksPort auto IsolateSOCKSAuth\nControlPort 0\nAvoidDiskWrites 1\nClientOnly 1\nSafeLogging 1\nLog notice stdout\n",
        data_dir.display()
    )
}

/// What a Tor session produced.
#[derive(Debug, Clone, Default)]
pub struct LiveObservation {
    pub max_bootstrap_percent: u8,
    pub last_tag: String,
    pub bootstrap_ms: f64,
    /// `>=10 %`: the transport/bridge connection itself was established.
    pub transport_connected: bool,
    /// `>=15 %`: handshake with the bridge completed.
    pub handshake_done: bool,
    pub bootstrap_failure: Option<String>,
    pub stalled: bool,
    pub round_rtts_ms: Vec<f64>,
    pub rounds_attempted: u32,
    pub rounds_ok: u32,
    pub fetched_bytes: u64,
    pub throughput_kbps: f64,
    pub bulk_ok: bool,
    pub transfer_stalled: bool,
    pub last_request_error: Option<String>,
}

impl LiveObservation {
    pub fn bootstrapped(&self) -> bool {
        self.max_bootstrap_percent >= 100
    }
}

/// Minimal SOCKS5 client with username/password auth (circuit isolation).
pub async fn socks5_connect(
    proxy_port: u16,
    host: &str,
    port: u16,
    isolation_user: &str,
    io_timeout: Duration,
) -> Result<TcpStream, String> {
    if host.is_empty() || host.len() > 255 {
        return Err("socks_bad_host".to_string());
    }
    let mut s = timeout(io_timeout, TcpStream::connect(("127.0.0.1", proxy_port)))
        .await
        .map_err(|_| "socks_connect_timeout".to_string())?
        .map_err(|e| format!("socks_connect:{}", e.kind()))?;
    let _ = s.set_nodelay(true);
    let io = async {
        s.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await?;
        if m != [0x05, 0x02] {
            return Err(std::io::Error::other("socks_auth_method_rejected"));
        }
        let user = isolation_user.as_bytes();
        let user = &user[..user.len().min(255)];
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(1);
        auth.push(b'x');
        s.write_all(&auth).await?;
        let mut ar = [0u8; 2];
        s.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            return Err(std::io::Error::other("socks_auth_failed"));
        }
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[1] != 0 {
            return Err(std::io::Error::other(format!("socks_reply_{}", head[1])));
        }
        let skip = match head[3] {
            0x01 => 6,
            0x04 => 18,
            0x03 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await?;
                usize::from(l[0]) + 2
            }
            _ => return Err(std::io::Error::other("socks_bad_atyp")),
        };
        let mut sink = vec![0u8; skip];
        s.read_exact(&mut sink).await?;
        Ok::<(), std::io::Error>(())
    };
    match timeout(io_timeout, io).await {
        Ok(Ok(())) => Ok(s),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("socks_handshake_timeout".to_string()),
    }
}

/// Performs `GET` over an established stream; returns `(status, body)`.
pub async fn http_get<S>(
    mut stream: S,
    host: &str,
    path: &str,
    max_body: usize,
    io_timeout: Duration,
) -> Result<(u16, Vec<u8>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tor-bridge-engine/4\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let work = async {
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = match stream.read(&mut chunk).await {
                Ok(n) => n,
                // Servers that close TLS without close_notify after sending the
                // full response: treat as EOF once data has arrived.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => 0,
                Err(e) => return Err(e),
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > max_body + 16384 {
                break;
            }
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    };
    let raw = match timeout(io_timeout, work).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return Err(format!("http_io:{}", e.kind())),
        Err(_) => return Err("http_timeout".to_string()),
    };
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "http_no_header_end".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "http_bad_status".to_string())?;
    Ok((status, raw[split + 4..].to_vec()))
}

#[cfg(not(all(target_arch = "arm", target_env = "musl")))]
fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls_config:{e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// SOCKS5 connect (isolated circuit) + optional TLS (port 443) + HTTP GET.
pub async fn fetch_via_socks(
    proxy_port: u16,
    host: &str,
    port: u16,
    path: &str,
    isolation_user: &str,
    max_body: usize,
    io_timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let s = socks5_connect(proxy_port, host, port, isolation_user, io_timeout).await?;
    #[cfg(not(all(target_arch = "arm", target_env = "musl")))]
    if port == 443 {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| "tls_bad_server_name".to_string())?;
        let tls = timeout(io_timeout, tls_connector()?.connect(name, s))
            .await
            .map_err(|_| "tls_handshake_timeout".to_string())?
            .map_err(|e| format!("tls_handshake:{:?}", e.kind()))?;
        return http_get(tls, host, path, max_body, io_timeout).await;
    }
    #[cfg(all(target_arch = "arm", target_env = "musl"))]
    if port == 443 {
        let _ = s;
        return Err("unsupported_target: ARMv7-musl CI-only".to_string());
    }
    http_get(s, host, path, max_body, io_timeout).await
}

/// Verifies the body of the Tor check service says the request used Tor.
pub fn body_confirms_tor(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("\"IsTor\":true")
}

fn jitter_of(rtts: &[f64]) -> f64 {
    if rtts.len() < 2 {
        return 0.0;
    }
    rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
}

/// Runs one real Tor session from a prepared `torrc` and measures it.
///
/// Returns `Err` only for *setup/infrastructure* failures (spawn, no SOCKS
/// listener); bridge faults are reported inside the `LiveObservation`.
pub async fn run_tor_session(
    cfg: &TorProbeConfig,
    torrc: &str,
    data_dir: &Path,
    request_isolation_tag: &str,
) -> Result<LiveObservation, ProbeSetupError> {
    std::fs::create_dir_all(data_dir).map_err(|e| ProbeSetupError::SpawnFailed(e.to_string()))?;
    let rc_path = data_dir.with_extension("torrc");
    std::fs::write(&rc_path, torrc).map_err(|e| ProbeSetupError::SpawnFailed(e.to_string()))?;

    let mut child = Command::new(&cfg.tor_bin)
        .arg("-f")
        .arg(&rc_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| ProbeSetupError::SpawnFailed(e.kind().to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ProbeSetupError::SpawnFailed("no_stdout".to_string()))?;
    let mut lines = BufReader::new(stdout).lines();

    let mut obs = LiveObservation::default();
    let start = Instant::now();
    let mut last_progress = start;
    let mut socks_port: Option<u16> = None;
    let hard_deadline = start + cfg.bootstrap_timeout;
    let mut log_ended = false;

    while !obs.bootstrapped() {
        let now = Instant::now();
        let limit = hard_deadline.min(last_progress + cfg.stall_timeout);
        if now >= limit {
            obs.stalled = true;
            break;
        }
        match timeout(limit - now, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if socks_port.is_none() {
                    socks_port = parse_socks_listener(&line);
                }
                if let Some(n) = parse_bootstrap_line(&line) {
                    if n.percent > obs.max_bootstrap_percent {
                        obs.max_bootstrap_percent = n.percent;
                        obs.last_tag = n.tag.clone();
                        last_progress = Instant::now();
                    }
                    if n.percent >= 10 {
                        obs.transport_connected = true;
                    }
                    if n.percent >= 15 {
                        obs.handshake_done = true;
                    }
                } else if is_bootstrap_failure_line(&line) {
                    obs.bootstrap_failure = Some(classify_bootstrap_failure(&line));
                    break;
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => {
                log_ended = true;
                break;
            }
            Err(_) => {
                obs.stalled = true;
                break;
            }
        }
    }
    obs.bootstrap_ms = start.elapsed().as_secs_f64() * 1000.0;

    if log_ended && !obs.bootstrapped() && obs.max_bootstrap_percent == 0 && socks_port.is_none() {
        let _ = child.kill().await;
        return Err(ProbeSetupError::SpawnFailed(
            "tor_exited_immediately".to_string(),
        ));
    }

    if obs.bootstrapped() {
        let Some(port) = socks_port else {
            let _ = child.kill().await;
            return Err(ProbeSetupError::NoSocksListener);
        };
        measure_through_socks(cfg, port, request_isolation_tag, &mut obs).await;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
    Ok(obs)
}

async fn measure_through_socks(
    cfg: &TorProbeConfig,
    port: u16,
    tag: &str,
    obs: &mut LiveObservation,
) {
    obs.rounds_attempted = cfg.rounds;
    for round in 0..cfg.rounds {
        let user = format!("{tag}-r{round}");
        let t0 = Instant::now();
        let result = fetch_via_socks(
            port,
            &cfg.check_host,
            cfg.check_port,
            &cfg.check_path,
            &user,
            4096,
            cfg.request_timeout,
        )
        .await;
        match result {
            Ok((200, body)) if body_confirms_tor(&body) => {
                obs.rounds_ok += 1;
                obs.fetched_bytes += body.len() as u64;
                obs.round_rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            Ok((status, _)) => {
                obs.last_request_error = Some(format!("check_not_tor_or_status_{status}"));
            }
            Err(e) => obs.last_request_error = Some(e),
        }
    }

    if let Some((host, bport, path)) = cfg.bulk_target.clone() {
        let t0 = Instant::now();
        let r = fetch_via_socks(
            port,
            &host,
            bport,
            &path,
            &format!("{tag}-bulk"),
            cfg.max_bulk_bytes,
            cfg.request_timeout * 2,
        )
        .await;
        match r {
            Ok((200, body)) if !body.is_empty() => {
                let secs = t0.elapsed().as_secs_f64().max(0.001);
                obs.bulk_ok = true;
                obs.fetched_bytes += body.len() as u64;
                obs.throughput_kbps = (body.len() as f64 * 8.0 / 1000.0) / secs;
            }
            Ok(_) => obs.last_request_error = Some("bulk_bad_status_or_empty".to_string()),
            Err(e) => {
                obs.transfer_stalled = e.contains("timeout");
                obs.last_request_error = Some(e);
            }
        }
    }
    // Throughput must reflect real bytes; if no bulk object was possible fall
    // back to the (small) real check payloads rather than inventing a number.
    if !obs.bulk_ok && obs.rounds_ok > 0 {
        let total_secs: f64 = obs.round_rtts_ms.iter().sum::<f64>() / 1000.0;
        if total_secs > 0.0 {
            obs.throughput_kbps = (obs.fetched_bytes as f64 * 8.0 / 1000.0) / total_secs;
        }
    }
}

/// Identity of one candidate bridge to probe.
#[derive(Debug, Clone)]
pub struct BridgeCandidate {
    pub bridge_id: String,
    pub raw_line: String,
    pub default_transport: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub asn: Option<String>,
}

fn base_proof(
    c: &BridgeCandidate,
    transport: &str,
    kind: EvidenceKind,
    cfg: &TorProbeConfig,
) -> MultiStageProbeProof {
    MultiStageProbeProof {
        bridge_id: c.bridge_id.clone(),
        raw_line: c.raw_line.clone(),
        transport: transport.to_string(),
        host: c.host.clone(),
        port: c.port,
        fingerprint: c.fingerprint.clone(),
        asn: c.asn.clone(),
        observed_at: Utc::now().to_rfc3339(),
        vantage: cfg.vantage.clone(),
        stage1: Stage1HandshakeEvidence {
            passed: false,
            tcp_connected: false,
            tls_or_pt_negotiated: false,
            handshake_rtt_ms: 0.0,
            protocol_layer: format!("tor+{transport}"),
            sni_used: None,
            alpn_or_banner: None,
            error_class: None,
        },
        stage2: Stage2BootstrapEvidence {
            passed: false,
            bootstrap_percent: 0,
            phase_tag: "not_started".to_string(),
            bootstrap_duration_ms: 0.0,
            stalled_mid_bootstrap: false,
            error_detail: None,
        },
        stage3: Stage3CircuitEvidence {
            passed: false,
            rounds_attempted: 0,
            rounds_succeeded: 0,
            round_rtts_ms: Vec::new(),
            mean_rtt_ms: 0.0,
            jitter_ms: 0.0,
            throughput_kbps: 0.0,
            transfer_stalled: false,
        },
        evidence: kind,
        tor_version: cfg.tor_version.clone(),
        real_request_ok: false,
        fetched_bytes: 0,
    }
}

/// Converts a live observation to a proof with strictly observed fields.
pub fn observation_to_proof(
    c: &BridgeCandidate,
    transport: &str,
    cfg: &TorProbeConfig,
    obs: &LiveObservation,
) -> MultiStageProbeProof {
    let mut p = base_proof(c, transport, EvidenceKind::LiveTor, cfg);
    let stage1_ok = obs.handshake_done;
    p.stage1 = Stage1HandshakeEvidence {
        passed: stage1_ok,
        // "connected" means the bridge completed Tor's handshake. A bridge
        // that merely accepted the socket (stuck at 10 %) is a plain failure,
        // not a "passed Stage 1, failed later" deception pattern.
        tcp_connected: stage1_ok,
        tls_or_pt_negotiated: stage1_ok,
        handshake_rtt_ms: if stage1_ok { obs.bootstrap_ms } else { 0.0 },
        protocol_layer: format!("tor+{transport}"),
        sni_used: None,
        alpn_or_banner: stage1_ok.then(|| format!("tor_bootstrap_{}", obs.last_tag)),
        error_class: if stage1_ok {
            None
        } else if obs.stalled {
            Some("pt_or_bridge_connect_stalled".to_string())
        } else {
            Some(
                obs.bootstrap_failure
                    .clone()
                    .unwrap_or_else(|| "bridge_unreachable".to_string()),
            )
        },
    };
    let bootstrapped = obs.bootstrapped();
    p.stage2 = Stage2BootstrapEvidence {
        passed: bootstrapped,
        bootstrap_percent: obs.max_bootstrap_percent,
        phase_tag: if obs.last_tag.is_empty() {
            "not_started".to_string()
        } else {
            obs.last_tag.clone()
        },
        bootstrap_duration_ms: (obs.bootstrap_ms * 100.0).round() / 100.0,
        stalled_mid_bootstrap: !bootstrapped && obs.max_bootstrap_percent > 0,
        error_detail: if bootstrapped {
            None
        } else if obs.stalled {
            Some(format!(
                "bootstrap_stalled_at_{}",
                obs.max_bootstrap_percent
            ))
        } else {
            obs.bootstrap_failure.clone()
        },
    };
    let majority = obs.rounds_attempted > 0 && obs.rounds_ok * 2 >= obs.rounds_attempted;
    let mean = if obs.round_rtts_ms.is_empty() {
        0.0
    } else {
        obs.round_rtts_ms.iter().sum::<f64>() / obs.round_rtts_ms.len() as f64
    };
    let stage3_ok = bootstrapped && majority && obs.rounds_ok > 0 && !obs.transfer_stalled;
    p.stage3 = Stage3CircuitEvidence {
        passed: stage3_ok,
        rounds_attempted: obs.rounds_attempted,
        rounds_succeeded: obs.rounds_ok,
        round_rtts_ms: obs
            .round_rtts_ms
            .iter()
            .map(|x| (x * 100.0).round() / 100.0)
            .collect(),
        mean_rtt_ms: (mean * 100.0).round() / 100.0,
        jitter_ms: (jitter_of(&obs.round_rtts_ms) * 100.0).round() / 100.0,
        throughput_kbps: (obs.throughput_kbps * 100.0).round() / 100.0,
        transfer_stalled: bootstrapped && (obs.transfer_stalled || !majority),
    };
    p.real_request_ok = obs.rounds_ok > 0;
    p.fetched_bytes = obs.fetched_bytes;
    p
}

fn unavailable_proof(
    c: &BridgeCandidate,
    transport: &str,
    cfg: &TorProbeConfig,
    why: &ProbeSetupError,
) -> MultiStageProbeProof {
    let mut p = base_proof(c, transport, EvidenceKind::Unavailable, cfg);
    p.stage1.error_class = Some(why.to_string());
    p.stage2.error_detail = Some(why.to_string());
    p
}

fn probe_dir(cfg: &TorProbeConfig, label: &str) -> PathBuf {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    cfg.work_root
        .join(format!("{label}-{}-{seq}", std::process::id()))
}

/// Probes one bridge with a real Tor client. Never panics; infrastructure
/// failures yield `EvidenceKind::Unavailable`.
pub async fn probe_bridge_with_tor(
    cfg: &TorProbeConfig,
    c: &BridgeCandidate,
) -> MultiStageProbeProof {
    let (transport, body) = match normalize_bridge_line(&c.raw_line, &c.default_transport) {
        Ok(v) => v,
        Err(e) => return unavailable_proof(c, &c.default_transport, cfg, &e),
    };
    let dir = probe_dir(cfg, "bp");
    let rc = match build_bridge_torrc(cfg, &transport, &body, &dir) {
        Ok(rc) => rc,
        Err(e) => return unavailable_proof(c, &transport, cfg, &e),
    };
    let tag = format!("p{}", PROBE_SEQ.load(Ordering::Relaxed));
    let result = run_tor_session(cfg, &rc, &dir, &tag).await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(dir.with_extension("torrc"));
    match result {
        Ok(obs) => observation_to_proof(c, &transport, cfg, &obs),
        Err(e) => unavailable_proof(c, &transport, cfg, &e),
    }
}

/// Result of the known-good control (direct Tor, no bridge).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DirectTorCanary {
    pub bootstrapped: bool,
    pub request_ok: bool,
    pub bootstrap_ms: f64,
    pub tor_version: Option<String>,
    pub detail: String,
}

/// Known-good control: if Tor cannot reach 100 % directly and fetch through
/// SOCKS, the runner itself is unhealthy and bridge demotions must freeze.
pub async fn run_direct_tor_canary(cfg: &TorProbeConfig) -> DirectTorCanary {
    let dir = probe_dir(cfg, "canary");
    let rc = build_direct_torrc(&dir);
    let res = run_tor_session(cfg, &rc, &dir, "canary").await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(dir.with_extension("torrc"));
    match res {
        Ok(o) => DirectTorCanary {
            bootstrapped: o.bootstrapped(),
            request_ok: o.rounds_ok > 0,
            bootstrap_ms: o.bootstrap_ms,
            tor_version: cfg.tor_version.clone(),
            detail: format!(
                "bootstrap={}% rounds_ok={}/{} last_error={}",
                o.max_bootstrap_percent,
                o.rounds_ok,
                o.rounds_attempted,
                o.last_request_error.unwrap_or_default()
            ),
        },
        Err(e) => DirectTorCanary {
            bootstrapped: false,
            request_ok: false,
            bootstrap_ms: 0.0,
            tor_version: cfg.tor_version.clone(),
            detail: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TorProbeConfig {
        TorProbeConfig {
            tor_bin: PathBuf::from("/usr/bin/tor"),
            tor_version: Some("Tor version test".into()),
            obfs4_bin: Some(PathBuf::from("/usr/bin/lyrebird")),
            snowflake_bin: None,
            webtunnel_bin: None,
            bootstrap_timeout: Duration::from_secs(5),
            stall_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            rounds: 3,
            check_host: "check.test".into(),
            check_port: 80,
            check_path: "/api/ip".into(),
            bulk_target: None,
            max_bulk_bytes: 1024,
            work_root: std::env::temp_dir(),
            vantage: ProbeVantageKind::GithubActionsRunner,
        }
    }

    #[test]
    fn parses_real_tor_bootstrap_lines() {
        let n = parse_bootstrap_line(
            "Nov 28 20:30:16.000 [notice] Bootstrapped 75% (enough_dirinfo): Loaded enough directory info to build circuits",
        )
        .unwrap();
        assert_eq!(n.percent, 75);
        assert_eq!(n.tag, "enough_dirinfo");
        assert_eq!(
            parse_bootstrap_line("[notice] Bootstrapped 100% (done): Done")
                .unwrap()
                .percent,
            100
        );
        assert!(parse_bootstrap_line("[notice] Bootstrapped 140% (x): y").is_none());
        assert!(parse_bootstrap_line("unrelated line").is_none());
    }

    #[test]
    fn classifies_bootstrap_failures_without_leaking_addresses() {
        let line = "Nov 28 20:43:27.000 [warn] Problem bootstrapping. Stuck at 10% (conn_done): Connected to a relay. (DONE; DONE; count 1; recommendation warn; host 3C2A6DB0 at 103.17.153.56:33407)";
        let c = classify_bootstrap_failure(line);
        assert_eq!(c, "bootstrap_failed_at_10_conn_done");
        assert!(!c.contains("103.17"));
        assert_eq!(
            classify_bootstrap_failure("[warn] Problem bootstrapping."),
            "bootstrap_problem_unparsed"
        );
    }

    #[test]
    fn parses_socks_listener_lines() {
        assert_eq!(
            parse_socks_listener("[notice] Socks listener listening on port 46863."),
            Some(46863)
        );
        assert_eq!(
            parse_socks_listener(
                "[notice] Opened Socks listener connection (ready) on 127.0.0.1:46863"
            ),
            Some(46863)
        );
        assert_eq!(parse_socks_listener("nothing"), None);
    }

    #[test]
    fn torrc_injection_is_rejected() {
        let evil = "obfs4 1.2.3.4:443 AAAA cert=x\nControlPort 9051";
        assert_eq!(
            normalize_bridge_line(evil, "obfs4"),
            Err(ProbeSetupError::InvalidBridgeLine("control_or_non_ascii"))
        );
        assert!(normalize_bridge_line("", "obfs4").is_err());
        assert!(normalize_bridge_line(&"a".repeat(2000), "obfs4").is_err());
    }

    #[test]
    fn normalizes_vanilla_and_pt_lines() {
        let (t, b) = normalize_bridge_line(
            "Bridge 1.2.3.4:443 06C9034124A0E8D401E3378F17CA7F9EE00E94EE",
            "vanilla",
        )
        .unwrap();
        assert_eq!(t, "vanilla");
        assert!(b.starts_with("1.2.3.4:443"));
        let (t, b) =
            normalize_bridge_line("obfs4 1.2.3.4:443 FP cert=abc iat-mode=0", "obfs4").unwrap();
        assert_eq!(t, "obfs4");
        assert!(b.starts_with("1.2.3.4:443"));
        assert!(normalize_bridge_line("obfs4", "obfs4").is_err());
    }

    #[test]
    fn torrc_has_pt_and_isolation_and_rejects_missing_binary() {
        let rc = build_bridge_torrc(
            &cfg(),
            "obfs4",
            "1.2.3.4:443 FP cert=abc iat-mode=0",
            Path::new("/tmp/x"),
        )
        .unwrap();
        assert!(rc.contains("UseBridges 1"));
        assert!(rc.contains("ClientTransportPlugin obfs4,meek_lite exec /usr/bin/lyrebird"));
        assert!(rc.contains("Bridge obfs4 1.2.3.4:443 FP cert=abc iat-mode=0"));
        assert!(rc.contains("SocksPort auto IsolateSOCKSAuth"));
        assert_eq!(rc.matches("Bridge ").count(), 1);
        assert_eq!(
            build_bridge_torrc(&cfg(), "snowflake", "x", Path::new("/tmp/x")),
            Err(ProbeSetupError::UnsupportedTransport("snowflake".into()))
        );
        assert!(build_bridge_torrc(&cfg(), "bogus", "x", Path::new("/tmp/x")).is_err());
        let v =
            build_bridge_torrc(&cfg(), "vanilla", "1.2.3.4:443 FP", Path::new("/tmp/x")).unwrap();
        assert!(!v.contains("ClientTransportPlugin"));
        assert!(v.contains("Bridge 1.2.3.4:443 FP"));
    }

    #[test]
    fn tor_check_body_must_confirm_istor() {
        assert!(body_confirms_tor(br#"{"IsTor":true,"IP":"1.2.3.4"}"#));
        assert!(body_confirms_tor(b"{ \"IsTor\" : true }"));
        assert!(!body_confirms_tor(br#"{"IsTor":false,"IP":"1.2.3.4"}"#));
        assert!(!body_confirms_tor(b"<html>captive portal</html>"));
    }

    #[test]
    fn transport_support_matrix() {
        let c = cfg();
        assert!(c.supports_transport("vanilla"));
        assert!(c.supports_transport("obfs4"));
        assert!(!c.supports_transport("snowflake"));
        assert!(!c.supports_transport("webtunnel"));
        assert!(!c.supports_transport("conjure"));
    }
}
