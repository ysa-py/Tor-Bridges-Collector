#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use aegistor_core::ai::{context_features, BridgeStats, LinUcb};
use aegistor_core::antidpi::default_waterfall;
use aegistor_core::bridge::{parse_bridge_list, Transport};
use aegistor_core::export::{export_orbot, export_plain, export_torrc};
use aegistor_core::pipeline::{verdict, Evidence, Stage, Vantage};
use aegistor_core::sync_bundle::{
    decode_bundle, encode_bundle, qr_chunks, qr_reassemble, OfflineBundle,
};
use serde::Serialize;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;

/// Hard IPC input caps. The webview is untrusted input surface: an unbounded
/// paste must not be able to exhaust memory or stall the async runtime.
/// 4 MiB / 50k lines is far above any `bridge/` collector file.
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_INPUT_LINES: usize = 50_000;
const MAX_QR_LINES: usize = 5_000;
const MAX_LINE_BYTES: usize = 4096;
/// Real QR chunks are <=700 payload chars plus the `AEGISTOR-QR i/total `
/// header; anything longer is not a chunk this app produced.
const MAX_QR_CHUNK_BYTES: usize = 2048;

/// Thread-safe native state. Only real, measured-on-this-device facts live
/// here (size of the last Stage-1 parse); nothing is persisted natively and
/// nothing leaves the device.
#[derive(Default)]
struct Inner {
    bridge_count: usize,
    last_parse_unix: i64,
}

#[derive(Default)]
struct AppState(Mutex<Inner>);

impl AppState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock must not turn into a panic across the IPC boundary;
        // the guarded data is plain counters and stays consistent.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Serialize)]
struct AppStatus {
    version: String,
    bridge_count: usize,
    /// Unix time of the last Stage-1 parse on this device (0 = none yet).
    last_parse_unix: i64,
    waterfall: Vec<String>,
    /// False until a trained on-device model exists. The LinUCB used for
    /// ranking is an untrained prior; claiming `ai_ready: true` would be a
    /// fabricated capability.
    ai_ready: bool,
    preview: bool,
}

#[derive(Serialize)]
struct BridgeInfo {
    line: String,
    transport: String,
    host: String,
    port: u16,
    verdict: String,
    score: f64,
    explanation: String,
}

#[derive(Serialize)]
struct ParseResult {
    accepted: Vec<BridgeInfo>,
    rejected: usize,
    duplicates: usize,
}

#[derive(Serialize)]
struct ExportResult {
    text: String,
    delivered: usize,
    skipped: usize,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Deterministic transport prior (same values as the frontend preview).
/// A prior for ranking only — not a measurement of any bridge or ISP.
fn transport_prior(t: Transport) -> f64 {
    match t {
        Transport::WebTunnel => 0.9,
        Transport::Snowflake => 0.8,
        Transport::Obfs4 => 0.7,
        Transport::Conjure => 0.6,
        Transport::MeekLite => 0.5,
        Transport::Vanilla => 0.3,
    }
}

/// A non-finite score would serialize as JSON `null` and crash the UI's
/// `score.toFixed()`. Fall back to the documented transport prior.
fn sanitize_score(score: f64, prior: f64) -> f64 {
    if score.is_finite() {
        score
    } else {
        prior
    }
}

fn validate_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "input too large: {} bytes (limit {MAX_INPUT_BYTES})",
            text.len()
        ));
    }
    let lines = text.lines().count();
    if lines > MAX_INPUT_LINES {
        return Err(format!("too many lines: {lines} (limit {MAX_INPUT_LINES})"));
    }
    Ok(())
}

#[tauri::command]
async fn app_status(state: State<'_, AppState>) -> Result<AppStatus, String> {
    let (bridge_count, last_parse_unix) = {
        let inner = state.lock();
        (inner.bridge_count, inner.last_parse_unix)
    };
    Ok(AppStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        bridge_count,
        last_parse_unix,
        waterfall: default_waterfall()
            .iter()
            .map(|t| t.as_str().to_string())
            .collect(),
        ai_ready: false,
        preview: false,
    })
}

/// Stage-1 validation only. Verdict is SYNTAX VALID, never VERIFIED:
/// verification requires Stage-4 data transfer on this device.
/// Async so a large paste never blocks the UI/main thread.
#[tauri::command]
async fn parse_bridges(text: String, state: State<'_, AppState>) -> Result<ParseResult, String> {
    validate_text(&text)?;
    let (accepted, rejected, duplicates) = parse_bridge_list(&text);
    // Untrained LinUCB prior: identical empty stats for every bridge, so the
    // only differentiator is the documented transport prior. We deliberately
    // do NOT surface `explain()` here: with default stats it would print
    // invented numbers (50% success, 0 ms RTT, 0% reset risk) that look
    // like measurements but are pure priors.
    let model = LinUcb::new(7, 0.5);
    let stats = BridgeStats::default();
    let observed_at_unix = now_unix();
    let hour_utc = ((observed_at_unix / 3600) % 24) as usize;
    let infos = accepted
        .iter()
        .map(|b| {
            let ev = Evidence {
                stage: Stage::S1Syntax,
                vantage: Vantage::OnDevice,
                success: true,
                rtt_ms: None,
                jitter_ms: None,
                packet_loss_pct: None,
                bytes_transferred: 0,
                circuit_built: false,
                failure: None,
                observed_at_unix,
            };
            let prior = transport_prior(b.transport);
            let score = sanitize_score(
                model.score(&context_features(&stats, hour_utc, prior)),
                prior,
            );
            BridgeInfo {
                line: b.to_line(),
                transport: b.transport.as_str().to_string(),
                host: b.host.clone(),
                port: b.port,
                verdict: verdict(&[ev]).label().to_string(),
                score,
                explanation: format!(
                    "untrained local prior for {} (prior {prior:.1}); no Stage 2-4 \
                     evidence, RTT/success not measured — UNVERIFIED",
                    b.transport.as_str()
                ),
            }
        })
        .collect();
    {
        let mut inner = state.lock();
        inner.bridge_count = accepted.len();
        inner.last_parse_unix = observed_at_unix;
    }
    Ok(ParseResult {
        accepted: infos,
        rejected: rejected.len(),
        duplicates,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Orbot,
    Torrc,
    Plain,
}

fn parse_export_format(format: &str) -> Result<ExportFormat, String> {
    match format {
        "orbot" => Ok(ExportFormat::Orbot),
        "torrc" => Ok(ExportFormat::Torrc),
        "plain" => Ok(ExportFormat::Plain),
        // Never silently fall back: a typo'd format delivering the wrong
        // export shape is a correctness bug, not a convenience.
        other => Err(format!(
            "unknown export format: {other:?} (expected orbot|torrc|plain)"
        )),
    }
}

#[tauri::command]
async fn export_bridges(text: String, format: String) -> Result<ExportResult, String> {
    validate_text(&text)?;
    let format = parse_export_format(&format)?;
    let (accepted, _, _) = parse_bridge_list(&text);
    let r = match format {
        ExportFormat::Orbot => export_orbot(&accepted, None),
        ExportFormat::Torrc => export_torrc(&accepted),
        ExportFormat::Plain => export_plain(&accepted),
    };
    Ok(ExportResult {
        text: r.text,
        delivered: r.delivered,
        skipped: r.skipped_unsupported,
    })
}

#[tauri::command]
async fn wipe_cache(state: State<'_, AppState>) -> Result<String, String> {
    // Actually clear the native in-memory state and report what was cleared.
    // There is no persistent native store and no telemetry in this build;
    // frontend localStorage is wiped by the frontend itself.
    let cleared = {
        let mut inner = state.lock();
        let n = inner.bridge_count;
        *inner = Inner::default();
        n
    };
    Ok(format!(
        "native in-memory state cleared ({cleared} catalog entries); \
         no persistent native store or telemetry exists in this build"
    ))
}

/// The checksummed bundle contains raw newlines, so chunking it directly
/// produces multi-line chunks that cannot survive copy/paste reassembly
/// (the app's own encode output would fail its own decode). The app layer
/// therefore base64-armours the bundle before chunking: every chunk is a
/// single line with no spaces. Preview (ipc.ts) uses the identical armour.
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("invalid base64 payload length".to_string());
    }
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok(u32::from(c - b'A')),
            b'a'..=b'z' => Ok(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(c - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character".to_string()),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, quad) in bytes.chunks(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let pad = quad.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (!last || pad > 2 || quad[..4 - pad].contains(&b'=')) {
            return Err("invalid base64 padding".to_string());
        }
        let mut n: u32 = 0;
        for &c in quad {
            n = (n << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// QR-share encode: checksummed, base64-armoured bundle split into copyable
/// single-line `AEGISTOR-QR i/total payload` chunks.
/// Camera scanning is UNVERIFIED / not implemented.
#[tauri::command]
async fn qr_encode(lines: Vec<String>) -> Result<Vec<String>, String> {
    if lines.is_empty() {
        return Err("nothing to encode: no bridge lines".to_string());
    }
    if lines.len() > MAX_QR_LINES {
        return Err(format!(
            "too many lines: {} (limit {MAX_QR_LINES})",
            lines.len()
        ));
    }
    let mut total = 0usize;
    for line in &lines {
        if line.trim().is_empty() || line.len() > MAX_LINE_BYTES {
            return Err("bridge line empty or longer than 4096 bytes".to_string());
        }
        total += line.len();
        if total > MAX_INPUT_BYTES {
            return Err("payload too large".to_string());
        }
    }
    let bundle = OfflineBundle {
        created_at_unix: now_unix(),
        source: "aegistor".to_string(),
        lines,
    };
    Ok(qr_chunks(
        &b64_encode(encode_bundle(&bundle)?.as_bytes()),
        700,
    ))
}

/// QR-share import: reassemble chunks, un-armour, and verify the bundle
/// checksum before returning any line. Corrupt/tampered payloads and any
/// non-chunk line are rejected (strict: silently ignoring lines could hide
/// a truncated paste).
#[tauri::command]
async fn qr_decode(text: String) -> Result<Vec<String>, String> {
    validate_text(&text)?;
    let chunks: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.trim().is_empty())
        .collect();
    if chunks.is_empty() {
        return Err("no AEGISTOR-QR chunks found".to_string());
    }
    if chunks.iter().any(|c| c.len() > MAX_QR_CHUNK_BYTES) {
        return Err("QR chunk line too long".to_string());
    }
    let armoured = qr_reassemble(&chunks)?;
    let raw = b64_decode(&armoured)?;
    let bundle_text =
        String::from_utf8(raw).map_err(|_| "bundle payload is not valid UTF-8".to_string())?;
    Ok(decode_bundle(&bundle_text)?.lines)
}

fn main() {
    let result = tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            app_status,
            parse_bridges,
            export_bridges,
            wipe_cache,
            qr_encode,
            qr_decode
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("AegisTor failed to start: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_caps_enforced() {
        assert!(validate_text("obfs4 1.2.3.4:443").is_ok());
        assert!(validate_text(&"x".repeat(MAX_INPUT_BYTES + 1)).is_err());
        assert!(validate_text(&"x\n".repeat(MAX_INPUT_LINES + 1)).is_err());
    }

    #[test]
    fn unknown_export_format_is_error_not_plain() {
        assert_eq!(parse_export_format("orbot"), Ok(ExportFormat::Orbot));
        assert_eq!(parse_export_format("torrc"), Ok(ExportFormat::Torrc));
        assert_eq!(parse_export_format("plain"), Ok(ExportFormat::Plain));
        assert!(parse_export_format("json").is_err());
        assert!(parse_export_format("").is_err());
    }

    #[test]
    fn transport_prior_orders_waterfall() {
        assert!(transport_prior(Transport::WebTunnel) > transport_prior(Transport::Snowflake));
        assert!(transport_prior(Transport::Snowflake) > transport_prior(Transport::Obfs4));
        assert!(transport_prior(Transport::Obfs4) > transport_prior(Transport::Vanilla));
    }

    #[test]
    fn base64_roundtrip_and_rejects_garbage() {
        for data in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"AEGISTOR-BUNDLE-v1\nabc\n{}",
        ] {
            if data.is_empty() {
                assert_eq!(b64_encode(data), "");
                continue;
            }
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
        assert!(b64_decode("!!!=").is_err());
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("ab=c").is_err());
    }

    #[test]
    fn non_finite_score_falls_back_to_prior() {
        assert_eq!(sanitize_score(0.42, 0.9), 0.42);
        assert_eq!(sanitize_score(f64::NAN, 0.9), 0.9);
        assert_eq!(sanitize_score(f64::INFINITY, 0.3), 0.3);
        assert_eq!(sanitize_score(f64::NEG_INFINITY, 0.3), 0.3);
    }

    #[test]
    fn state_wipe_clears_count() {
        let state = AppState::default();
        state.lock().bridge_count = 7;
        assert_eq!(state.lock().bridge_count, 7);
        *state.lock() = Inner::default();
        assert_eq!(state.lock().bridge_count, 0);
    }
}
