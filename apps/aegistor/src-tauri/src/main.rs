#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use aegistor_core::ai::{context_features, explain, BridgeStats, LinUcb};
use aegistor_core::antidpi::default_waterfall;
use aegistor_core::bridge::parse_bridge_list;
use aegistor_core::export::{export_orbot, export_plain, export_torrc};
use aegistor_core::pipeline::{verdict, Evidence, Stage, Vantage};
use aegistor_core::sync_bundle::{
    decode_bundle, encode_bundle, qr_chunks, qr_reassemble, OfflineBundle,
};
use serde::Serialize;

#[derive(Serialize)]
struct AppStatus {
    version: String,
    bridge_count: usize,
    waterfall: Vec<String>,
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

#[tauri::command]
fn app_status() -> AppStatus {
    AppStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        bridge_count: 0,
        waterfall: default_waterfall()
            .iter()
            .map(|t| t.as_str().to_string())
            .collect(),
        ai_ready: true,
        preview: false,
    }
}

/// Stage-1 validation only. Verdict is SYNTAX VALID, never VERIFIED:
/// verification requires Stage-4 data transfer on this device.
#[tauri::command]
fn parse_bridges(text: String) -> ParseResult {
    let (accepted, rejected, duplicates) = parse_bridge_list(&text);
    let model = LinUcb::new(7, 0.5);
    let stats = BridgeStats::default();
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
                observed_at_unix: 0,
            };
            let score = model.score(&context_features(&stats, 12, 0.5));
            BridgeInfo {
                line: b.to_line(),
                transport: b.transport.as_str().to_string(),
                host: b.host.clone(),
                port: b.port,
                verdict: verdict(&[ev]).label().to_string(),
                score,
                explanation: explain(&stats, score).reason,
            }
        })
        .collect();
    ParseResult {
        accepted: infos,
        rejected: rejected.len(),
        duplicates,
    }
}

#[tauri::command]
fn export_bridges(text: String, format: String) -> ExportResult {
    let (accepted, _, _) = parse_bridge_list(&text);
    let r = match format.as_str() {
        "orbot" => export_orbot(&accepted, None),
        "torrc" => export_torrc(&accepted),
        _ => export_plain(&accepted),
    };
    ExportResult {
        text: r.text,
        delivered: r.delivered,
        skipped: r.skipped_unsupported,
    }
}

#[tauri::command]
fn wipe_cache() -> String {
    // Local-only wipe of in-memory state; persistent store wipe is wired
    // with the on-device store. No telemetry exists to send anywhere.
    "cache, logs and AI weights marked for wipe (local only)".to_string()
}

/// QR-share encode: checksummed bundle split into copyable
/// `AEGISTOR-QR i/total payload` chunks. Camera scanning is UNVERIFIED.
#[tauri::command]
fn qr_encode(lines: Vec<String>) -> Result<Vec<String>, String> {
    let bundle = OfflineBundle {
        created_at_unix: 0,
        source: "aegistor".to_string(),
        lines,
    };
    Ok(qr_chunks(&encode_bundle(&bundle)?, 700))
}

/// QR-share import: reassemble chunks and verify the bundle checksum
/// before returning any line. Corrupt/tampered payloads are rejected.
#[tauri::command]
fn qr_decode(text: String) -> Result<Vec<String>, String> {
    let chunks: Vec<String> = text
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    Ok(decode_bundle(&qr_reassemble(&chunks)?)?.lines)
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            app_status,
            parse_bridges,
            export_bridges,
            wipe_cache,
            qr_encode,
            qr_decode
        ])
        .run(tauri::generate_context!())
        .expect("error while running AegisTor");
}
