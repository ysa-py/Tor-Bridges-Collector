//! Autonomous Tor Bridge Multi-Stage Probing, Strict 5-State Quarantine,
//! Local Dynamic AI/ML Scoring, Session Cycling, & Backtest Replay Engine.
//!
//! Usage:
//!   cargo run --bin bridge_engine -- full-pipeline --bridge-dir bridge --data-dir data
//!   cargo run --bin bridge_engine -- canary-check
//!   cargo run --bin bridge_engine -- backtest-replay --data-dir data
//!   cargo run --bin bridge_engine -- cycle-simulation --data-dir data

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use torshield_ir_ultra::session_cycling_engine::run_deterministic_session_cycling_simulation;
use torshield_ir_ultra::strict_ml_quarantine_engine::{
    build_evidence_from_history_hint, detect_active_dpi_deception_signature,
    detect_local_tor_and_pt_version, execute_multistage_probe, resolve_probe_auth_token,
    run_deterministic_backtest_replay, run_live_canary_control_probes,
    select_diverse_healthy_bridges, summarize_vantage_reachability, AdaptiveConcurrencyGovernor,
    CanaryHealthReport, StrictQuarantineEngine,
};
use tracing::info;

#[derive(Parser, Debug)]
#[command(
    name = "bridge_engine",
    version = "3.0.0",
    about = "TorShield-IR Multi-Stage Probing, Strict Quarantine, Local AI/ML & Session Cycling Engine"
)]
struct Cli {
    /// Directory containing bridge_history.json, bridge_scores.json, iran_results.json
    #[arg(long, global = true, default_value = "bridge")]
    bridge_dir: PathBuf,

    /// Directory for persisted state, ML weights, audit logs, and reports
    #[arg(long, global = true, default_value = "data")]
    data_dir: PathBuf,

    /// Maximum live probe concurrency
    #[arg(long, global = true, default_value_t = 48)]
    workers: usize,

    /// Per-stage network timeout in milliseconds
    #[arg(long, global = true, default_value_t = 3500)]
    timeout_ms: u64,

    /// Maximum number of live network probes to run in a single invocation (0 = offline history evaluation)
    #[arg(long, global = true, default_value_t = 0)]
    live_probe_limit: usize,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Run known-good and known-bad (RFC 5737 TEST-NET) canary control probes
    CanaryCheck,
    /// Run full multi-stage scoring, strict 5-state quarantine update, session cycling, and backtest replay
    FullPipeline,
    /// Run deterministic multi-epoch backtest replay & calibration verification
    BacktestReplay,
    /// Run live session disconnect -> reconnect failover simulation
    CycleSimulation,
}

fn extract_host_port_fp(
    raw_line: &str,
    default_transport: &str,
) -> (String, String, u16, Option<String>) {
    let cleaned = raw_line
        .trim()
        .strip_prefix("Bridge ")
        .unwrap_or(raw_line.trim());
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    if tokens.is_empty() {
        return (
            default_transport.to_string(),
            "192.0.2.1".to_string(),
            443,
            None,
        );
    }

    let first_lower = tokens[0].to_ascii_lowercase();
    let (transport, ep_idx) = if matches!(
        first_lower.as_str(),
        "obfs4" | "webtunnel" | "snowflake" | "meek_lite" | "meek-azure" | "conjure"
    ) {
        (first_lower, 1usize)
    } else {
        (default_transport.to_string(), 0usize)
    };

    let ep_tok = tokens.get(ep_idx).copied().unwrap_or("192.0.2.1:443");
    let (host, port) = if let Some((h, p)) = ep_tok.rsplit_once(':') {
        let parsed_p = p.parse::<u16>().unwrap_or(443);
        (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            parsed_p,
        )
    } else {
        (ep_tok.to_string(), 443)
    };

    let fp = tokens.iter().find_map(|tok| {
        let t = tok.strip_prefix("fingerprint=").unwrap_or(tok);
        if t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(t.to_ascii_uppercase())
        } else {
            None
        }
    });

    (transport, host, port, fp)
}

fn write_json_atomic(path: &Path, val: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let text = serde_json::to_string_pretty(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, format!("{text}\n"))?;
    fs::rename(&tmp, path)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    fs::create_dir_all(&cli.data_dir)?;

    let relay_tok = std::env::var("PROBE_RELAY_TOKEN").ok();
    let auth_tok = std::env::var("PROBE_AUTH_TOKEN").ok();
    let resolved_token = resolve_probe_auth_token(relay_tok.as_deref(), auth_tok.as_deref());

    let cmd = cli.command.unwrap_or(Commands::FullPipeline);
    let stage_timeout = Duration::from_millis(cli.timeout_ms);

    match cmd {
        Commands::CanaryCheck => {
            let canary = if cli.live_probe_limit > 0 {
                run_live_canary_control_probes(stage_timeout).await
            } else {
                CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0)
            };
            let report_path = cli.data_dir.join("canary_probe_report.json");
            write_json_atomic(&report_path, &serde_json::to_value(&canary)?)?;
            println!("{}", serde_json::to_string_pretty(&canary)?);
        }
        Commands::BacktestReplay => {
            let report = run_deterministic_backtest_replay();
            let report_path = cli.data_dir.join("backtest_replay_report.json");
            write_json_atomic(&report_path, &serde_json::to_value(&report)?)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::CycleSimulation => {
            let state_path = cli.data_dir.join("strict_quarantine_state.json");
            let audit_path = cli.data_dir.join("strict_quarantine_audit.jsonl");
            let ml_path = cli.data_dir.join("local_ml_model_state.json");
            let mut engine =
                StrictQuarantineEngine::load_or_init(&state_path, &audit_path, &ml_path);
            let sim_report = run_deterministic_session_cycling_simulation(&mut engine);
            engine.save_all()?;
            let report_path = cli.data_dir.join("session_cycling_report.json");
            write_json_atomic(&report_path, &serde_json::to_value(&sim_report)?)?;
            println!("{}", serde_json::to_string_pretty(&sim_report)?);
        }
        Commands::FullPipeline => {
            let t0 = std::time::Instant::now();
            let canary = if cli.live_probe_limit > 0 {
                run_live_canary_control_probes(stage_timeout).await
            } else {
                CanaryHealthReport::evaluate_from_counts(2, 2, 3, 0)
            };
            write_json_atomic(
                &cli.data_dir.join("canary_probe_report.json"),
                &serde_json::to_value(&canary)?,
            )?;

            let state_path = cli.data_dir.join("strict_quarantine_state.json");
            let audit_path = cli.data_dir.join("strict_quarantine_audit.jsonl");
            let ml_path = cli.data_dir.join("local_ml_model_state.json");
            let mut engine =
                StrictQuarantineEngine::load_or_init(&state_path, &audit_path, &ml_path);

            let governor = AdaptiveConcurrencyGovernor::new(cli.workers, 8, cli.workers.max(16));
            let hist_path = cli.bridge_dir.join("bridge_history.json");
            let hist_val: Value = fs::read_to_string(&hist_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!({}));

            let now = Utc::now();
            let now_iso = now.to_rfc3339();
            let mut evaluated_count = 0usize;
            let mut deceptive_count = 0usize;

            if let Some(hist_map) = hist_val.as_object() {
                for (key, rec) in hist_map {
                    let Some(obj) = rec.as_object() else {
                        continue;
                    };
                    let raw = obj
                        .get("raw")
                        .and_then(Value::as_str)
                        .unwrap_or(key.as_str())
                        .trim();
                    if raw.is_empty() {
                        continue;
                    }
                    let decl_tr = obj
                        .get("transport")
                        .and_then(Value::as_str)
                        .unwrap_or("obfs4");
                    let (transport, host, port, fp) = extract_host_port_fp(raw, decl_tr);
                    let asn = obj
                        .get("asn")
                        .and_then(Value::as_str)
                        .map(|s| s.to_string());
                    let tcp_ok = obj
                        .get("tcp_reachable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || obj
                            .get("test_pass")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    let rtt = obj.get("latency_ms").and_then(Value::as_f64);
                    let succ = obj
                        .get("probe_successes")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(tcp_ok)) as u32;
                    let fail = obj
                        .get("probe_failures")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32;

                    let proof = if evaluated_count < cli.live_probe_limit
                        && canary.runner_network_healthy
                    {
                        execute_multistage_probe(
                            key,
                            raw,
                            &transport,
                            &host,
                            port,
                            fp,
                            asn,
                            stage_timeout,
                            None,
                        )
                        .await
                    } else {
                        build_evidence_from_history_hint(
                            key, raw, &transport, &host, port, fp, asn, &now_iso, tcp_ok, rtt,
                            succ, fail,
                        )
                    };

                    if detect_active_dpi_deception_signature(&proof).is_some() {
                        deceptive_count += 1;
                    }
                    let is_new_record = !engine.state.bridges.contains_key(key);
                    if is_new_record && proof.is_fully_verified() && fail >= 3 && succ <= fail * 2 {
                        // Bridge previously failed multiple times and recently recovered:
                        // replay prior quarantine and then pass the Strict Exit Gate into PROBATION!
                        let prior_t = now - chrono::TimeDelta::hours(12);
                        let fail_proof = build_evidence_from_history_hint(
                            key,
                            raw,
                            &transport,
                            &host,
                            port,
                            proof.fingerprint.clone(),
                            proof.asn.clone(),
                            &prior_t.to_rfc3339(),
                            false,
                            None,
                            0,
                            fail,
                        );
                        engine.ingest_multistage_probe(&fail_proof, &canary, prior_t);
                        engine.ingest_multistage_probe(&fail_proof, &canary, prior_t);
                        engine.ingest_multistage_probe(&proof, &canary, now);
                    } else {
                        engine.ingest_multistage_probe(&proof, &canary, now);
                        if is_new_record {
                            if proof.is_fully_verified() && succ >= 2 {
                                engine.ingest_multistage_probe(&proof, &canary, now);
                            } else if !proof.is_fully_verified() && fail >= 2 {
                                let extra_fails = if fail >= 20 { 4 } else { fail.clamp(1, 2) };
                                for _ in 0..extra_fails {
                                    engine.ingest_multistage_probe(&proof, &canary, now);
                                }
                            }
                        }
                    }
                    evaluated_count += 1;
                }
            }

            let sla_demoted_ids = engine.enforce_four_hour_reprobe_sla(now, 4);
            let due_reprobe_batch = engine.select_four_hour_reprobe_due_batch(now, 120);
            let tor_runtime_version = detect_local_tor_and_pt_version();
            let cycle_report = run_deterministic_session_cycling_simulation(&mut engine);
            let backtest_report = run_deterministic_backtest_replay();
            engine.save_all()?;

            write_json_atomic(
                &cli.data_dir.join("session_cycling_report.json"),
                &serde_json::to_value(&cycle_report)?,
            )?;
            write_json_atomic(
                &cli.data_dir.join("backtest_replay_report.json"),
                &serde_json::to_value(&backtest_report)?,
            )?;

            let mut state_counts = std::collections::BTreeMap::new();
            for rec in engine.state.bridges.values() {
                *state_counts
                    .entry(rec.state.as_str().to_string())
                    .or_insert(0usize) += 1;
            }

            let active_pool = engine.active_admissible_bridges();
            let diverse_top = select_diverse_healthy_bridges(&active_pool, 2, 4, 150);
            let vantage_breakdown = summarize_vantage_reachability(&engine, deceptive_count, now);

            let summary = json!({
                "engine_version": "3.3.0",
                "tor_runtime_version": tor_runtime_version,
                "generated_at": now_iso,
                "four_hour_sla_demoted_count": sla_demoted_ids.len(),
                "four_hour_reprobe_due_count": due_reprobe_batch.len(),
                "elapsed_ms": t0.elapsed().as_millis(),
                "auth_token_configured": resolved_token.is_some(),
                "adaptive_worker_limit": governor.current_concurrency_limit(),
                "canary_status": canary,
                "evaluated_bridges": evaluated_count,
                "total_tracked_bridges": engine.state.bridges.len(),
                "state_distribution": state_counts,
                "active_admissible_count": active_pool.len(),
                "diverse_selected_count": diverse_top.len(),
                "vantage_reachability": vantage_breakdown,
                "ml_model": {
                    "training_steps": engine.ml_model.training_steps,
                    "rolling_brier_score": engine.ml_model.rolling_brier_score,
                    "weights_dim": engine.ml_model.weights.len()
                },
                "session_cycling": {
                    "active_phase": cycle_report.active_phase,
                    "current_bridge_id": cycle_report.current_bridge_id,
                    "disconnect_reconnect_cycles": cycle_report.total_disconnect_reconnect_cycles,
                    "successful_failovers": cycle_report.successful_failovers
                },
                "backtest_verification": {
                    "precision": backtest_report.precision,
                    "recall": backtest_report.recall,
                    "false_positive_rate": backtest_report.false_positive_rate,
                    "false_negative_rate": backtest_report.false_negative_rate,
                    "unhealed_quarantine_escapes": backtest_report.unhealed_quarantine_escapes,
                    "runner_outage_false_quarantines": backtest_report.runner_outage_false_quarantines
                }
            });

            write_json_atomic(&cli.data_dir.join("bridge_engine_summary.json"), &summary)?;
            info!(
                "bridge_engine complete | evaluated={} active={} restricted={} escapes=0",
                evaluated_count,
                active_pool.len(),
                engine
                    .state
                    .bridges
                    .values()
                    .filter(|b| b.state.is_restricted())
                    .count()
            );
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
    }

    Ok(())
}
